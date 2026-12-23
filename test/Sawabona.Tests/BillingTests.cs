using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Sawabona;
using Sawabona.Billing;

namespace Sawabona.Tests;

/// <summary>
/// The billing client against a local engine stand-in. Every method is checked
/// for the shape it reads, the refusal it reports, and the one request contract
/// they share: the API key in an <c>ApiKey</c> Authorization header, the
/// provider always named, and the key never sent to a URL that would not
/// protect it. No native kernel: billing never computes a proof.
/// </summary>
public static class BillingTests
{
    static int _failures;
    const string ApiKey = "sk_test_billing";
    static readonly DateTimeOffset PeriodEnd = new(2027, 1, 31, 0, 0, 0, TimeSpan.Zero);

    static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) _failures++;
    }

    /// <summary>One canned answer, and a record of the request that received it.</summary>
    sealed class Engine : IDisposable
    {
        public readonly string BaseUrl;
        public int Hits;
        public string? Method, Path, Query, Auth, ContentType;
        public JsonObject? Body;
        readonly HttpListener _listener = new();
        readonly Task _pump;

        public Engine(int status, string reply, Action<HttpListenerContext>? handle = null)
        {
            var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            BaseUrl = $"http://localhost:{port}";
            _listener.Prefixes.Add(BaseUrl + "/");
            _listener.Start();
            _pump = Task.Run(() =>
            {
                while (true)
                {
                    HttpListenerContext ctx;
                    try { ctx = _listener.GetContext(); } catch { break; }
                    Interlocked.Increment(ref Hits);
                    if (handle is not null) { handle(ctx); continue; }
                    string raw;
                    using (var sr = new StreamReader(ctx.Request.InputStream)) raw = sr.ReadToEnd();
                    lock (this)
                    {
                        Method = ctx.Request.HttpMethod;
                        Path = ctx.Request.Url!.AbsolutePath;
                        Query = ctx.Request.Url!.Query.TrimStart('?');
                        Auth = ctx.Request.Headers["Authorization"];
                        ContentType = ctx.Request.ContentType;
                        Body = raw.Length == 0 ? null : JsonNode.Parse(raw)!.AsObject();
                    }
                    byte[] b = Encoding.UTF8.GetBytes(reply);
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = b.Length;
                    ctx.Response.OutputStream.Write(b, 0, b.Length);
                    ctx.Response.Close();
                }
            });
        }

        public BillingClient Client() => new(BaseUrl + "/", ApiKey, TimeSpan.FromSeconds(3));

        public bool BodyIs(params (string key, string value)[] want)
        {
            lock (this)
            {
                if (Body is null || Body.Count != want.Length) return false;
                foreach (var (k, v) in want)
                    if (Body[k]?.GetValue<string>() != v) return false;
                return true;
            }
        }

        public void Dispose()
        {
            _listener.Stop();
            try { _pump.Wait(2000); } catch { }
            _listener.Close();
        }
    }

    static string? RefusalFor(Action a)
    {
        try { a(); return null; } catch (SawabonaException e) { return e.Message; }
    }

    static async Task<T?> Refused<T>(Func<Task> call) where T : Exception
    {
        try { await call(); return null; } catch (T e) { return e; }
    }

    public static int Run() => RunAsync().GetAwaiter().GetResult();

    static async Task<int> RunAsync()
    {
        await Shapes();
        await Refusals();
        await Guards();
        Environments();
        if (_failures > 0) { Console.WriteLine($"FAILED ({_failures})"); return 1; }
        Console.WriteLine("all passed");
        return 0;
    }

    // ---- the shapes ----

    static async Task Shapes()
    {
        Console.WriteLine("billing: every method reads its answer and sends the key:");

        using (var e = new Engine(200, "{\"hosted_checkout\":true,\"one_off_checkout\":false," +
                   "\"billing_portal\":true,\"states_period_end\":true,\"mobile_money\":false," +
                   "\"owns_prices\":true,\"emails_receipt\":true,\"price_id_example\":\"price_1Abc\"," +
                   "\"changes_plan_in_place\":true,\"meters_usage\":false,\"bills_plan_change_now\":true," +
                   "\"cancels_at_period_end\":true,\"resumes_cancellation\":true," +
                   "\"a_field_added_later\":{\"nested\":[1,2]}}"))
        using (var c = e.Client())
        {
            var caps = await c.GetPaymentCapabilitiesAsync("stripe", "acme");
            Check(e.Auth == "ApiKey " + ApiKey, "capabilities: the ApiKey Authorization header");
            Check(e.Method == "GET" && e.Path == "/api/v1/payment-capabilities", "capabilities: GET /api/v1/payment-capabilities");
            Check(e.Query == "provider=stripe&tenant=acme", $"capabilities: provider and tenant in the query ({e.Query})");
            Check(caps == new PaymentCapabilities(true, false, true, true, false, true, true, "price_1Abc",
                true, false, true, true, true), "capabilities: every field read, unknown ignored");
        }

        // An absent tenant is not sent as `tenant=`, which the engine would read
        // as a tenant named "".
        using (var e = new Engine(200, "{\"hosted_checkout\":true}"))
        using (var c = e.Client())
        {
            await c.GetPaymentCapabilitiesAsync("paddle");
            Check(e.Query == "provider=paddle", "capabilities: no tenant, none sent");
        }

        using (var e = new Engine(200, "{\"provider\":\"stripe\",\"plan_slug\":\"pro\",\"plan_name\":\"Pro\"," +
                   "\"status\":\"canceling\",\"renews\":false,\"current_period_end\":\"2027-01-31T00:00:00Z\"," +
                   "\"can_cancel\":false,\"can_resume\":true,\"can_change_plan\":true," +
                   "\"plan_change_billed_now\":true,\"billing_portal\":true}"))
        using (var c = e.Client())
        {
            var s = await c.GetSubscriptionAsync("acme corp", "stripe");
            Check(e.Auth == "ApiKey " + ApiKey, "subscription: the ApiKey Authorization header");
            Check(e.Method == "GET" && e.Path == "/api/v1/subscription", "subscription: GET /api/v1/subscription");
            Check(e.Query == "tenant=acme%20corp&provider=stripe", $"subscription: tenant encoded, provider sent ({e.Query})");
            Check(s == new Subscription("stripe", "pro", "Pro", "canceling", false, PeriodEnd, false, true, true, true, true),
                "subscription: every field read");
            Check(s.Canceling, "subscription: Canceling reads the status");
        }

        // A tenant with no plan answers nulls; they read as nulls, not as an error.
        using (var e = new Engine(200, "{\"provider\":\"stripe\",\"plan_slug\":null,\"plan_name\":null," +
                   "\"status\":\"canceled\",\"renews\":false,\"current_period_end\":null,\"can_cancel\":false," +
                   "\"can_resume\":false,\"can_change_plan\":false,\"plan_change_billed_now\":false," +
                   "\"billing_portal\":false}"))
        using (var c = e.Client())
        {
            var s = await c.GetSubscriptionAsync("acme", "stripe");
            Check(s.PlanSlug is null && s.PlanName is null && s.CurrentPeriodEnd is null && s.Status == "canceled",
                "subscription: nulls read as null");
        }

        using (var e = new Engine(200, "{\"status\":\"canceling\",\"renews\":false," +
                   "\"current_period_end\":\"2027-01-31T00:00:00Z\"}"))
        using (var c = e.Client())
        {
            var r = await c.CancelAsync("acme", "stripe");
            Check(e.Method == "POST" && e.Path == "/api/v1/subscription/cancel", "cancel: POST /api/v1/subscription/cancel");
            Check(e.Auth == "ApiKey " + ApiKey, "cancel: the ApiKey Authorization header");
            Check(e.ContentType?.StartsWith("application/json") == true, "cancel: a JSON body");
            Check(e.BodyIs(("tenant", "acme"), ("provider", "stripe")), "cancel: tenant and provider in the body");
            Check(r.Status == "canceling" && !r.Renews && r.CurrentPeriodEnd == PeriodEnd,
                "cancel: canceling, not renewing, access to the period end");
        }

        // An offset is RFC 3339 too.
        using (var e = new Engine(200, "{\"status\":\"active\",\"renews\":true," +
                   "\"current_period_end\":\"2027-01-31T01:00:00+01:00\"}"))
        using (var c = e.Client())
        {
            var r = await c.ResumeAsync("acme", "paddle");
            Check(e.Method == "POST" && e.Path == "/api/v1/subscription/resume", "resume: POST /api/v1/subscription/resume");
            Check(e.Auth == "ApiKey " + ApiKey, "resume: the ApiKey Authorization header");
            Check(e.BodyIs(("tenant", "acme"), ("provider", "paddle")), "resume: tenant and provider in the body");
            Check(r.Status == "active" && r.Renews && r.CurrentPeriodEnd == PeriodEnd,
                "resume: status, renews and the period end (an offset read as the same instant)");
        }

        using (var e = new Engine(200, "{\"from_plan\":\"basic\",\"to_plan\":\"pro\",\"effective\":\"at_renewal\"," +
                   "\"effective_at\":\"2027-01-31T00:00:00Z\"}"))
        using (var c = e.Client())
        {
            var pc = await c.ChangePlanAsync("acme", "pro", BillingInterval.Annual, "stripe");
            Check(e.Method == "POST" && e.Path == "/api/v1/subscription/plan", "changePlan: POST /api/v1/subscription/plan");
            Check(e.Auth == "ApiKey " + ApiKey, "changePlan: the ApiKey Authorization header");
            Check(e.BodyIs(("tenant", "acme"), ("plan_slug", "pro"), ("billing_interval", "annual"), ("provider", "stripe")),
                "changePlan: tenant, plan_slug, billing_interval and provider in the body");
            Check(pc == new PlanChange("basic", "pro", "at_renewal", PeriodEnd) && !pc.Immediate, "changePlan: from, to, when");
        }

        using (var e = new Engine(200, "{\"portal_url\":\"https://billing.stripe.com/p/session/abc\"}"))
        using (var c = e.Client())
        {
            string? url = await c.GetBillingPortalUrlAsync("acme", "https://app.example.com/account", "stripe");
            Check(e.Method == "POST" && e.Path == "/api/v1/billing-portal", "billingPortal: POST /api/v1/billing-portal");
            Check(e.Auth == "ApiKey " + ApiKey, "billingPortal: the ApiKey Authorization header");
            Check(e.BodyIs(("tenant", "acme"), ("return_url", "https://app.example.com/account"), ("provider", "stripe")),
                "billingPortal: tenant, return_url and provider in the body");
            Check(url == "https://billing.stripe.com/p/session/abc", "billingPortal: the portal URL");
        }

        // No subscription to manage is a page state, not a failure.
        using (var e = new Engine(404, "{\"error\":\"No subscription to manage\",\"reason\":\"no_subscription\"}"))
        using (var c = e.Client())
        {
            string? url = "unset";
            Exception? thrown = null;
            try { url = await c.GetBillingPortalUrlAsync("acme", "https://app.example.com", "stripe"); }
            catch (Exception ex) { thrown = ex; }
            Check(thrown is null && url is null, "billingPortal: a 404 is null, not an exception");
        }
    }

    // ---- refusals ----

    static async Task Refusals()
    {
        Console.WriteLine("billing: a refusal says which refusal it is:");

        var calls = new List<(string name, Func<BillingClient, Task> call)>
        {
            ("paymentCapabilities", c => c.GetPaymentCapabilitiesAsync("stripe")),
            ("subscription", c => c.GetSubscriptionAsync("acme", "stripe")),
            ("cancel", c => c.CancelAsync("acme", "stripe")),
            ("resume", c => c.ResumeAsync("acme", "stripe")),
            ("changePlan", c => c.ChangePlanAsync("acme", "pro", BillingInterval.Monthly, "stripe")),
            ("billingPortal", c => c.GetBillingPortalUrlAsync("acme", "https://app.example.com", "stripe")),
        };
        foreach (var (name, call) in calls)
        {
            using var e = new Engine(409,
                "{\"error\":\"The subscription is already set to cancel\",\"reason\":\"already_canceling\"}");
            using var c = e.Client();
            var got = await Refused<BillingRefusedException>(() => call(c));
            Check(got is { Status: 409, Reason: "already_canceling" }
                  && got.Message == "The subscription is already set to cancel",
                $"{name}: 409 refusal with status, reason and message");
        }

        // The other statuses the contract uses, a 404 from anything but the portal included.
        // Both shapes the engine answers: the legacy one, where error is the
        // sentence, and the current one, where error is a generic code and the
        // sentence is message. The sentence shown is the sentence in both.
        string[] shapes =
        {
            "{\"error\":\"Nothing to resume\",\"reason\":\"some_reason\"}",
            "{\"error\":\"bad_request\",\"message\":\"Nothing to resume\",\"status\":400,\"reason\":\"some_reason\"}",
        };
        foreach (string shape in shapes)
            foreach (int status in new[] { 400, 402, 404, 409, 501, 502, 503 })
            {
                using var e = new Engine(status, shape);
                using var c = e.Client();
                var got = await Refused<BillingRefusedException>(() => c.GetSubscriptionAsync("acme", "stripe"));
                Check(got is not null && got.Status == status && got.Reason == "some_reason"
                      && got.Message == "Nothing to resume",
                    $"subscription: {status} is a refusal with the sentence, {shape}");
            }

        // The licence client reads its refusals by the same rule.
        foreach (string licence in new[]
        {
            "{\"error\":\"This licence has been revoked.\",\"reason\":\"license_revoked\"}",
            "{\"error\":\"bad_request\",\"message\":\"This licence has been revoked.\",\"status\":400,\"reason\":\"license_revoked\"}",
        })
        {
            var refused = Client.Refusal("License validation failed", 400, licence);
            Check(refused.Detail == "This licence has been revoked." && refused.Reason == "license_revoked"
                  && refused.StatusCode == 400,
                $"licence refusal: sentence and code, never bad_request ({refused.Detail}, {refused.Reason}), {licence}");
        }
        var blank = Client.Refusal("x", 403, "{\"error\":\"Activation limit reached.\",\"message\":\" \"}");
        Check(blank.Detail == "Activation limit reached." && blank.Reason is null,
            $"licence refusal: a blank message falls back to error ({blank.Detail})");

        // A load balancer answering in the engine's place has no envelope.
        using (var e = new Engine(502, "<html><body>Bad Gateway</body></html>"))
        using (var c = e.Client())
        {
            var got = await Refused<BillingRefusedException>(() => c.CancelAsync("acme", "stripe"));
            Check(got is { Status: 502, Reason: null } && got.Message.Contains("502"),
                "no envelope: a refusal with no reason and a message naming the status");
        }

        // The engine's auth layer answers {error: code, message: sentence,
        // status} and no reason: the sentence is the message, no reason invented.
        using (var e = new Engine(401,
                   "{\"error\":\"unauthorized\",\"message\":\"Unauthorized: Invalid API key\",\"status\":401}"))
        using (var c = e.Client())
        {
            var got = await Refused<BillingRefusedException>(() => c.GetSubscriptionAsync("acme", "stripe"));
            Check(got is { Status: 401, Reason: null } && got.Message == "Unauthorized: Invalid API key",
                "an authentication refusal: the engine's sentence, no reason");
        }

        using (var e = new Engine(400, "{\"error\":\"tenant is required\"}"))
        using (var c = e.Client())
        {
            var got = await Refused<BillingRefusedException>(() => c.GetSubscriptionAsync("acme", "stripe"));
            Check(got is { Reason: null } && got.Message == "tenant is required", "no reason: the engine's sentence is kept");
        }

        // Nothing answered: not the engine's decision, and must not look like one.
        string deadUrl;
        using (var dead = new Engine(200, "{}")) deadUrl = dead.BaseUrl;
        using (var c = new BillingClient(deadUrl, ApiKey, TimeSpan.FromSeconds(3)))
        {
            var got = await Refused<SawabonaException>(() => c.GetSubscriptionAsync("acme", "stripe"));
            Check(got is not null && got is not BillingRefusedException && got.InnerException is not null,
                "a dead engine is a transport failure with its cause, not a refusal");
            Check(got is not null && !got.Message.Contains("acme"), "the transport failure does not carry the query");
        }

        using (var e = new Engine(200, "not json"))
        using (var c = e.Client())
        {
            var got = await Refused<SawabonaException>(() => c.GetSubscriptionAsync("acme", "stripe"));
            Check(got is not null && got is not BillingRefusedException, "an unreadable 2xx is an error, not a refusal");
        }

        // The caller's own cancellation is not a failure of anything.
        using (var e = new Engine(200, "{}"))
        using (var c = e.Client())
        {
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            var got = await Refused<Exception>(() => c.GetSubscriptionAsync("acme", "stripe", cts.Token));
            Check(got is OperationCanceledException, "a cancelled call propagates the cancellation");
        }

        // A redirect is not followed: 307 re-sends the request, key included.
        using (var elsewhere = new Engine(200, "{\"status\":\"active\",\"renews\":true}"))
        using (var e = new Engine(307, "", ctx =>
               {
                   ctx.Response.StatusCode = 307;
                   ctx.Response.RedirectLocation = elsewhere.BaseUrl + ctx.Request.Url!.AbsolutePath;
                   ctx.Response.Close();
               }))
        using (var c = e.Client())
        {
            var got = await Refused<BillingRefusedException>(() => c.ResumeAsync("acme", "stripe"));
            Check(got is { Status: 307 }, "a redirect comes back as a refusal naming it");
            Check(Volatile.Read(ref elsewhere.Hits) == 0, "the request did not reach the redirect target");
        }
    }

    // ---- guards ----

    static async Task Guards()
    {
        Console.WriteLine("billing: the key is refused to anything that would not protect it:");

        foreach (string? key in new string?[] { null, "", "   " })
        {
            string? r = RefusalFor(() => new BillingClient("https://api.sawabona.dev", key!));
            Check(r is not null && r.Contains("apiKey is required"), $"an empty API key is refused: [{key}]");
        }

        var refused = new List<(string url, string why)>
        {
            ("http://api.sawabona.dev", "must use https"),
            ("http://192.168.1.10:8080", "must use https"),
            ("http://localtest.me:8080", "must use https"), // a name, whatever it resolves to
            ("ftp://api.sawabona.dev", "scheme must be https"),
            ("api.sawabona.dev", "absolute URL"),
            ("", "baseUrl is required"),
            ("https://user:pw@api.sawabona.dev", "user information"),
            ("https://127.0.0.1@evil.example.com", "user information"),
        };
        foreach (var (url, why) in refused)
        {
            string? r = RefusalFor(() => new BillingClient(url, ApiKey));
            Check(r is not null && r.Contains(why) && !r.Contains(ApiKey), $"refused, saying \"{why}\": {url}");
        }
        foreach (string url in new[] { "https://api.sawabona.dev", "https://api.sawabona.dev/",
                     "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080" })
        {
            Check(RefusalFor(() => new BillingClient(url, ApiKey).Dispose()) is null, $"accepted: {url}");
        }

        // A caller's HttpClient is used, and left for the caller to dispose.
        using (var e = new Engine(200, "{\"status\":\"active\",\"renews\":true}"))
        {
            var own = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false });
            using (var c = new BillingClient(e.BaseUrl, ApiKey, httpClient: own)) await c.ResumeAsync("acme", "stripe");
            string? after = null;
            try { await own.GetStringAsync(e.BaseUrl + "/still-open"); after = "usable"; }
            catch (ObjectDisposedException) { after = "disposed"; }
            Check(after == "usable", "a caller's HttpClient is not disposed by the billing client");
            own.Dispose();
        }

        // provider has no default, and nothing leaves with an argument missing.
        using (var e = new Engine(200, "{}"))
        using (var c = e.Client())
        {
            var missing = new List<(string name, Func<Task> call)>
            {
                ("paymentCapabilities without provider", () => c.GetPaymentCapabilitiesAsync(null!, "acme")),
                ("subscription without provider", () => c.GetSubscriptionAsync("acme", "")),
                ("subscription without tenant", () => c.GetSubscriptionAsync(null!, "stripe")),
                ("cancel without provider", () => c.CancelAsync("acme", null!)),
                ("resume without provider", () => c.ResumeAsync("acme", " ")),
                ("changePlan without provider", () => c.ChangePlanAsync("acme", "pro", BillingInterval.Monthly, null!)),
                ("changePlan without plan", () => c.ChangePlanAsync("acme", "", BillingInterval.Monthly, "stripe")),
                ("changePlan with no such interval", () => c.ChangePlanAsync("acme", "pro", (BillingInterval)7, "stripe")),
                ("billingPortal without provider", () => c.GetBillingPortalUrlAsync("acme", "https://x.example", null!)),
                ("billingPortal without return url", () => c.GetBillingPortalUrlAsync("acme", null!, "stripe")),
            };
            foreach (var (name, call) in missing)
            {
                var got = await Refused<SawabonaException>(call);
                Check(got is not null && (got.Message.Contains("is required") || got.Message.Contains("interval")),
                    $"{name} is refused");
            }
            Check(Volatile.Read(ref e.Hits) == 0, "no request left with an argument missing");
        }
    }

    // ---- the environment ----

    /// <summary>Run <paramref name="check"/> with exactly these variables set (the
    /// others of the three unset), then restore them.</summary>
    static void WithEnv(string? sawabona, string? environment, string? nodeEnv, Action check)
    {
        string[] names = { "SAWABONA_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV" };
        string?[] values = { sawabona, environment, nodeEnv };
        var saved = new string?[names.Length];
        for (int i = 0; i < names.Length; i++) saved[i] = Environment.GetEnvironmentVariable(names[i]);
        try
        {
            for (int i = 0; i < names.Length; i++) Environment.SetEnvironmentVariable(names[i], values[i]);
            check();
        }
        finally
        {
            for (int i = 0; i < names.Length; i++) Environment.SetEnvironmentVariable(names[i], saved[i]);
        }
    }

    static void Environments()
    {
        Console.WriteLine("billing: loopback http is refused when SAWABONA_ENVIRONMENT says production:");
        foreach (string s in new[] { "production", "prod", "staging", "Staging", " Production " })
        {
            WithEnv(s, null, null, () =>
            {
                foreach (string url in new[] { "http://127.0.0.1:8080", "http://localhost:8080" })
                {
                    string? r = RefusalFor(() => new BillingClient(url, ApiKey).Dispose());
                    Check(r is not null && r.Contains("development-only"),
                        $"SAWABONA_ENVIRONMENT='{s}': {url} refused");
                }
                Check(RefusalFor(() => new BillingClient("https://api.sawabona.dev", ApiKey).Dispose()) is null,
                    $"SAWABONA_ENVIRONMENT='{s}': https accepted");
            });
        }
        // SAWABONA_ENVIRONMENT is the only variable: ENVIRONMENT and NODE_ENV
        // belong to the host application and mean nothing to the SDK, and an
        // empty SAWABONA_ENVIRONMENT is unset.
        var ignored = new List<(string? sawabona, string? environment, string? nodeEnv, string what)>
        {
            (null, "production", null, "ENVIRONMENT=production"),
            (null, "staging", null, "ENVIRONMENT=staging"),
            (null, null, "production", "NODE_ENV=production"),
            ("", "production", "production", "SAWABONA_ENVIRONMENT='' with ENVIRONMENT and NODE_ENV production"),
            ("development", "production", null, "SAWABONA_ENVIRONMENT=development with ENVIRONMENT=production"),
        };
        foreach (var (s, env, node, what) in ignored)
            WithEnv(s, env, node, () =>
                Check(RefusalFor(() => new BillingClient("http://127.0.0.1:8080", ApiKey).Dispose()) is null,
                    $"{what}: loopback http still accepted"));
    }
}
