using System.Globalization;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;

namespace Sawabona.Billing;

/// <summary>How often a plan bills.</summary>
public enum BillingInterval
{
    Monthly,
    Annual,
}

/// <summary>
/// What a payment provider supports, so a portal offers only the buttons that
/// will work. Fields the engine adds later are ignored.
/// </summary>
public sealed record PaymentCapabilities(
    bool HostedCheckout, bool OneOffCheckout, bool BillingPortal, bool StatesPeriodEnd,
    bool MobileMoney, bool OwnsPrices, bool EmailsReceipt, string? PriceIdExample,
    bool ChangesPlanInPlace, bool MetersUsage, bool BillsPlanChangeNow, bool CancelsAtPeriodEnd,
    bool ResumesCancellation);

/// <summary>A tenant's subscription with one provider.</summary>
/// <param name="PlanSlug">Null when the tenant has no plan.</param>
/// <param name="PlanName">Null when the tenant has no plan.</param>
/// <param name="Status">One of <c>active</c>, <c>trialing</c>, <c>past_due</c>, <c>paused</c>,
/// <c>incomplete</c>, <c>unpaid</c>, <c>canceling</c> (set to stop renewing, still paid for)
/// or <c>canceled</c>.</param>
/// <param name="CurrentPeriodEnd">Null when the provider states none.</param>
public sealed record Subscription(
    string Provider, string? PlanSlug, string? PlanName, string Status, bool Renews,
    DateTimeOffset? CurrentPeriodEnd, bool CanCancel, bool CanResume, bool CanChangePlan,
    bool PlanChangeBilledNow, bool BillingPortal)
{
    /// <summary>Set to stop renewing, and still paid for until <see cref="CurrentPeriodEnd"/>.</summary>
    public bool Canceling => Status == "canceling";
}

/// <summary>The subscription after <see cref="BillingClient.CancelAsync"/> or
/// <see cref="BillingClient.ResumeAsync"/>.</summary>
/// <param name="CurrentPeriodEnd">When a cancelled subscription's access ends, or the next
/// renewal of a resumed one; null when the provider states none.</param>
public sealed record Renewal(string Status, bool Renews, DateTimeOffset? CurrentPeriodEnd);

/// <summary>The engine's answer to <see cref="BillingClient.ChangePlanAsync"/>.</summary>
/// <param name="Effective"><c>immediately</c> or <c>at_renewal</c>.</param>
public sealed record PlanChange(string FromPlan, string ToPlan, string Effective, DateTimeOffset? EffectiveAt)
{
    public bool Immediate => Effective == "immediately";
}

/// <summary>
/// The engine declined a billing call: any non-2xx answer.
/// </summary>
/// <remarks>
/// A separate type from a transport failure on purpose. A refusal is the
/// engine's decision — sending the same request again gets the same answer —
/// while a network error says nothing about the subscription and may well
/// succeed on a second try. <see cref="BillingClient"/> throws this for the first
/// and a plain <see cref="SawabonaException"/>, with the cause as its inner
/// exception, for the second; catch this one first.
///
/// <para><see cref="Reason"/> is what a caller branches on: the engine's stable
/// machine code, never reworded once published. <c>Message</c> is what it shows.</para>
/// </remarks>
public sealed class BillingRefusedException : SawabonaException
{
    /// <summary>HTTP status: 400, 402, 404, 409, 501, 502 or 503 from the engine,
    /// anything else from whatever answered in its place.</summary>
    public int Status { get; }

    /// <summary>The engine's stable machine code; null when the answer carried
    /// none, as a proxy's own error page does, and as the engine's
    /// authentication refusal (401) does.</summary>
    public string? Reason { get; }

    public BillingRefusedException(int status, string? reason, string message) : base(message)
    {
        Status = status;
        Reason = reason;
    }
}

/// <summary>
/// Drives an ISV's customer subscriptions through the Sawabona engine: read the
/// subscription, change the plan, cancel at the end of the paid period, resume,
/// and open the payment provider's billing portal.
/// </summary>
/// <remarks>
/// <para><b>SERVER-SIDE ONLY.</b> Every call authenticates with an engine API
/// key, which manages billing for every tenant of the vendor. It belongs on the
/// vendor's own backend and nowhere else: never in a browser, never in the
/// application shipped to end users. <see cref="Sawabona.Client"/> is the one that
/// ships inside the app; it carries a licence key, which answers for one
/// customer and cannot change anybody's subscription.</para>
///
/// <para>Nothing here touches the proof kernel, so a backend using only this
/// class never loads <c>libsawabona_proof_ffi</c>.</para>
///
/// <para>Every method takes the provider explicitly. There is no default: a
/// vendor on two providers must say which one it means, and a guess would act
/// on the wrong subscription. Safe to share across threads.</para>
/// </remarks>
public sealed class BillingClient : IDisposable
{
    /// <summary>Applied to each request when no timeout is given.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    private readonly string _baseUrl;
    private readonly string _apiKey;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    /// <param name="baseUrl">The engine, e.g. <c>https://api.sawabona.dev</c>.</param>
    /// <param name="apiKey">The engine API key: a server secret.</param>
    /// <param name="timeout">Per request; null selects <see cref="DefaultTimeout"/>.
    /// Ignored when <paramref name="httpClient"/> is given: its own Timeout applies.</param>
    /// <param name="httpClient">A client of the caller's own (a proxy, custom TLS,
    /// <c>IHttpClientFactory</c>). It is not disposed here. Give it a handler with
    /// <c>AllowAutoRedirect = false</c>, as the one built here has.</param>
    /// <exception cref="SawabonaException">An empty key, or a URL the key must not be sent to.</exception>
    public BillingClient(string baseUrl, string apiKey, TimeSpan? timeout = null, HttpClient? httpClient = null)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            throw new SawabonaException("apiKey is required");
        // Checked before the key is stored: it does not go to anything that
        // would send it over a transport that does not protect it.
        _baseUrl = CheckBaseUrl(baseUrl, SawabonaEnvironment.IsProduction());
        _apiKey = apiKey;
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            // Redirects are not followed, for the reason the licence client
            // gives: 307/308 re-send the request, and a response must not choose
            // where a request carrying the key goes. The 3xx comes back as a
            // refusal naming it. A loopback http URL means "this machine only",
            // and a system proxy undoes that, so that one path goes direct;
            // https keeps the proxy, where TLS protects the key.
            bool directOnly = _baseUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
            _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseProxy = !directOnly })
            {
                Timeout = timeout is { } t && t > TimeSpan.Zero ? t : DefaultTimeout,
            };
            _ownsHttp = true;
        }
    }

    /// <summary>
    /// The licence client's URL rule with the API key in the licence key's place:
    /// https, or http to this machine outside production. Unlike the licence
    /// client there is no opt-in for plain HTTP further away — the key manages
    /// billing for every tenant, so no network it crosses in the clear is
    /// acceptable.
    /// </summary>
    /// <param name="production">Whether <c>SAWABONA_ENVIRONMENT</c> says production
    /// (<see cref="SawabonaEnvironment.IsProduction"/>).</param>
    internal static string CheckBaseUrl(string baseUrl, bool production)
    {
        string url = (baseUrl ?? "").Trim().TrimEnd('/');
        if (url.Length == 0) throw new SawabonaException("baseUrl is required");
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed) || string.IsNullOrEmpty(parsed.Host))
            throw new SawabonaException($"baseUrl must be an absolute URL with a scheme and a host, got {baseUrl}");
        // `a@b` is host `b` with user `a`, the opposite of how it reads; and the
        // API key is the credential, so nothing belongs there.
        if (!string.IsNullOrEmpty(parsed.UserInfo))
            throw new SawabonaException($"baseUrl must not carry user information, and {url} does");
        string scheme = parsed.Scheme.ToLowerInvariant();
        if (scheme == "https") return url;
        if (scheme != "http")
            throw new SawabonaException($"baseUrl scheme must be https, got {scheme}");
        if (!Client.IsLoopbackHost(parsed))
            throw new SawabonaException(
                $"baseUrl must use https, got {url}. The API key travels in the Authorization header, " +
                "so plain HTTP hands it to anyone on the path; http is accepted for a loopback address only");
        if (production)
            throw new SawabonaException(
                $"baseUrl must use https when SAWABONA_ENVIRONMENT is production, prod or staging, got {url}. " +
                "Plain http to a loopback address is a development-only allowance");
        return url;
    }

    /// <summary>What <paramref name="provider"/> supports.</summary>
    /// <param name="tenant">Optional: that tenant's view where the engine distinguishes; null to omit.</param>
    public async Task<PaymentCapabilities> GetPaymentCapabilitiesAsync(
        string provider, string? tenant = null, CancellationToken ct = default)
    {
        Required("provider", provider);
        string query = "provider=" + Uri.EscapeDataString(provider)
                       + (string.IsNullOrEmpty(tenant) ? "" : "&tenant=" + Uri.EscapeDataString(tenant));
        JsonObject o = await SendAsync(HttpMethod.Get, "/api/v1/payment-capabilities?" + query, null, ct)
            .ConfigureAwait(false);
        return new PaymentCapabilities(
            Bool(o, "hosted_checkout"), Bool(o, "one_off_checkout"), Bool(o, "billing_portal"),
            Bool(o, "states_period_end"), Bool(o, "mobile_money"), Bool(o, "owns_prices"),
            Bool(o, "emails_receipt"), Str(o, "price_id_example"), Bool(o, "changes_plan_in_place"),
            Bool(o, "meters_usage"), Bool(o, "bills_plan_change_now"), Bool(o, "cancels_at_period_end"),
            Bool(o, "resumes_cancellation"));
    }

    /// <summary><paramref name="tenant"/>'s subscription with <paramref name="provider"/>.</summary>
    public async Task<Subscription> GetSubscriptionAsync(string tenant, string provider, CancellationToken ct = default)
    {
        Required("tenant", tenant);
        Required("provider", provider);
        JsonObject o = await SendAsync(HttpMethod.Get,
            "/api/v1/subscription?tenant=" + Uri.EscapeDataString(tenant) + "&provider=" + Uri.EscapeDataString(provider),
            null, ct).ConfigureAwait(false);
        return new Subscription(
            Str(o, "provider") ?? "", Str(o, "plan_slug"), Str(o, "plan_name"), Str(o, "status") ?? "",
            Bool(o, "renews"), Time(o, "current_period_end"), Bool(o, "can_cancel"), Bool(o, "can_resume"),
            Bool(o, "can_change_plan"), Bool(o, "plan_change_billed_now"), Bool(o, "billing_portal"));
    }

    /// <summary>
    /// Stops <paramref name="tenant"/>'s subscription from renewing. Not a refund
    /// and not an immediate cut-off: the customer keeps access until the end of
    /// the period they have paid for, and <see cref="ResumeAsync"/> undoes it until then.
    /// </summary>
    public Task<Renewal> CancelAsync(string tenant, string provider, CancellationToken ct = default)
        => RenewalAsync("/api/v1/subscription/cancel", tenant, provider, ct);

    /// <summary>Undoes a <see cref="CancelAsync"/> while the paid period still runs.</summary>
    public Task<Renewal> ResumeAsync(string tenant, string provider, CancellationToken ct = default)
        => RenewalAsync("/api/v1/subscription/resume", tenant, provider, ct);

    private async Task<Renewal> RenewalAsync(string path, string tenant, string provider, CancellationToken ct)
    {
        Required("tenant", tenant);
        Required("provider", provider);
        var body = new JsonObject { ["tenant"] = tenant, ["provider"] = provider };
        JsonObject o = await SendAsync(HttpMethod.Post, path, body, ct).ConfigureAwait(false);
        return new Renewal(Str(o, "status") ?? "", Bool(o, "renews"), Time(o, "current_period_end"));
    }

    /// <summary>
    /// Moves <paramref name="tenant"/> to <paramref name="planSlug"/>. Whether it
    /// takes hold now or at renewal is the provider's rule, not the caller's
    /// choice: read <see cref="PlanChange.Effective"/>, and
    /// <see cref="Subscription.PlanChangeBilledNow"/> beforehand to warn the
    /// customer when the change is charged at once.
    /// </summary>
    public async Task<PlanChange> ChangePlanAsync(
        string tenant, string planSlug, BillingInterval interval, string provider, CancellationToken ct = default)
    {
        Required("tenant", tenant);
        Required("planSlug", planSlug);
        Required("provider", provider);
        string wire = interval switch
        {
            BillingInterval.Monthly => "monthly",
            BillingInterval.Annual => "annual",
            _ => throw new SawabonaException($"interval is not a billing interval: {interval}"),
        };
        var body = new JsonObject
        {
            ["tenant"] = tenant, ["plan_slug"] = planSlug, ["billing_interval"] = wire, ["provider"] = provider,
        };
        JsonObject o = await SendAsync(HttpMethod.Post, "/api/v1/subscription/plan", body, ct).ConfigureAwait(false);
        return new PlanChange(Str(o, "from_plan") ?? "", Str(o, "to_plan") ?? "", Str(o, "effective") ?? "",
            Time(o, "effective_at"));
    }

    /// <summary>
    /// A one-time URL to the provider's billing portal for <paramref name="tenant"/>,
    /// which sends the customer back to <paramref name="returnUrl"/>. Redirect the
    /// customer's browser to it; do not store it.
    /// </summary>
    /// <returns>The URL, or null when the tenant has no subscription to manage —
    /// the engine's 404. That is an ordinary state for a portal page to render,
    /// not a failure, so it is not thrown.</returns>
    public async Task<string?> GetBillingPortalUrlAsync(
        string tenant, string returnUrl, string provider, CancellationToken ct = default)
    {
        Required("tenant", tenant);
        Required("returnUrl", returnUrl);
        Required("provider", provider);
        var body = new JsonObject { ["tenant"] = tenant, ["return_url"] = returnUrl, ["provider"] = provider };
        try
        {
            JsonObject o = await SendAsync(HttpMethod.Post, "/api/v1/billing-portal", body, ct).ConfigureAwait(false);
            return Str(o, "portal_url");
        }
        catch (BillingRefusedException e) when (e.Status == 404)
        {
            return null;
        }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }

    // ---- transport ----

    /// <summary>
    /// Sends one request and returns the 2xx answer's object. A non-2xx answer
    /// throws <see cref="BillingRefusedException"/>; anything that stops the
    /// request completing throws a plain <see cref="SawabonaException"/>, never a
    /// refusal. The caller's own cancellation is not a failure and propagates as
    /// itself.
    /// </summary>
    private async Task<JsonObject> SendAsync(HttpMethod method, string pathAndQuery, JsonObject? body, CancellationToken ct)
    {
        // The query holds tenant ids, the vendor's customers; they need not
        // reach every log line.
        int q = pathAndQuery.IndexOf('?');
        string where = method.Method + " " + (q < 0 ? pathAndQuery : pathAndQuery[..q]);
        using var req = new HttpRequestMessage(method, _baseUrl + pathAndQuery);
        req.Headers.Authorization = new AuthenticationHeaderValue("ApiKey", _apiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (body is not null)
            req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

        int status;
        string text;
        try
        {
            using HttpResponseMessage resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            status = (int)resp.StatusCode;
            text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException e)
        {
            throw new SawabonaException($"sawabona billing: {where} timed out", e);
        }
        catch (HttpRequestException e)
        {
            throw new SawabonaException($"sawabona billing: {where} did not complete: {e.Message}", e);
        }

        if (status < 200 || status > 299) throw Refusal(status, text);
        try
        {
            if (JsonNode.Parse(text) is JsonObject o) return o;
        }
        catch (JsonException e)
        {
            throw new SawabonaException($"sawabona billing: unreadable response to {where}", e);
        }
        throw new SawabonaException($"sawabona billing: unreadable response to {where}: not a JSON object");
    }

    /// <summary>
    /// Reads the engine's refusal envelope with the shared rule
    /// (<see cref="Client.ReadEngineRefusal"/>): the sentence is <c>message</c>,
    /// else the legacy <c>error</c> sentence, and the code is <c>reason</c> only —
    /// on the current envelope <c>error</c> is a generic code such as
    /// <c>bad_request</c>, neither shown nor branched on. Whatever answered
    /// may not be the engine — a load balancer's 502 page has no envelope — so a
    /// body that does not parse still yields a refusal, with a message naming the
    /// status.
    /// </summary>
    internal static BillingRefusedException Refusal(int status, string body)
    {
        var (sentence, reason) = Client.ReadEngineRefusal(body);
        return new BillingRefusedException(
            status, reason, sentence ?? $"the engine refused the request with HTTP {status}");
    }

    // ---- helpers ----

    private static void Required(string name, string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new SawabonaException($"{name} is required");
    }

    private static bool Bool(JsonObject o, string k)
        => o[k] is JsonValue v && v.TryGetValue(out bool b) && b;

    private static string? Str(JsonObject o, string k)
        => o[k] is JsonValue v && v.TryGetValue(out string? s) ? s : null;

    /// <summary>RFC 3339, with <c>Z</c> or an offset; null when absent or null.</summary>
    private static DateTimeOffset? Time(JsonObject o, string k)
    {
        string? s = Str(o, k);
        if (s is null) return null;
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t))
            return t;
        throw new SawabonaException($"sawabona billing: {k} is not an RFC 3339 time: {s}");
    }
}
