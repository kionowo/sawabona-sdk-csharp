using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Sawabona;

namespace Sawabona.Tests;

/// <summary>
/// The hosted engine's key is built in, signed entitlements are
/// required everywhere, every development opt-in is refused in production, and
/// <c>SAWABONA_ENVIRONMENT</c> is the only variable that says production.
/// </summary>
public static class TrustAnchorTests
{
    static int _failures;
    const string Hosted = "https://api.sawabona.dev";
    const string SelfHosted = "https://license.example.com";
    const string HostedKid = "ed25519-catalog-1";
    const string HostedPub = "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=";
    const string TestKid = "ed25519-test-1";
    const string TestPub = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    static readonly string[] Variables = { "SAWABONA_ENVIRONMENT", "ENVIRONMENT", "NODE_ENV" };

    static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) _failures++;
    }

    static readonly string Root = Path.Combine(Path.GetTempPath(), "sawabona-cs-trust-" + Guid.NewGuid().ToString("N"));
    static string Dir() => Path.Combine(Root, Guid.NewGuid().ToString("N"));

    /// <summary>The refusal message, or null when construction succeeded.</summary>
    static string? Refusal(Config cfg)
    {
        try { using var _ = new Client(cfg); return null; }
        catch (SawabonaException e) { return e.Message; }
    }

    static Config Cfg(string url, IReadOnlyDictionary<string, string>? pins = null, bool unsigned = false,
        bool insecureCache = false, bool insecureHttp = false) => new()
        {
            ServerUrl = url,
            LicenseKey = "TRUST-TEST-KEY",
            ProductSlug = "demo",
            CacheDir = Dir(),
            TrustedKeys = pins,
            AllowUnsignedFallback = unsigned,
            AllowInsecureOfflineCache = insecureCache,
            AllowInsecureHttp = insecureHttp,
            RetryAttempts = 1,
            TimeoutSeconds = 2,
        };

    static byte[]? KeyFor(Client c, string kid) => c.TrustAnchors.Get(kid)?.GetEncoded();

    /// <summary>Run <paramref name="check"/> with exactly these variables set (the
    /// others unset), then restore all three.</summary>
    static void WithEnv(Dictionary<string, string?> set, Action check)
    {
        var saved = new Dictionary<string, string?>();
        foreach (string v in Variables) saved[v] = Environment.GetEnvironmentVariable(v);
        try
        {
            foreach (string v in Variables)
                Environment.SetEnvironmentVariable(v, set.TryGetValue(v, out string? val) ? val : null);
            check();
        }
        finally
        {
            foreach (string v in Variables) Environment.SetEnvironmentVariable(v, saved[v]);
        }
    }

    // One development opt-in at a time, on a client that is otherwise valid.
    static readonly string[] OptIns = { "AllowUnsignedFallback", "AllowInsecureOfflineCache", "AllowInsecureHttp" };

    static Config WithOptIn(string name, string? url = null) => Cfg(
        url ?? (name == "AllowInsecureHttp" ? "http://127.0.0.1:8080" : Hosted),
        new Dictionary<string, string> { [TestKid] = TestPub },
        unsigned: name == "AllowUnsignedFallback",
        insecureCache: name == "AllowInsecureOfflineCache",
        insecureHttp: name == "AllowInsecureHttp");

    /// <summary>A stand-in for the hosted engine, reached through the client's
    /// handler seam: the URL really is https://api.sawabona.dev.</summary>
    sealed class StubEngine : HttpMessageHandler
    {
        readonly JsonObject _validate;
        public readonly List<string> Hosts = new();
        public StubEngine(JsonObject validate) { _validate = validate; }

        protected override HttpResponseMessage Send(HttpRequestMessage req, CancellationToken ct)
        {
            lock (Hosts) Hosts.Add(req.RequestUri!.Host);
            string path = req.RequestUri!.AbsolutePath;
            string body = path.EndsWith("/geometric-proof/challenge")
                ? new JsonObject
                {
                    ["challenge_id"] = "trust-challenge-1",
                    ["seed"] = 7654321,
                    ["ops"] = JsonNode.Parse("[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]"),
                }.ToJsonString()
                : path.EndsWith("/licenses/validate") ? _validate.ToJsonString() : "{}";
            int status = path.EndsWith("/geometric-proof/challenge") || path.EndsWith("/licenses/validate") ? 200 : 404;
            return new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct) =>
            Task.FromResult(Send(req, ct));
    }

    static string B64Url(string json) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static JsonObject UnsignedValidation() => new()
    {
        ["valid"] = true,
        ["token"] = B64Url("{\"alg\":\"HS256\"}") + "." +
                    B64Url($"{{\"features\":[\"pro\"],\"plan\":\"pro\",\"exp\":{DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600}}}") +
                    ".sig",
        ["features"] = new JsonArray("pro"),
    };

    public static int Run()
    {
        _failures = 0;
        Console.WriteLine("option C': the hosted trust anchor, strict by default, one variable:");

        // The constants are the canonical ones: sawabona/docs/hosted-trust-anchors.json.
        Check(Client.HostedEngineHosts.Count == 1 && Client.HostedEngineHosts.Contains("api.sawabona.dev"),
            "HostedEngineHosts is api.sawabona.dev");
        Check(Client.HostedTrustAnchors.Count == 1
              && Client.HostedTrustAnchors.TryGetValue(HostedKid, out string? embedded) && embedded == HostedPub,
            "HostedTrustAnchors is ed25519-catalog-1 -> the hosted engine's key");

        WithEnv(new(), () =>
        {
            // A hosted engine needs no pin: mixed case, a trailing slash and an explicit :443 included.
            foreach (string url in new[] { Hosted, "https://API.Sawabona.DEV/", Hosted + ":443" })
            {
                try
                {
                    using var c = new Client(Cfg(url));
                    Check(KeyFor(c, HostedKid) is byte[] k && Convert.ToBase64String(k) == HostedPub,
                        $"{url}: built with no pin, trusting the embedded key");
                }
                catch (SawabonaException e) { Check(false, $"{url}: built with no pin ({e.Message})"); }
            }

            // Any other host gets nothing, and the refusal says how to fix it.
            foreach (string url in new[]
                     {
                         SelfHosted, "https://api.sawabona.dev.evil.example", "https://evil.api.sawabona.dev",
                         "https://sawabona.dev",
                     })
            {
                string? r = Refusal(Cfg(url));
                Check(r is not null && r.Contains("no trust anchor"), $"{url}: no embedded key, refused");
                Check(r is not null && r.Contains("Config.TrustedKeys") && r.Contains("/api/v1/catalog/public-key")
                      && r.Contains("Config.AllowUnsignedFallback") && r.Contains("refused in production"),
                    $"{url}: the refusal names both fixes");
            }

            // An explicit pin merges with the embedded key.
            using (var merged = new Client(Cfg(Hosted, new Dictionary<string, string> { [TestKid] = TestPub })))
            {
                Check(KeyFor(merged, HostedKid) is not null && KeyFor(merged, TestKid) is not null,
                    "a pin on the hosted engine is added to the embedded key");
            }
            // A pin under the embedded kid is kept, as in the Python SDK.
            using (var same = new Client(Cfg(Hosted, new Dictionary<string, string> { [HostedKid] = TestPub })))
            {
                Check(KeyFor(same, HostedKid) is byte[] k && Convert.ToBase64String(k) == TestPub,
                    "a pin under the embedded kid is kept");
            }
            // On another host the pin is the only anchor.
            using (var other = new Client(Cfg(SelfHosted, new Dictionary<string, string> { [TestKid] = TestPub })))
            {
                Check(KeyFor(other, TestKid) is not null && KeyFor(other, HostedKid) is null,
                    "a pin on another host is the only anchor");
            }

            // The hosted client refuses an unsigned online answer.
            {
                var engine = new StubEngine(UnsignedValidation());
                Config cfg = Cfg(Hosted);
                using var c = new Client(cfg, engine);
                string? refused = null;
                try { c.Validate(); }
                catch (LicenseInvalidException e) { refused = e.Message; }
                catch (SawabonaException e) { refused = "other: " + e.Message; }
                Check(refused is not null && refused.Contains("no signed entitlement"),
                    $"the hosted engine's unsigned answer is refused ({refused})");
                Check(engine.Hosts.Count > 0 && engine.Hosts.TrueForAll(h => h == "api.sawabona.dev"),
                    "the requests went to api.sawabona.dev");
                Check(!c.HasFeature("pro"), "the unsigned answer granted nothing");
                try { Directory.Delete(cfg.CacheDir!, recursive: true); } catch (IOException) { }
            }

            // ...and an envelope another key signed under the embedded kid.
            {
                var gen = new Ed25519KeyPairGenerator();
                gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
                var pair = gen.GenerateKeyPair();
                byte[] payload = Encoding.UTF8.GetBytes(
                    "{\"schema_version\":1,\"kid\":\"ed25519-catalog-1\",\"token_type\":\"entitlement_v1\"}");
                var signer = new Ed25519Signer();
                signer.Init(true, (Ed25519PrivateKeyParameters)pair.Private);
                signer.BlockUpdate(payload, 0, payload.Length);
                JsonObject vr = UnsignedValidation();
                vr["signed_entitlement"] = new JsonObject
                {
                    ["schema_version"] = 1,
                    ["kid"] = HostedKid,
                    ["payload_b64"] = Convert.ToBase64String(payload),
                    ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
                };
                Config cfg = Cfg(Hosted);
                using var c = new Client(cfg, new StubEngine(vr));
                string? refused = null;
                try { c.Validate(); }
                catch (LicenseInvalidException e) { refused = e.Message; }
                catch (SawabonaException e) { refused = "other: " + e.Message; }
                Check(refused is not null && refused.Contains("signature verification failed"),
                    $"an envelope another key signed is refused ({refused})");
                try { Directory.Delete(cfg.CacheDir!, recursive: true); } catch (IOException) { }
            }

            // Every development opt-in works outside production.
            foreach (string name in OptIns)
                Check(Refusal(WithOptIn(name)) is null, $"{name}: accepted outside production");
            Check(Refusal(Cfg(SelfHosted, unsigned: true)) is null,
                "no anchor + AllowUnsignedFallback: built outside production");
        });

        // ...and each is refused at construction in production, whatever the URL.
        foreach (string env in new[] { "production", "prod", "staging", " Production " })
        {
            WithEnv(new() { ["SAWABONA_ENVIRONMENT"] = env }, () =>
            {
                foreach (string name in OptIns)
                {
                    string? r = Refusal(WithOptIn(name));
                    Check(r is not null && r.Contains($"Config.{name} is a development-only option"),
                        $"SAWABONA_ENVIRONMENT='{env}': {name} refused");
                }
                string? https = Refusal(WithOptIn("AllowInsecureHttp", Hosted));
                Check(https is not null && https.Contains("Config.AllowInsecureHttp is a development-only option"),
                    $"SAWABONA_ENVIRONMENT='{env}': AllowInsecureHttp refused on an https URL too");
                Check(Refusal(Cfg(Hosted)) is null, $"SAWABONA_ENVIRONMENT='{env}': the hosted engine builds");
            });
        }

        // ENVIRONMENT and NODE_ENV mean nothing to the SDK.
        foreach (string variable in new[] { "ENVIRONMENT", "NODE_ENV" })
        {
            WithEnv(new() { [variable] = "production" }, () =>
            {
                foreach (string name in OptIns)
                    Check(Refusal(WithOptIn(name)) is null, $"{variable}=production: {name} still accepted");
            });
        }

        // An empty SAWABONA_ENVIRONMENT is unset.
        foreach (string empty in new[] { "", "   " })
        {
            WithEnv(new() { ["SAWABONA_ENVIRONMENT"] = empty, ["ENVIRONMENT"] = "production" }, () =>
                Check(Refusal(WithOptIn("AllowUnsignedFallback")) is null,
                    $"SAWABONA_ENVIRONMENT='{empty}' is unset"));
        }

        // Strict does not depend on production.
        WithEnv(new() { ["SAWABONA_ENVIRONMENT"] = "development" }, () =>
            Check(Refusal(Cfg(SelfHosted))?.Contains("no trust anchor") == true,
                "SAWABONA_ENVIRONMENT=development: no anchor is still refused"));

        try { Directory.Delete(Root, recursive: true); } catch (IOException) { }
        Console.WriteLine(_failures == 0 ? "trust anchors: all passed" : $"trust anchors: {_failures} FAILED");
        return _failures;
    }
}
