using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Sawabona;

namespace Sawabona.Tests;

/// <summary>
/// The shared conformance vectors, run against this SDK.
///
/// Every Sawabona SDK runs the same file — the engine's
/// <c>tests/conformance/sawabona-sdk/vectors.json</c>, read and not copied,
/// because a copy passes after the contract moves. <c>SAWABONA_VECTORS</c>
/// points at it for a CI job that lays the repositories out differently.
///
/// Three behaviours, all three previously checked by scanning this source for a
/// word: does the file contain <c>proof_version</c>, does it contain
/// <c>LicenseKeyDigest</c>. A constant defined and never used passes that. A
/// field parsed and thrown away passes that.
///
/// These drive the public <c>Validate()</c> against controlled responses.
/// Missing vectors FAIL rather than skip: a conformance test that passes
/// because it could not find its input is the shape this replaces.
/// </summary>
public static class ConformanceTests
{
    static int _failures;

    static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) _failures++;
    }

    static JsonObject LoadVectors()
    {
        string? env = Environment.GetEnvironmentVariable("SAWABONA_VECTORS");
        string path = !string.IsNullOrEmpty(env)
            ? env
            : Path.Combine("..", "..", "..", "..", "sawabona", "tests", "conformance",
                           "sawabona-sdk", "vectors.json");
        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"the shared conformance vectors are not at {Path.GetFullPath(path)}. " +
                "They live in the sawabona repository, checked out beside this one; set SAWABONA_VECTORS.");
        }
        return JsonNode.Parse(File.ReadAllText(path))!.AsObject();
    }

    static string Sha256Hex(string s)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        var sb = new StringBuilder();
        foreach (byte b in digest) sb.Append(b.ToString("x2"));
        return sb.ToString();
    }

    static int FreePort()
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>A listener that answers the challenge, then whatever is queued.</summary>
    sealed class Engine : IDisposable
    {
        readonly HttpListener _listener = new();
        readonly CancellationTokenSource _stop = new();
        public string Url { get; }
        /// What the client submitted to /validate — the version it answered in
        /// is the one thing the proof-version case is about.
        public string Submitted = "";
        /// What /validate answers. Settable, so one engine can grant and then
        /// hand over somebody else's envelope to the same client.
        public volatile string ValidateJson;

        public Engine(string challengeJson, int validateStatus, string validateJson)
        {
            ValidateJson = validateJson;
            Url = $"http://localhost:{FreePort()}/";
            _listener.Prefixes.Add(Url);
            _listener.Start();
            Task.Run(() =>
            {
                while (!_stop.IsCancellationRequested)
                {
                    HttpListenerContext ctx;
                    try { ctx = _listener.GetContext(); } catch (Exception) { return; }
                    bool challenge = ctx.Request.Url!.AbsolutePath.EndsWith("/challenge");
                    if (!challenge)
                    {
                        using var reader = new StreamReader(ctx.Request.InputStream);
                        Submitted = reader.ReadToEnd();
                    }
                    byte[] raw = Encoding.UTF8.GetBytes(challenge ? challengeJson : ValidateJson);
                    ctx.Response.StatusCode = challenge ? 200 : validateStatus;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = raw.Length;
                    ctx.Response.OutputStream.Write(raw, 0, raw.Length);
                    ctx.Response.Close();
                }
            });
        }

        public void Dispose()
        {
            _stop.Cancel();
            try { _listener.Stop(); } catch (Exception) { }
        }
    }

    static Client ClientFor(string url, string cacheDir) => new(new Config
    {
        ServerUrl = url,
        AllowInsecureHttp = true,
        LicenseKey = "CONFORMANCE",
        ProductSlug = "conformance",
        CacheDir = cacheDir,
        AllowUnsignedFallback = true,
        RetryAttempts = 1,
        TimeoutSeconds = 5,
    });

    /// One string, nine languages: a retyped separator is a digest matching nowhere.
    static void BindingDigestMatchesTheVectors(JsonObject v)
    {
        Console.WriteLine("the binding digest is derived the way the vectors say:");
        string key = v["cases"]!["an_entitlement_for_our_own_key_is_accepted"]!
            ["configured_license_key"]!.GetValue<string>();
        string want = Sha256Hex(
            v["license_key_binding_domain"]!.GetValue<string>() + key);
        string got = Entitlement.LicenseKeyDigest(key);
        Check(want == got, $"LicenseKeyDigest matches the vectors (got {got})");
    }

    /// <summary>
    /// The challenge says which version of the exchange is running.
    ///
    /// Two shapes are correct — answer in that version, or refuse BECAUSE of
    /// it. The third, answering silently in the version the client was built
    /// with, is a protocol upgrade reported to the customer as an invalid
    /// licence.
    /// </summary>
    static void ProofVersionReachesTheProof(JsonObject v, string root)
    {
        Console.WriteLine("the advertised proof version reaches the proof, or is why it refused:");
        JsonObject vector = v["cases"]!["proof_version_reaches_the_proof"]!.AsObject();
        long advertised = vector["expect"]!["proof_version_used"]!.GetValue<long>();

        string dir = Path.Combine(root, "pv");
        Directory.CreateDirectory(dir);
        using var engine = new Engine(
            vector["challenge"]!.ToJsonString(), 400,
            "{\"message\":\"stop here\",\"reason\":\"license_expired\"}");

        string? refusal = null;
        try
        {
            using Client c = ClientFor(engine.Url, dir);
            c.Validate();
        }
        catch (Exception e) { refusal = e.Message; }

        if (engine.Submitted.Contains("proof_version"))
        {
            Check(engine.Submitted.Contains($"\"proof_version\":{advertised}")
                  || engine.Submitted.Contains($"\"proof_version\": {advertised}"),
                $"the submitted proof names version {advertised}");
        }
        else
        {
            Check(refusal is not null
                  && (refusal.Contains("proof") || refusal.ToLowerInvariant().Contains("version")
                      || refusal.ToLowerInvariant().Contains("upgrade")),
                $"no proof carried the advertised version, and the refusal says why: {refusal}");
        }
    }

    /// <summary>
    /// license_expired, license_revoked and license_pending_activation share
    /// HTTP 400 and call for three different actions. An SDK that drops the code
    /// leaves one sentence for all three; one that invents "unknown" gives a
    /// client a branch the engine never reaches.
    /// </summary>
    static void RefusalCodeReachesThePublicError(JsonObject v, string root)
    {
        Console.WriteLine("every engine refusal code reaches the public error:");
        JsonArray responses = v["cases"]!["the_engine_refusal_code_reaches_the_public_error"]!
            ["responses"]!.AsArray();
        Check(responses.Count > 0, "the vectors carry refusal responses");

        const string challenge =
            "{\"challenge_id\":\"c\",\"seed\":1,\"ops\":[],\"proof_version\":1," +
            "\"expires_at\":\"2099-01-01T00:00:00Z\"}";

        int i = 0;
        foreach (JsonNode? node in responses)
        {
            JsonObject response = node!.AsObject();
            int status = response["status"]!.GetValue<int>();
            string? wanted = response["expect"]!["reason"]?.GetValue<string>();

            string dir = Path.Combine(root, $"reason-{i++}");
            Directory.CreateDirectory(dir);
            using var engine = new Engine(challenge, status, response["body"]!.ToJsonString());

            LicenseInvalidException? refused = null;
            Exception? other = null;
            try
            {
                using Client c = ClientFor(engine.Url, dir);
                c.Validate();
            }
            catch (LicenseInvalidException e) { refused = e; }
            catch (Exception e) { other = e; }

            if (refused is null)
            {
                Check(false, $"status {status}: got {other?.GetType().Name} " +
                             $"({other?.Message}), want LicenseInvalidException");
                continue;
            }
            Check(refused.Reason == wanted,
                $"status {status}: reason {refused.Reason ?? "null"} " +
                $"(engine said {response["body"]!["reason"]?.GetValue<string>() ?? "nothing"})");
        }
    }

    /// <summary>
    /// Mint one of the two envelopes from the vectors' seed, for THIS machine.
    ///
    /// A device hash is machine-specific, so it cannot live in a shared file;
    /// without ours the device check refuses first and the key case passes for
    /// a reason that has nothing to do with the key. <paramref name="online"/>
    /// adds the two things the online path also compares and the template
    /// cannot carry: the challenge this exchange consumed, and a validity window
    /// that has begun — the template's <c>nbf</c> is the vectors' fixed
    /// <c>now</c>, and this client reads the real clock.
    /// </summary>
    static JsonObject Seal(JsonObject v, string which, string? deviceHash = null,
                           (string ChallengeId, long Now)? online = null)
    {
        var claims = new SortedDictionary<string, JsonNode?>(StringComparer.Ordinal);
        foreach (var kv in v["claims_template"]![which]!.AsObject())
            claims[kv.Key] = kv.Value?.DeepClone();
        if (deviceHash is not null) claims["device_hash"] = deviceHash;
        if (online is (string challengeId, long now))
        {
            claims["challenge_nonce"] = challengeId;
            claims["iat"] = now - 60;
            claims["nbf"] = now - 60;
        }
        // Canonical: sorted keys, no spaces — the bytes the signature covers.
        var sorted = new JsonObject();
        foreach (var kv in claims) sorted[kv.Key] = kv.Value;
        byte[] payload = Encoding.UTF8.GetBytes(sorted.ToJsonString());

        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(
            Convert.FromHexString(v["signing_seed_hex"]!.GetValue<string>()), 0));
        signer.BlockUpdate(payload, 0, payload.Length);
        return new JsonObject
        {
            ["schema_version"] = claims["schema_version"]!.GetValue<int>(),
            ["kid"] = claims["kid"]!.GetValue<string>(),
            ["payload_b64"] = Convert.ToBase64String(payload),
            ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
        };
    }

    /// Unsealed by this machine, the seal must give back the vectors' own
    /// envelopes byte for byte (Ed25519 is deterministic). Otherwise the cases
    /// below would run on an envelope the other SDKs never see.
    static void TheSealReproducesTheVectors(JsonObject v)
    {
        Console.WriteLine("sealing the claims template reproduces the vectors' envelopes:");
        foreach ((string which, string caseName) in new[]
        {
            ("our_key", "an_entitlement_for_our_own_key_is_accepted"),
            ("their_key", "an_entitlement_for_another_key_is_refused"),
        })
        {
            JsonNode want = v["cases"]![caseName]!["envelope"]!;
            Check(JsonNode.DeepEquals(Seal(v, which), want), $"{which}: same payload and signature");
        }
    }

    /// <summary>
    /// The case the key binding exists for, driven through the public
    /// <c>Validate()</c>.
    ///
    /// <para>The engine first grants our own key's envelope — the control, and
    /// the thing that writes a good cache. It then hands the same client an
    /// envelope issued for another key: genuine signature, this product, this
    /// machine, this challenge. A good cache is exactly where a fallback is
    /// tempting and wrong, so the refusal must come without serving it, and
    /// must not leave the transplanted envelope on disk for a later run.</para>
    /// </summary>
    static void AnEntitlementForAnotherKeyIsRefused(JsonObject v, string root)
    {
        Console.WriteLine("an entitlement for another key is refused, one for ours is accepted:");
        JsonObject theirsCase = v["cases"]!["an_entitlement_for_another_key_is_refused"]!.AsObject();
        JsonObject oursCase = v["cases"]!["an_entitlement_for_our_own_key_is_accepted"]!.AsObject();
        string key = theirsCase["configured_license_key"]!.GetValue<string>();
        Check(oursCase["configured_license_key"]!.GetValue<string>() == key,
            "both cases configure the same licence key");
        string slug = v["claims_template"]!["our_key"]!["product_slug"]!.GetValue<string>();
        string device = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");

        const string challengeId = "44444444-4444-4444-4444-444444444444";
        const string challenge =
            "{\"challenge_id\":\"" + challengeId + "\",\"seed\":1,\"ops\":[],\"proof_version\":1," +
            "\"expires_at\":\"2099-01-01T00:00:00Z\"}";
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        JsonObject ours = Seal(v, "our_key", device, (challengeId, now));
        JsonObject theirs = Seal(v, "their_key", device, (challengeId, now));
        string Granted(JsonObject envelope) => new JsonObject
        {
            ["valid"] = true, ["token"] = "fresh", ["features"] = new JsonArray("alpha", "beta"),
            ["expires_at"] = "", ["signed_entitlement"] = envelope,
        }.ToJsonString();

        var pins = new Dictionary<string, string>();
        foreach (var kv in v["trusted_keys"]!.AsObject()) pins[kv.Key] = kv.Value!.GetValue<string>();
        string dir = Path.Combine(root, "transplant");
        Directory.CreateDirectory(dir);
        Client Make(string url) => new(new Config
        {
            ServerUrl = url, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug,
            CacheDir = dir, TrustedKeys = pins, RetryAttempts = 1, TimeoutSeconds = 5,
        });
        JsonObject? Cached() => new Cache(dir, key, device, 72).Load();

        using var engine = new Engine(challenge, 200, Granted(ours));
        using Client client = Make(engine.Url);

        // The control: our own key's envelope, through the same path.
        Validation? accepted = null;
        try { accepted = client.Validate(); }
        catch (Exception e) { Check(false, $"our own key's envelope was refused: {e.GetType().Name}: {e.Message}"); }
        var wantFeatures = new List<string>();
        foreach (JsonNode? f in oursCase["expect"]!["features"]!.AsArray()) wantFeatures.Add(f!.GetValue<string>());
        if (accepted is not null)
        {
            Check(accepted.Valid && accepted.Source == "online", $"our own key is accepted online ({accepted.Source})");
            Check(accepted.Features.SequenceEqual(wantFeatures),
                $"with the signed features ({string.Join(",", accepted.Features)})");
        }

        // A cache that WOULD answer, or the refusal below proves nothing about
        // falling back: it holds our envelope, and an outage serves it.
        Check(JsonNode.DeepEquals(Cached()?["signed_entitlement"], ours),
            "the cache holds our own envelope");
        using (Client offline = Make("http://127.0.0.1:9/"))
        {
            Validation? served = null;
            try { served = offline.Validate(); } catch (Exception) { }
            Check(served?.Source == "cache_fallback",
                $"control: that cache is served during an outage ({served?.Source ?? "not served"})");
        }

        // And now the engine answers with the envelope issued for another key.
        engine.ValidateJson = Granted(theirs);
        Validation? leaked = null;
        LicenseInvalidException? refused = null;
        Exception? other = null;
        try { leaked = client.Validate(); }
        catch (LicenseInvalidException e) { refused = e; }
        catch (Exception e) { other = e; }

        Check(leaked is null, $"the cache is not served in its place ({leaked?.Source ?? "nothing served"})");
        Check(refused is not null,
            $"a LicenseInvalidException is thrown (got {other?.GetType().Name ?? refused?.GetType().Name})");
        Check(refused?.Message.Contains("another licence key") == true,
            $"refused because of the key, not the device or the clock: {refused?.Message ?? other?.Message}");

        // Nothing it left behind may carry the transplanted envelope.
        string theirPayload = theirs["payload_b64"]!.GetValue<string>();
        bool onDisk = false;
        foreach (string f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            onDisk |= File.ReadAllText(f).Contains(theirPayload);
        Check(!onDisk, "the transplanted envelope was not written to the cache");
        Check(!JsonNode.DeepEquals(Cached()?["signed_entitlement"], theirs),
            "the cache does not load the transplanted envelope");
    }

    public static int Run()
    {
        Console.WriteLine("sawabona-sdk-csharp shared conformance vectors:");
        JsonObject v = LoadVectors();
        string root = Path.Combine(Path.GetTempPath(),
            "sawabona-cs-conformance-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(root);
        try
        {
            BindingDigestMatchesTheVectors(v);
            ProofVersionReachesTheProof(v, root);
            RefusalCodeReachesThePublicError(v, root);
            TheSealReproducesTheVectors(v);
            AnEntitlementForAnotherKeyIsRefused(v, root);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch (Exception) { }
        }
        if (_failures > 0)
        {
            Console.WriteLine($"FAILED ({_failures})");
            return 1;
        }
        Console.WriteLine("all passed");
        return 0;
    }
}
