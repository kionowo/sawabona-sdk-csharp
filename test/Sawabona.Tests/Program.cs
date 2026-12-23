using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading;
using Sawabona;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

// --- Multi-process worker mode (cache-lock test) ---
// Re-entry point: `… bumpworker <cacheDir> <licenseKey> <slug> <serverUrl> <n>`.
// Applies <n> usage deltas to the SHARED cache entry through the PUBLIC offline
// TrackUsage path (dead server ⇒ each call buffers one delta), then exits. The
// parent spawns several of these concurrently to prove the inter-process entry
// lock loses/duplicates no delta.
// --- Conformance mode ---
// `… conformance` runs the shared vectors and nothing else, so a parity run
// across the SDKs can invoke exactly that suite.
if (args.Length >= 1 && args[0] == "conformance")
{
    return Sawabona.Tests.ConformanceTests.Run();
}

// `… offline` runs the offline-token KAT alone; the full run includes it too.
if (args.Length >= 1 && args[0] == "offline")
{
    return Sawabona.Tests.OfflineTokenTests.Run() == 0 ? 0 : 1;
}

// `… quota` runs the quota-refusal suite alone; the full run includes it too.
if (args.Length >= 1 && args[0] == "quota")
{
    return Sawabona.Tests.QuotaRefusalTests.Run();
}

// `… billing` runs the server-side billing client's suite alone; the full run
// includes it too. No kernel: billing never computes a proof.
if (args.Length >= 1 && args[0] == "billing")
{
    return Sawabona.Tests.BillingTests.Run();
}

// `… trust` runs the hosted-trust-anchor and production-rule suite alone; the
// full run includes it too.
if (args.Length >= 1 && args[0] == "trust")
{
    return Sawabona.Tests.TrustAnchorTests.Run() == 0 ? 0 : 1;
}

if (args.Length >= 6 && args[0] == "bumpworker")
{
    string wDir = args[1], wKey = args[2], wSlug = args[3], wUrl = args[4];
    int wN = int.Parse(args[5]);
    using var wc = new Client(new Config
    {
        ServerUrl = wUrl, AllowInsecureHttp = true, LicenseKey = wKey, ProductSlug = wSlug, CacheDir = wDir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
    });
    for (int i = 0; i < wN; i++) wc.TrackUsage("evt", 1);
    return 0;
}

// --- Multi-process worker mode (invalidation race) ---
// Re-entry point: `… slowsaver <cacheDir> <licenseKey> <slug> <holdMs>`.
// It is the writer that started BEFORE an authoritative denial and finishes
// after it: it captures the generation, TAKES AND HOLDS the entry lock for
// <holdMs> — long enough that the parent's invalidation gives up waiting for
// it — then releases and tries to publish. The save must be refused, and
// nothing it produced may end up on disk.
if (args.Length >= 5 && args[0] == "slowsaver")
{
    string sDir = args[1], sKey = args[2], sSlug = args[3];
    int holdMs = int.Parse(args[4]);
    string sDh = Crypto.Sha256Hex($"{sSlug}:{Environment.MachineName}");
    var sCache = new Cache(sDir, sKey, sDh, 72);
    string sLock = Path.Combine(sDir, "license_" + Crypto.Sha256Hex(sKey)[..16] + ".lock");

    long captured = sCache.Generation();          // read before the "exchange"
    long capturedEpoch = sCache.LocalEpoch;       // and what THIS process knew
    using (File.Open(sLock, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
    {
        Console.WriteLine("locked");
        Console.Out.Flush();
        Thread.Sleep(holdMs);                  // the parent invalidates in here
    }

    var sInner = new JsonObject
    {
        ["token"] = "the-token-that-was-denied",
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    };
    try
    {
        sCache.Save(sInner, captured, capturedEpoch);
        Console.WriteLine("published");
    }
    catch (CacheInvalidatedException)
    {
        Console.WriteLine("refused");
    }
    Console.Out.Flush();
    return 0;
}

// --- Multi-process worker mode (system proxy) ---
// Re-entry point: `… proxyworker <cacheDir> <engineUrl>`.
// .NET resolves the system proxy ONCE per process, so a variable set from
// inside the test has no effect — the environment has to be in place before
// start-up. The parent spawns this with `http_proxy` pointing at a socket it
// watches, and the client here must not reach it.
if (args.Length >= 3 && args[0] == "proxyworker")
{
    using var pw = new Client(new Config
    {
        ServerUrl = args[2], AllowInsecureHttp = true,
        LicenseKey = "TRANSPORT-GUARD-KEY", ProductSlug = "demo", CacheDir = args[1],
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
    });
    // Every outcome is fine; what is under test is where the bytes went.
    try { pw.Validate(); } catch (Exception) { }
    try { pw.TrackUsage("api_call", 1); } catch (Exception) { }
    return 0;
}

// --- Multi-process worker mode (hold the entry lock) ---
// Re-entry point: `… lockholder <cacheDir> <licenseKey> <holdMs>`.
// Takes the entry lock, says so, holds it past the parent's acquisition
// deadline, and exits. Nothing else: the parent is testing what happens to a
// denial that cannot clean up.
if (args.Length >= 4 && args[0] == "lockholder")
{
    string lkPath = Path.Combine(args[1], "license_" + Crypto.Sha256Hex(args[2])[..16] + ".lock");
    using (File.Open(lkPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
    {
        Console.WriteLine("locked");
        Console.Out.Flush();
        Thread.Sleep(int.Parse(args[3]));
    }
    return 0;
}

// --- Multi-process worker mode (concurrent invalidators) ---
// Re-entry point: `… invalidator <cacheDir> <licenseKey> <slug>`.
// One denial, in its own process, so several of them really do read and write
// the marker at the same moment rather than taking turns on one thread.
if (args.Length >= 4 && args[0] == "invalidator")
{
    string iDh = Crypto.Sha256Hex($"{args[3]}:{Environment.MachineName}");
    new Cache(args[1], args[2], iDh, 72).Invalidate();
    return 0;
}

// Verifiable offline tests: KAT proof parity through P/Invoke + offline client paths.
int fails = 0;
void Check(bool cond, string msg)
{
    if (cond) Console.WriteLine("  ok: " + msg);
    else { Console.WriteLine("  FAIL: " + msg); fails++; }
}

// The idempotency keys of the buckets buffered for `evt` in a loaded entry.
List<string> KeysOf(JsonObject? inner, string evt)
{
    var keys = new List<string>();
    if ((inner?["usage_deltas"] as JsonObject)?[evt] is JsonArray list)
        foreach (JsonNode? n in list)
            if (n?["idempotency_key"]?.GetValue<string>() is string k) keys.Add(k);
    return keys;
}

// {idempotency_key -> units} of the buckets taken for `evt`.
Dictionary<string, long> ByKey(IReadOnlyDictionary<string, IReadOnlyList<BufferedDelta>> taken, string evt)
{
    var byKey = new Dictionary<string, long>();
    if (taken.TryGetValue(evt, out var buckets))
        foreach (BufferedDelta b in buckets) byKey[b.IdempotencyKey] = b.Units;
    return byKey;
}

JsonObject SeedToken(string token, params string[] features) => new JsonObject
{
    ["token"] = token,
    ["features"] = new JsonArray(Array.ConvertAll(features, f => (JsonNode?)JsonValue.Create(f))),
    ["expires_at"] = "",
    ["usage_deltas"] = new JsonObject(),
    ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
};

// A raw HTTP/1.1 server, one request per connection. `handle(path, body)`
// answers (status, body, drop); drop closes the socket with NO response, which
// is a true lost answer (HttpListener.Abort() would flush a default 200).
(string Url, System.Net.Sockets.TcpListener Listener, System.Threading.Tasks.Task Loop) RawServer(
    Func<string, string, (int Status, string Body, bool Drop)> handle)
{
    var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    l.Start();
    int port = ((System.Net.IPEndPoint)l.LocalEndpoint).Port;
    var loop = System.Threading.Tasks.Task.Run(() =>
    {
        while (true)
        {
            System.Net.Sockets.TcpClient conn;
            try { conn = l.AcceptTcpClient(); }
            catch { break; } // listener stopped
            try
            {
                using (conn)
                using (var ns = conn.GetStream())
                {
                    var hbuf = new List<byte>();
                    var one = new byte[1];
                    while (!(hbuf.Count >= 4 && hbuf[^4] == 13 && hbuf[^3] == 10 && hbuf[^2] == 13 && hbuf[^1] == 10))
                    {
                        if (ns.Read(one, 0, 1) <= 0) break;
                        hbuf.Add(one[0]);
                    }
                    string headers = System.Text.Encoding.ASCII.GetString(hbuf.ToArray());
                    string[] requestLine = headers.Split("\r\n")[0].Split(' ');
                    string path = requestLine.Length > 1 ? requestLine[1] : "";
                    int contentLength = 0;
                    foreach (string line in headers.Split("\r\n"))
                        if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                            contentLength = int.Parse(line["Content-Length:".Length..].Trim());
                    var body = new byte[contentLength];
                    int got = 0;
                    while (got < contentLength)
                    {
                        int n = ns.Read(body, got, contentLength - got);
                        if (n <= 0) break;
                        got += n;
                    }
                    var (status, resp, drop) = handle(path, System.Text.Encoding.UTF8.GetString(body, 0, got));
                    if (drop) continue;
                    byte[] payload = System.Text.Encoding.UTF8.GetBytes(resp);
                    byte[] head = System.Text.Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n");
                    ns.Write(head, 0, head.Length);
                    ns.Write(payload, 0, payload.Length);
                    ns.Flush();
                }
            }
            catch (IOException) { /* the client went away; next connection */ }
        }
    });
    return ($"http://localhost:{port}/", l, loop);
}

// --- Signed entitlement KAT (cross-impl parity anchor) ---
// Same envelope + public key the engine and every other SDK verify
// (see ../../sawabona/docs/security/entitlement_kat.json).
{
    const string pubKey = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    const string kid = "ed25519-catalog-1";
    const string payload = "eyJzY2hlbWFfdmVyc2lvbiI6MSwidG9rZW5fdHlwZSI6ImVudGl0bGVtZW50X3YxIiwia2lkIjoiZWQyNTUxOS1jYXRhbG9nLTEiLCJsaWNlbnNlX2lkIjoiMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTExIiwidGVuYW50X2lkIjoidGVuYW50LWFiYyIsInByb2R1Y3Rfc2x1ZyI6IndpZGdldCIsInBsYW4iOiJoYXJtb255IiwicGxhbl9uYW1lIjoiSGFybW9ueSIsImZlYXR1cmVzIjpbImhhcm1vbnkiXSwiZGV2aWNlX2hhc2giOiJkZXZpY2UtaGFzaC14eXoiLCJjaGFsbGVuZ2Vfbm9uY2UiOiJjaGFsbGVuZ2UtMTIzIiwianRpIjoianRpLTAwMDEiLCJpYXQiOjE3ODEyNTg0MDAsIm5iZiI6MTc4MTI1ODQwMCwiZXhwIjoxNzgxNDMxMjAwfQ==";
    const string signature = "DFLcY+1xz7AvafUgl4+L1b7FT4Fk4nSge4huX61HC7OTPzg9bbNIBVQiK4x2rv09KxtdHBs7ulPEQc8wAxfFBQ==";
    const long iat = 1781258400, exp = 1781431200, now = iat + 3600;

    JsonObject Envelope() => new()
    {
        ["schema_version"] = 1, ["kid"] = kid, ["payload_b64"] = payload, ["signature"] = signature,
    };
    var keys = Entitlement.TrustedKeys.FromPins(new Dictionary<string, string> { [kid] = pubKey });
    bool Denied(Action a) { try { a(); return false; } catch (LicenseInvalidException) { return true; } }

    var ec = Entitlement.Verify(Envelope(), keys, now);
    Check(ec.LicenseId == "11111111-1111-1111-1111-111111111111", "entitlement: license_id");
    Check(ec.TenantId == "tenant-abc" && ec.ProductSlug == "widget", "entitlement: tenant/product");
    Check(ec.Plan == "harmony" && ec.PlanName == "Harmony", "entitlement: plan/name");
    Check(ec.Features.Count == 1 && ec.Features[0] == "harmony", "entitlement: features");
    Check(ec.DeviceHash == "device-hash-xyz", "entitlement: device_hash");

    Check(Denied(() => { var e = Envelope(); var p = payload.ToCharArray(); p[10] = p[10] == 'B' ? 'A' : 'B'; e["payload_b64"] = new string(p); Entitlement.Verify(e, keys, now); }), "entitlement: tampered payload denied");
    // A genuinely valid but different key (tests signature mismatch, not key rejection).
    Check(Denied(() => Entitlement.Verify(Envelope(), Entitlement.TrustedKeys.FromPins(new Dictionary<string, string> { [kid] = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=" }), now)), "entitlement: wrong key denied");
    Check(Denied(() => Entitlement.Verify(Envelope(), Entitlement.TrustedKeys.FromPins(new Dictionary<string, string> { ["other-kid"] = pubKey }), now)), "entitlement: unknown kid denied");
    Check(Denied(() => Entitlement.Verify(Envelope(), new Entitlement.TrustedKeys(), now)), "entitlement: empty keyset denied");
    Check(Denied(() => Entitlement.Verify(Envelope(), keys, exp + 1)), "entitlement: expired denied");
    Check(Denied(() => Entitlement.Verify(Envelope(), keys, iat - 1)), "entitlement: not-yet-valid denied");
    Check(Denied(() => { var e = Envelope(); e["schema_version"] = 2; Entitlement.Verify(e, keys, now); }), "entitlement: schema mismatch denied");
    Check(Denied(() => Entitlement.Verify(JsonValue.Create("nope"), keys, now)), "entitlement: non-object denied");
}

// --- plan vs tier: two different facts, on every path ---
// Sawabona stores both on the plan row: `slug` identifies the PRODUCT's plan
// ("kk_harmony"), `tier` is the commercial level ("tier2") that every product
// shares at that rank — widget_harmony, litatoli_harmony and pimatika_harmony
// are all tier2. A consumer keyed by slug cannot work from the level alone: it
// sees "tier2" and cannot tell which product's plan the licence holds.
//
// This SDK resolves a licence on FOUR paths, and the level must appear on all
// of them; wiring one would produce a client whose tier appears or vanishes
// depending on connectivity, which is harder to diagnose than the bug it
// replaces.
{
    var v = new Validation(true, "success", "t", Array.Empty<string>(), "online",
        "kk_harmony", "tier2", "Kumbukumbu HARMONY", -1, -1);
    Check(v.Plan == "kk_harmony" && v.Tier == "tier2", "plan/tier: carried independently");
    Check(v.Plan != v.Tier, "plan/tier: collapsing the two loses the product dimension");

    var u = new Validation(true, "success", "t", Array.Empty<string>(), "online",
        "kk_harmony", null, "Kumbukumbu HARMONY", -1, -1);
    Check(u.Tier is null, "plan/tier: an absent tier is null (unknown), not inferred");

    // Guard against wiring some paths and forgetting others.
    string clientSrc = File.ReadAllText(Path.Combine(
        AppContext.BaseDirectory, "..", "..", "..", "..", "..",
        "src", "Sawabona", "Client.cs"));
    Check(clientSrc.Contains("tier = signed.Tier;"),
        "plan/tier: the online signed-envelope path carries the tier");
    Check(clientSrc.Contains("tier = OptionalString(claims, \"tier\", \"JWT claim\");"),
        "plan/tier: the online JWT-fallback path carries the tier");
    Check(clientSrc.Contains("string? tier = StringField(e, \"tier\");"),
        "plan/tier: the offline plain-cache path carries the tier");
    Check(clientSrc.Contains("tier = claims.Tier;"),
        "plan/tier: the offline cached-signed-envelope path carries the tier");
    Check(clientSrc.Contains("inner[\"tier\"] = tier;"),
        "plan/tier: the tier is persisted so it survives going offline");
}

const string expectedKatGpvHex = "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

// KAT
var r = Proof.Compute("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
    7654321UL, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]", Proof.Version, true);
string hex = Convert.ToHexString(Convert.FromBase64String(r.Gpv!)).ToLowerInvariant();
Check(hex == expectedKatGpvHex, "KAT GPV proof matches golden vector");

// requireGpv=false → no gpv
var r2 = Proof.Compute("SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001",
    7654321UL, "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]", Proof.Version, false);
Check(r2.Proof.Length > 0 && r2.Gpv is null, "no GPV when requireGpv=false");

// bad config throws
bool threw = false;
try { _ = new Client(new Config { ServerUrl = "", LicenseKey = "", ProductSlug = "" }); }
catch (SawabonaException) { threw = true; }
Check(threw, "bad config throws SawabonaException");

// offline client: no cache → quota denies, no features.
// AllowUnsignedFallback=true: no key is pinned here, so require-signed mode
// would (correctly) refuse to construct this cache-capable client.
using var c = new Client(new Config
{
    ServerUrl = "http://localhost:9/", AllowInsecureHttp = true,
    LicenseKey = "TEST-LICENSE-KEY",
    ProductSlug = "demo",
    CacheDir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sawabona-csharp-test-cache"),
    AllowUnsignedFallback = true,
});
Check(!c.CheckQuota("api_call", 1), "no cache → quota denied");
Check(!c.HasFeature("anything"), "no validation → no features");

// ------------------------------------------------------------------
// C2 — require a trust anchor, everywhere (unsigned cache off)
// ------------------------------------------------------------------
{
    const string kid2 = "ed25519-catalog-1";
    const string pub2 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c2-" + Guid.NewGuid().ToString("N"));

    // Construction with no trust anchor in require-signed mode must fail.
    bool guardThrew = false;
    try { _ = new Client(new Config { ServerUrl = "https://x/", LicenseKey = "k", ProductSlug = "p", CacheDir = dir }); }
    catch (SawabonaException) { guardThrew = true; }
    Check(guardThrew, "no trust anchor + require-signed → construction fails");

    // Explicit unsigned opt-in constructs fine.
    bool okUnsigned = false;
    try { using var u = new Client(new Config { ServerUrl = "https://x/", LicenseKey = "k", ProductSlug = "p", CacheDir = dir, AllowUnsignedFallback = true }); okUnsigned = true; }
    catch (SawabonaException) { }
    Check(okUnsigned, "AllowUnsignedFallback=true constructs unsigned client");

    // A pinned key constructs a require-signed client.
    bool okPinned = false;
    try { using var pk = new Client(new Config { ServerUrl = "https://x/", LicenseKey = "k", ProductSlug = "p", CacheDir = dir, TrustedKeys = new Dictionary<string, string> { [kid2] = pub2 } }); okPinned = true; }
    catch (SawabonaException) { }
    Check(okPinned, "pinned key constructs require-signed client");

    // A forged UNSIGNED cache entry (no signed_entitlement; only the forgeable
    // HMAC seal) must be REJECTED — not served — when a key is pinned, and the
    // entry must be invalidated.
    string key2 = "FORGED-LICENSE", slug2 = "demo2";
    string dh2 = Crypto.Sha256Hex($"{slug2}:{Environment.MachineName}");
    var seedCache = new Cache(dir, key2, dh2, 72);
    seedCache.Save(new JsonObject
    {
        ["token"] = "forged.header.payload",
        ["features"] = new JsonArray("premium"),
        ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    Check(seedCache.Load() is not null, "forged unsigned entry seeded");

    using var pc = new Client(new Config
    {
        ServerUrl = "http://localhost:9/", AllowInsecureHttp = true, LicenseKey = key2, ProductSlug = slug2, CacheDir = dir,
        TrustedKeys = new Dictionary<string, string> { [kid2] = pub2 }, RetryAttempts = 1, TimeoutSeconds = 2,
    });
    bool served = false, rejected = false;
    try { served = pc.Validate().Valid; } catch (SawabonaException) { rejected = true; }
    Check(rejected && !served, "unsigned cache rejected when key pinned (not served)");
    Check(new Cache(dir, key2, dh2, 72).Load() is null, "rejected unsigned entry invalidated");

    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C2b — separate the ONLINE unsigned-rollout flag from the OFFLINE-cache
// authorization: AllowUnsignedFallback must NOT serve an unsigned offline
// cache; only the distinct dev-only AllowInsecureOfflineCache does (non-prod).
// ------------------------------------------------------------------
{
    const string kidC = "ed25519-catalog-1";
    const string pubC = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    var pin = new Dictionary<string, string> { [kidC] = pubC };
    const string deadUrl = "http://localhost:9/";

    // Seed an UNSIGNED cache entry (no signed_entitlement; only the forgeable
    // HMAC seal) so the offline gate has an unsigned entry to (dis)allow.
    void SeedUnsigned(string dir, string key, string slug)
    {
        string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
        new Cache(dir, key, dh, 72).Save(new JsonObject
        {
            ["token"] = "unsigned.e30.sig",
            ["features"] = new JsonArray("premium"),
            ["expires_at"] = "",
            ["usage_deltas"] = new JsonObject(),
            ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        });
    }

    // (A) Online rollout flag (AllowUnsignedFallback) must NOT serve the offline
    // cache — even with a key pinned — and must invalidate the unsigned entry.
    {
        string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c2b-A-" + Guid.NewGuid().ToString("N"));
        string key = "ROLLOUT-KEY", slug = "demoA";
        SeedUnsigned(dir, key, slug);
        using var cli = new Client(new Config
        {
            ServerUrl = deadUrl, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
            TrustedKeys = pin, AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
        });
        bool served = false, rejected = false;
        try { served = cli.Validate().Valid; } catch (SawabonaException) { rejected = true; }
        Check(rejected && !served, "C2b: AllowUnsignedFallback does NOT serve unsigned offline cache");
        string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
        Check(new Cache(dir, key, dh, 72).Load() is null, "C2b: rollout-flag refused unsigned cache invalidated");
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }

    // (B) Dev flag (AllowInsecureOfflineCache) serves an unsigned offline cache
    // in a NON-production environment.
    {
        string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c2b-B-" + Guid.NewGuid().ToString("N"));
        string key = "DEVFLAG-KEY", slug = "demoB";
        SeedUnsigned(dir, key, slug);
        using var cli = new Client(new Config
        {
            ServerUrl = deadUrl, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
            TrustedKeys = pin, AllowInsecureOfflineCache = true, RetryAttempts = 1, TimeoutSeconds = 2,
        });
        Validation? v = null;
        try { v = cli.Validate(); } catch (SawabonaException) { }
        Check(v is not null && v.Valid && v.Source == "cache_fallback",
            "C2b: AllowInsecureOfflineCache serves unsigned offline cache (non-prod)");
        Check(v is not null && v.HasFeature("premium"), "C2b: dev-flag served cache exposes its features");
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }

    // (B2) Dev flag refuses a cached token whose payload cannot be read: it
    // cannot be dated, so it is not served (same as Go and C).
    {
        string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c2b-B2-" + Guid.NewGuid().ToString("N"));
        string key = "DEVFLAG-KEY", slug = "demoB2";
        string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
        new Cache(dir, key, dh, 72).Save(new JsonObject
        {
            ["token"] = "unsigned.%%%.sig",
            ["features"] = new JsonArray("premium"),
            ["expires_at"] = "",
            ["usage_deltas"] = new JsonObject(),
            ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        });
        using var cli = new Client(new Config
        {
            ServerUrl = deadUrl, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
            TrustedKeys = pin, AllowInsecureOfflineCache = true, RetryAttempts = 1, TimeoutSeconds = 2,
        });
        Validation? v = null;
        try { v = cli.Validate(); } catch (SawabonaException) { }
        Check(v is null || !v.Valid, "C2b: dev-flag refuses an undecodable cached token");
        Check(!cli.HasFeature("premium"), "C2b: refused undecodable token grants nothing");
        Check(new Cache(dir, key, dh, 72).Load() is null, "C2b: refused undecodable token is removed");
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }

    // (C) Dev flag is refused in production (constructor throws).
    {
        string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c2b-C-" + Guid.NewGuid().ToString("N"));
        string? prior = Environment.GetEnvironmentVariable("SAWABONA_ENVIRONMENT");
        Environment.SetEnvironmentVariable("SAWABONA_ENVIRONMENT", "production");
        bool prodThrew = false;
        try
        {
            using var _ = new Client(new Config
            {
                ServerUrl = "https://x/", LicenseKey = "k", ProductSlug = "p", CacheDir = dir,
                TrustedKeys = pin, AllowInsecureOfflineCache = true,
            });
        }
        catch (SawabonaException) { prodThrew = true; }
        Environment.SetEnvironmentVariable("SAWABONA_ENVIRONMENT", prior);
        Check(prodThrew, "C2b: AllowInsecureOfflineCache refused in production (constructor throws)");
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }
}

// ------------------------------------------------------------------
// C9 — multi-process inter-process entry lock: no delta lost/duplicated
// ------------------------------------------------------------------
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c9-" + Guid.NewGuid().ToString("N"));
    const string key = "MULTIPROC-LICENSE", slug = "demo9", deadUrl = "http://localhost:9/";
    const int workers = 4, perWorker = 50;
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");

    // Seed the shared entry so BumpDelta (which no-ops on a missing entry) has
    // something to accumulate into.
    new Cache(dir, key, dh, 72).Save(new JsonObject
    {
        ["token"] = "seed.header.payload",
        ["features"] = new JsonArray(),
        ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });

    string selfDll = System.Reflection.Assembly.GetEntryAssembly()!.Location;
    var procs = new List<Process>();
    for (int i = 0; i < workers; i++)
    {
        var psi = new ProcessStartInfo("dotnet") { UseShellExecute = false };
        psi.ArgumentList.Add(selfDll);
        psi.ArgumentList.Add("bumpworker");
        psi.ArgumentList.Add(dir);
        psi.ArgumentList.Add(key);
        psi.ArgumentList.Add(slug);
        psi.ArgumentList.Add(deadUrl);
        psi.ArgumentList.Add(perWorker.ToString());
        procs.Add(Process.Start(psi)!);
    }
    bool allExited0 = true;
    foreach (var p in procs) { p.WaitForExit(); allExited0 &= p.ExitCode == 0; }
    Check(allExited0, "C9 multiproc: all worker processes exited 0");

    JsonObject? final = new Cache(dir, key, dh, 72).Load();
    Check(final is not null, "C9 multiproc: cache file still parseable after concurrent writes");
    long total = final is null
        ? -1
        : Cache.BufferedUnits(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt");
    Check(total == workers * perWorker, $"C9 multiproc: all deltas accounted ({total} == {workers * perWorker})");

    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C4 — offline usage take-and-clear + replay + rebuffer: on reconnect a
// successful call replays every buffered unit EXACTLY ONCE and empties the
// buffer; a token refresh does not drop buffered deltas.
// ------------------------------------------------------------------
{
    // A local HTTP server that 200s POST /api/v1/licenses/usage and sums units.
    var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    probe.Start();
    int port = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
    probe.Stop();
    string baseUrl = $"http://localhost:{port}/";
    const string usagePath = "/api/v1/licenses/usage";

    long totalUnits = 0;
    int usageRequests = 0;
    var listener = new System.Net.HttpListener();
    listener.Prefixes.Add(baseUrl);
    listener.Start();
    var srvTask = System.Threading.Tasks.Task.Run(() =>
    {
        while (true)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch { break; } // listener stopped
            string reqBody;
            using (var sr = new StreamReader(ctx.Request.InputStream)) reqBody = sr.ReadToEnd();
            if (ctx.Request.Url!.AbsolutePath == usagePath && ctx.Request.HttpMethod == "POST")
            {
                long units = (JsonNode.Parse(reqBody) as JsonObject)?["units"]?.GetValue<long>() ?? 0;
                System.Threading.Interlocked.Add(ref totalUnits, units);
                System.Threading.Interlocked.Increment(ref usageRequests);
                byte[] ok = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"ok\"}");
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentLength64 = ok.Length;
                ctx.Response.OutputStream.Write(ok, 0, ok.Length);
            }
            else { ctx.Response.StatusCode = 404; }
            ctx.Response.Close();
        }
    });

    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c4-" + Guid.NewGuid().ToString("N"));
    const string key = "REPLAY-LICENSE", slug = "demo4";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");

    // Seed a cache entry carrying a bearer token so offline buffering + replay work.
    new Cache(dir, key, dh, 72).Save(new JsonObject
    {
        ["token"] = "seed.header.payload",
        ["features"] = new JsonArray(),
        ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });

    // Phase 1 — OFFLINE: buffer N usage events against a dead server.
    const int offlineN = 5;
    using (var offline = new Client(new Config
    {
        ServerUrl = "http://localhost:9/", AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
    }))
    {
        for (int i = 0; i < offlineN; i++) Check(offline.TrackUsage("evt", 1).Offline, "offline usage recorded locally");
    }
    long buffered = Cache.BufferedUnits(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt");
    Check(buffered == offlineN, $"offline usage buffered ({buffered} == {offlineN})");

    // Phase 2 — RECONNECT: a single successful call replays every buffered unit
    // exactly once and sends the live event; the buffer empties.
    using (var online = new Client(new Config
    {
        ServerUrl = baseUrl, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    }))
    {
        Check(!online.TrackUsage("evt", 1).Offline, "reconnect live usage call succeeded (not offline)");
    }

    long afterBuffer = Cache.BufferedUnits(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt");
    Check(afterBuffer == 0, $"buffer emptied after replay ({afterBuffer} == 0)");
    long got = System.Threading.Interlocked.Read(ref totalUnits);
    // offlineN replayed + 1 live == exactly once (double-send would give 2N+1, a drop < N+1).
    Check(got == offlineN + 1, $"exactly-once — server got every buffered unit + the live one ({got} == {offlineN + 1})");

    listener.Stop();
    try { srvTask.Wait(2000); } catch { }
    listener.Close();
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// C4b — a token refresh (Cache.Save with a fresh token + empty delta map) must
// NOT drop buffered deltas: Save merges prior deltas under the entry lock.
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c4b-" + Guid.NewGuid().ToString("N"));
    const string key = "REFRESH-LICENSE", slug = "demo4b";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    var cache = new Cache(dir, key, dh, 72);
    cache.Save(new JsonObject
    {
        ["token"] = "old.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(), ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    cache.BumpDelta("evt", 3);
    cache.BumpDelta("other", 2);
    // Simulate validate() persisting a fresh token whose inner carries no deltas.
    cache.Save(new JsonObject
    {
        ["token"] = "new.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(), ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    JsonObject? reloaded = new Cache(dir, key, dh, 72).Load();
    Check(reloaded?["token"]?.GetValue<string>() == "new.header.payload", "C4b: token refreshed");
    JsonObject buffered = new Cache(dir, key, dh, 72).AllBufferedDeltas();
    long e1 = Cache.BufferedUnits(buffered, "evt"), e2 = Cache.BufferedUnits(buffered, "other");
    Check(e1 == 3 && e2 == 2, $"C4b: buffered deltas preserved across token refresh (evt={e1}, other={e2})");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C3 — stable idempotency key so a LOST RESPONSE can't re-bill offline usage.
// Fault injection: the server COMMITS the increment then DROPS the response on
// the first POST (client sees a transport error, re-buffers), and DEDUPES any
// later POST carrying the same idempotency_key. A buffered delta must be
// recorded EXACTLY ONCE across the drop + retry.
// ------------------------------------------------------------------
{
    // Raw TCP HTTP/1.1 server so we can model a TRUE lost response: on the first
    // POST it COMMITS the increment then CLOSES the socket with NO HTTP response,
    // which makes the client's send throw a transport error (a plain
    // HttpListener.Abort() flushes a default 200 the client would accept as
    // success — that would not exercise the retry path at all). Every later POST
    // DEDUPES by idempotency_key: a repeat returns the original result WITHOUT
    // incrementing. One request per connection (Connection: close).
    var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    listener.Start();
    int port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
    string baseUrl = $"http://localhost:{port}/";

    var gate = new object();
    int attempt = 0;
    long recordedTotal = 0;
    string? firstDroppedKey = null;
    var recorded = new Dictionary<string, long>();       // key -> units recorded (dedup store)
    var incrementCount = new Dictionary<string, int>();  // key -> times it actually incremented
    var postsPerKey = new Dictionary<string, int>();     // key -> times POSTed (drop + retries)

    var srvTask = System.Threading.Tasks.Task.Run(() =>
    {
        while (true)
        {
            System.Net.Sockets.TcpClient conn;
            try { conn = listener.AcceptTcpClient(); }
            catch { break; } // listener stopped
            using (conn)
            using (var ns = conn.GetStream())
            {
                // Read request headers up to the CRLFCRLF terminator.
                var hbuf = new List<byte>();
                var one = new byte[1];
                while (!(hbuf.Count >= 4 && hbuf[^4] == 13 && hbuf[^3] == 10 && hbuf[^2] == 13 && hbuf[^1] == 10))
                {
                    int n = ns.Read(one, 0, 1);
                    if (n <= 0) break;
                    hbuf.Add(one[0]);
                }
                string headers = System.Text.Encoding.ASCII.GetString(hbuf.ToArray());
                int contentLength = 0;
                foreach (string line in headers.Split("\r\n"))
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        contentLength = int.Parse(line["Content-Length:".Length..].Trim());
                var body = new byte[contentLength];
                int gotBytes = 0;
                while (gotBytes < contentLength)
                {
                    int n = ns.Read(body, gotBytes, contentLength - gotBytes);
                    if (n <= 0) break;
                    gotBytes += n;
                }
                var jo = JsonNode.Parse(System.Text.Encoding.UTF8.GetString(body, 0, gotBytes)) as JsonObject;
                long units = jo?["units"]?.GetValue<long>() ?? 0;
                string? ik = jo?["idempotency_key"]?.GetValue<string>();
                bool drop = false;
                lock (gate)
                {
                    int a = ++attempt;
                    if (ik is not null)
                        postsPerKey[ik] = (postsPerKey.TryGetValue(ik, out int pc) ? pc : 0) + 1;
                    bool seen = ik is not null && recorded.ContainsKey(ik);
                    if (!seen)
                    {
                        // COMMIT the increment (records the key in the same step).
                        if (ik is not null)
                        {
                            recorded[ik] = units;
                            incrementCount[ik] = (incrementCount.TryGetValue(ik, out int c) ? c : 0) + 1;
                        }
                        recordedTotal += units;
                    }
                    // else: repeat key -> return original result WITHOUT incrementing.
                    if (a == 1) { firstDroppedKey = ik; drop = true; } // committed above, now lose the response
                }
                if (drop) continue; // dispose closes the socket with no response -> client transport error
                byte[] payload = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"ok\"}");
                byte[] head = System.Text.Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                    payload.Length + "\r\nConnection: close\r\n\r\n");
                ns.Write(head, 0, head.Length);
                ns.Write(payload, 0, payload.Length);
                ns.Flush();
            }
        }
    });

    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c3-" + Guid.NewGuid().ToString("N"));
    const string key = "IDEM-LICENSE", slug = "demo3";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");

    // Seed a cache entry with a bearer token so offline buffering + replay work.
    new Cache(dir, key, dh, 72).Save(new JsonObject
    {
        ["token"] = "seed.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });

    // Phase 1 — OFFLINE: buffer a single 3-unit delta against a dead server.
    using (var offline = new Client(new Config
    {
        ServerUrl = "http://localhost:9/", AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
    }))
    {
        Check(offline.TrackUsage("evt", 3).Offline, "offline delta buffered");
    }

    // Phase 2 — RECONNECT: first replay POST commits-then-drops (transport error),
    // the SDK re-buffers under the SAME key; the live event POST succeeds.
    using (var online = new Client(new Config
    {
        ServerUrl = baseUrl, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    }))
    {
        online.TrackUsage("evt", 1);
        // Phase 3 — RETRY: the re-buffered delta is replayed again with its SAME
        // key; the server dedupes it (no second increment); the buffer empties.
        online.TrackUsage("evt", 1);
    }

    string k = firstDroppedKey ?? "";
    int postsForKey = postsPerKey.TryGetValue(k, out int pcOut) ? pcOut : 0;
    int incForKey = incrementCount.TryGetValue(k, out int icOut) ? icOut : 0;
    long unitsForKey = recorded.TryGetValue(k, out long ruOut) ? ruOut : -1;
    Check(k.Length > 0, "server saw an idempotency_key on the replay POST");
    Check(postsForKey >= 2,
        $"buffered delta POSTed at least twice — drop + retry ({postsForKey})");
    Check(incForKey == 1,
        $"buffered delta recorded EXACTLY ONCE across lost-response retry ({incForKey} == 1)");
    Check(unitsForKey == 3,
        $"recorded units for the buffered delta == 3 ({unitsForKey})");
    long afterBuffer = Cache.BufferedUnits(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt");
    Check(afterBuffer == 0, $"buffer emptied after dedup retry ({afterBuffer} == 0)");
    Check(recordedTotal == 5, $"server counted each unit once — 3 buffered + 2 live ({recordedTotal} == 5)");

    listener.Stop();
    try { srvTask.Wait(2000); } catch { }
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// C3b — distinct buffered deltas (different event types) get DISTINCT keys.
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c3b-" + Guid.NewGuid().ToString("N"));
    const string key = "IDEM-DISTINCT", slug = "demo3b";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    new Cache(dir, key, dh, 72).Save(new JsonObject
    {
        ["token"] = "seed.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    using (var offline = new Client(new Config
    {
        ServerUrl = "http://localhost:9/", AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 2,
    }))
    {
        offline.TrackUsage("a", 1);
        offline.TrackUsage("b", 1);
    }
    JsonObject? loadedB = new Cache(dir, key, dh, 72).AllBufferedDeltas();
    string? ka = KeysOf(loadedB, "a") is [var onlyA] ? onlyA : null;
    string? kb = KeysOf(loadedB, "b") is [var onlyB] ? onlyB : null;
    Check(ka is { Length: > 0 } && kb is { Length: > 0 } && ka != kb,
        $"C3b: distinct deltas get distinct idempotency keys (a={ka?[..Math.Min(6, ka.Length)]}, b={kb?[..Math.Min(6, kb.Length)]})");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// C3c — a token refresh preserves the buffered delta's idempotency key VERBATIM.
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c3c-" + Guid.NewGuid().ToString("N"));
    const string key = "IDEM-REFRESH", slug = "demo3c";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    var cache = new Cache(dir, key, dh, 72);
    cache.Save(new JsonObject
    {
        ["token"] = "old.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    cache.BumpDelta("evt", 2); // mints a stable key for the bucket
    string? before = KeysOf(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt") is [var kBefore] ? kBefore : null;
    // Simulate validate() persisting a fresh token whose inner carries no deltas.
    cache.Save(new JsonObject
    {
        ["token"] = "new.header.payload", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    string? after = KeysOf(new Cache(dir, key, dh, 72).AllBufferedDeltas(), "evt") is [var kAfter] ? kAfter : null;
    Check(before is { Length: > 0 } && before == after,
        $"C3c: token refresh preserves the buffered delta's idempotency key (before==after: {before == after})");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C4c — ported from sawabona-sdk-ts/test/concurrent_replay.test.ts (cache level).
// One bucket per event type meant a lost replay of key A, re-buffered after new
// usage of the same event arrived under key B, merged into B's bucket: A was
// dropped or charged twice. Each event type now holds a list of buckets.
// ------------------------------------------------------------------
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c4c-" + Guid.NewGuid().ToString("N"));
    const string key = "CREPLAY-CACHE", slug = "demo4c";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    var cache = new Cache(dir, key, dh, 72);
    cache.Save(SeedToken("t"));

    cache.BumpDelta("api", 5, "A");
    var taken = cache.TakeUsageDeltas();
    Check(taken.TryGetValue("api", out var t1) && t1.Count == 1 && t1[0].Units == 5 && t1[0].IdempotencyKey == "A",
        "C4c: take pulls out bucket A=5");

    cache.BumpDelta("api", 3, "B"); // new same-event usage while A's replay is in flight
    cache.BumpDelta("api", 5, "A"); // A's answer was lost: re-buffered verbatim

    var after = ByKey(new Cache(dir, key, dh, 72).TakeUsageDeltas(), "api");
    Check(after.Count == 2 && after.GetValueOrDefault("A") == 5 && after.GetValueOrDefault("B") == 3,
        $"C4c: two buckets, no cross-key merge — A stays 5 (not 8), B stays 3 ({string.Join(",", after)})");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C4d — ported from concurrent_replay.test.ts (end to end). The server commits
// key A and drops the answer while new usage of the same event (key B) arrives.
// On the next flush A dedupes and B commits once: never one POST of 8 units,
// never a double charge.
// ------------------------------------------------------------------
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c4d-" + Guid.NewGuid().ToString("N"));
    const string key = "CREPLAY-E2E", slug = "demo4d";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    new Cache(dir, key, dh, 72).Save(SeedToken("t"));
    new Cache(dir, key, dh, 72).BumpDelta("api", 5, "A");

    var gate = new object();
    var recorded = new Dictionary<string, long>();
    var commits = new List<(string Key, long Units)>();
    var bodies = new List<long>();
    bool injectedB = false;
    var (url, listener, loop) = RawServer((path, body) =>
    {
        if (path != "/api/v1/licenses/usage") return (404, "{}", false);
        var jo = JsonNode.Parse(body) as JsonObject;
        long units = jo?["units"]?.GetValue<long>() ?? 0;
        string ik = jo?["idempotency_key"]?.GetValue<string>() ?? "";
        lock (gate)
        {
            bodies.Add(units);
            if (recorded.ContainsKey(ik)) return (200, "{\"status\":\"ok\"}", false); // dedup
            recorded[ik] = units;
            commits.Add((ik, units));
            if (ik == "A" && !injectedB)
            {
                injectedB = true;
                new Cache(dir, key, dh, 72).BumpDelta("api", 3, "B");
                return (200, "", true); // committed, answer lost
            }
        }
        return (200, "{\"status\":\"ok\"}", false);
    });

    using (var online = new Client(new Config
    {
        ServerUrl = url, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    }))
    {
        online.TrackUsage("live", 1); // replays A: commits, B arrives, answer lost
        online.TrackUsage("live", 1); // replays B (commits) and A (dedupes)
    }
    listener.Stop();
    try { loop.Wait(2000); } catch { }

    lock (gate)
    {
        Check(!bodies.Contains(8), "C4d: no POST ever carried the merged 8 units");
        var aCommits = commits.FindAll(c => c.Key == "A");
        var bCommits = commits.FindAll(c => c.Key == "B");
        Check(aCommits.Count == 1 && aCommits[0].Units == 5, $"C4d: key A committed exactly once at 5 ({aCommits.Count})");
        Check(bCommits.Count == 1 && bCommits[0].Units == 3, $"C4d: key B committed exactly once at 3 ({bCommits.Count})");
    }
    Check(new Cache(dir, key, dh, 72).TakeUsageDeltas().Count == 0, "C4d: buffer fully drained");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C4e — an entry written by an earlier version (one quantity per event, keys in
// a parallel usage_delta_keys map) loads as one bucket per event, and the quota
// check sums every bucket.
// ------------------------------------------------------------------
{
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-c4e-" + Guid.NewGuid().ToString("N"));
    const string key = "LEGACY-SHAPE", slug = "demo4e";
    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    Directory.CreateDirectory(dir);
    JsonObject legacy = SeedToken("t");
    // The allowance is what the engine SIGNED. This file is sealed
    // with a key derivable on this machine, so the `quota` it carries is the
    // limited party's own writing — a generous one here, which must decide
    // nothing, against a signed limit of 10 that must.
    legacy["quota"] = 1_000_000_000;
    const string c4eKid = "ed25519-c4e", c4eLicense = "33333333-3333-3333-3333-333333333333";
    var c4eGen = new Ed25519KeyPairGenerator();
    c4eGen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
    AsymmetricCipherKeyPair c4eKp = c4eGen.GenerateKeyPair();
    string c4ePub = Convert.ToBase64String(((Ed25519PublicKeyParameters)c4eKp.Public).GetEncoded());
    long c4eNow = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var c4ePayload = new JsonObject
    {
        ["schema_version"] = 1, ["token_type"] = "entitlement_v1", ["kid"] = c4eKid,
        ["license_id"] = c4eLicense, ["tenant_id"] = "tenant-abc", ["product_slug"] = slug,
        ["features"] = new JsonArray(), ["device_hash"] = dh,
        ["license_key_digest"] = Entitlement.LicenseKeyDigest(key),
        ["entitlements"] = new JsonObject
        {
            ["features"] = new JsonArray(),
            ["limits"] = new JsonObject { ["api_calls_month"] = 10 },
        },
        ["jti"] = "jti-c4e", ["iat"] = c4eNow, ["nbf"] = c4eNow, ["exp"] = c4eNow + 3600,
    };
    byte[] c4eBytes = System.Text.Encoding.UTF8.GetBytes(c4ePayload.ToJsonString());
    var c4eSigner = new Ed25519Signer();
    c4eSigner.Init(true, (Ed25519PrivateKeyParameters)c4eKp.Private);
    c4eSigner.BlockUpdate(c4eBytes, 0, c4eBytes.Length);
    legacy["license_id"] = c4eLicense;
    legacy["signed_entitlement"] = new JsonObject
    {
        ["schema_version"] = 1, ["kid"] = c4eKid,
        ["payload_b64"] = Convert.ToBase64String(c4eBytes),
        ["signature"] = Convert.ToBase64String(c4eSigner.GenerateSignature()),
    };
    legacy["usage_deltas"] = new JsonObject { ["api_call"] = 7, ["export"] = 2 };
    legacy["usage_delta_keys"] = new JsonObject { ["api_call"] = "legacy-key" };
    string data = legacy.ToJsonString();
    string mac = Crypto.HmacSha256Hex(System.Text.Encoding.UTF8.GetBytes(Crypto.Sha256Hex("cache:" + dh)), data);
    File.WriteAllText(Path.Combine(dir, "license_" + Crypto.Sha256Hex(key)[..16] + ".json"),
        new JsonObject { ["data"] = data, ["mac"] = mac }.ToJsonString());

    var cache = new Cache(dir, key, dh, 72);
    JsonObject? loaded = cache.Load();
    Check(KeysOf(loaded, "api_call") is ["legacy-key"], "C4e: legacy quantity keeps its key as one bucket");
    Check(KeysOf(loaded, "export") is [{ Length: > 0 }], "C4e: legacy quantity without a key gets a fresh one");

    cache.BumpDelta("api_call", 2, "new-key"); // new usage under another key stays apart
    using (var cli = new Client(new Config
    {
        ServerUrl = "http://localhost:9/", AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        TrustedKeys = new Dictionary<string, string> { [c4eKid] = c4ePub },
        RetryAttempts = 1, TimeoutSeconds = 2,
    }))
    {
        Check(!cli.CheckQuota("api_call", 2), "C4e: the signed limit sums every bucket — 7 + 2 + 2 > 10 is refused");
        Check(cli.CheckQuota("api_call", 1), "C4e: the signed limit sums every bucket — 7 + 2 + 1 <= 10 is allowed");
        // "api_calls" is the same signed allowance as "api_call": a bucket under
        // the other spelling counts, whichever spelling asks.
        cache.BumpDelta("api_calls", 1, "alias-key");
        Check(!cli.CheckQuota("api_call", 1), "C4e: a bucket under the alias counts — 7 + 2 + 1 + 1 > 10 is refused");
        Check(!cli.CheckQuota("api_calls", 1), "C4e: the alias spelling sees the same sum");
        Check(cli.CheckQuota("api_calls", 0), "C4e: the alias spelling reads the same signed limit");
    }
    var taken = cache.TakeUsageDeltas();
    var byKey = ByKey(taken, "api_call");
    var aliasByKey = ByKey(taken, "api_calls");
    Check(aliasByKey.Count == 1 && aliasByKey.GetValueOrDefault("alias-key") == 1,
        $"C4e: the alias bucket keeps its own spelling and key ({string.Join(",", aliasByKey)})");
    Check(byKey.Count == 2 && byKey.GetValueOrDefault("legacy-key") == 7 && byKey.GetValueOrDefault("new-key") == 2,
        $"C4e: converted and new buckets replay separately ({string.Join(",", byKey)})");
    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// ------------------------------------------------------------------
// C2d — a licence refused at the CHALLENGE stage is a denial, not an outage.
// The cache is seeded and the client may serve it offline, so only the
// classification stands between a refused licence and a working product:
// 400/401/403/404 throw LicenseInvalidException with the engine's status,
// message and reason, without a retry, and invalidate the cache. A 503 is the
// control: that one IS an outage, and the seeded cache is served.
// ------------------------------------------------------------------
{
    var pinD = new Dictionary<string, string> { ["ed25519-catalog-1"] = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=" };
    foreach (int status in new[] { 400, 401, 403, 404, 503 })
    {
        string dir = Path.Combine(Path.GetTempPath(), $"sawabona-cs-c2d-{status}-" + Guid.NewGuid().ToString("N"));
        string key = $"CHALLENGE-{status}", slug = "demo2d";
        string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
        new Cache(dir, key, dh, 72).Save(SeedToken("unsigned.e30.sig", "premium"));

        int hits = 0;
        var (url, listener, loop) = RawServer((path, body) =>
        {
            if (path != "/api/v1/geometric-proof/challenge") return (404, "{}", false);
            System.Threading.Interlocked.Increment(ref hits);
            return (status, $"{{\"error\":\"license_revoked\",\"message\":\"License has been revoked\",\"status\":{status},\"reason\":\"license_revoked\"}}", false);
        });

        Validation? served = null;
        LicenseInvalidException? refused = null;
        using (var cli = new Client(new Config
        {
            ServerUrl = url, AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
            TrustedKeys = pinD, AllowInsecureOfflineCache = true, RetryAttempts = 3, TimeoutSeconds = 5,
        }))
        {
            try { served = cli.Validate(); }
            catch (LicenseInvalidException e) { refused = e; }
            catch (SawabonaException) { }
        }
        listener.Stop();
        try { loop.Wait(2000); } catch { }

        if (status == 503)
        {
            Check(served?.Source == "cache_fallback", $"C2d 503 control: an outage serves the cache ({served?.Source})");
            Check(hits == 3, $"C2d 503 control: an outage is retried — 3 challenge requests ({hits})");
        }
        else
        {
            Check(served is null, $"C2d {status}: the seeded cache is NOT served");
            Check(refused is not null, $"C2d {status}: a LicenseInvalidException is thrown");
            Check(refused?.StatusCode == status, $"C2d {status}: status preserved ({refused?.StatusCode})");
            Check(refused?.Detail == "License has been revoked", $"C2d {status}: message preserved ({refused?.Detail})");
            Check(refused?.Reason == "license_revoked", $"C2d {status}: reason preserved ({refused?.Reason})");
            Check(hits == 1, $"C2d {status}: no retry — one challenge request ({hits})");
            Check(new Cache(dir, key, dh, 72).Load() is null, $"C2d {status}: the cache is invalidated");
        }
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }
}

// --- Comments 2 and 6: an entitlement must be OURS, and the quota is SIGNED ---
// A valid signature is not an answer to "is this MY entitlement": only the
// device was compared, and only when the claim was present, so an envelope
// signed without one worked on every machine at once and one lifted from
// another licence's cache file verified perfectly and was served. The quota had
// the same shape from the other side — it came from the cache file, which is
// sealed with a key derivable on this machine.
{
    Console.WriteLine("identity binding + signed quota (comments 2 and 6):");
    const string kid = "ed25519-identity-test";
    const string ours = "22222222-2222-2222-2222-222222222222";
    const string slug = "demo";
    const string key = "IDENTITY-TEST-KEY";

    var gen = new Ed25519KeyPairGenerator();
    gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
    AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();
    var priv = (Ed25519PrivateKeyParameters)kp.Private;
    string pubB64 = Convert.ToBase64String(((Ed25519PublicKeyParameters)kp.Public).GetEncoded());

    string dh = Crypto.Sha256Hex($"{slug}:{Environment.MachineName}");
    string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-identity-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(dir);

    // An envelope with every identity claim filled; each argument can spoil one.
    // `licenceKey` is the key the engine issued it for — null omits the binding
    // entirely, which is the envelope an engine that does not sign the field yet
    // produces.
    JsonObject Envelope(string product, string? device, string? nonce, string licenseId,
                        JsonObject? limits, string? licenceKey = key)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var p = new JsonObject
        {
            ["schema_version"] = 1, ["token_type"] = "entitlement_v1", ["kid"] = kid,
            ["license_id"] = licenseId, ["tenant_id"] = "tenant-abc", ["product_slug"] = product,
            ["features"] = new JsonArray(),
            ["jti"] = "jti-1", ["iat"] = now, ["nbf"] = now, ["exp"] = now + 3600,
        };
        if (device is not null) p["device_hash"] = device;
        if (nonce is not null) p["challenge_nonce"] = nonce;
        if (licenceKey is not null) p["license_key_digest"] = Entitlement.LicenseKeyDigest(licenceKey);
        if (limits is not null)
            p["entitlements"] = new JsonObject { ["features"] = new JsonArray(), ["limits"] = limits };

        byte[] payload = System.Text.Encoding.UTF8.GetBytes(p.ToJsonString());
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(payload, 0, payload.Length);
        return new JsonObject
        {
            ["schema_version"] = 1, ["kid"] = kid,
            ["payload_b64"] = Convert.ToBase64String(payload),
            ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
        };
    }

    // Seed a cache entry carrying `envelope`, written for `entryLicenseId`.
    void Seed(JsonObject envelope, string entryLicenseId, long cachedQuota)
    {
        var inner = new JsonObject
        {
            ["token"] = "seed-token",
            ["features"] = new JsonArray(),
            ["expires_at"] = "",
            ["usage_deltas"] = new JsonObject(),
            ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            ["license_id"] = entryLicenseId,
            ["signed_entitlement"] = envelope,
        };
        if (cachedQuota > 0) inner["quota"] = cachedQuota;
        new Cache(dir, key, dh, 72).Save(inner);
    }

    Client Make() => new Client(new Config
    {
        ServerUrl = "http://127.0.0.1:9/", AllowInsecureHttp = true, LicenseKey = key, ProductSlug = slug, CacheDir = dir,
        TrustedKeys = new Dictionary<string, string> { [kid] = pubB64 },
        RetryAttempts = 1, TimeoutSeconds = 2,
    });

    // Does the offline fallback serve this entry at all?
    bool Serves(Client cl) { try { return cl.Validate().Valid; } catch (Exception) { return false; } }

    JsonObject Limit(string name, long? value) =>
        new JsonObject { [name] = value is long v ? JsonValue.Create(v) : null };

    // The quota stands on the signed limit, whatever the cache file says.
    Seed(Envelope(slug, dh, null, ours, Limit("api_calls_month", 10)), ours, 1_000_000);
    using (Client cl = Make())
    {
        Check(cl.CheckQuota("api_call", 10), "10 units are within the signed limit of 10");
        Check(!cl.CheckQuota("api_call", 11), "the cached quota did not decide the answer — it is not signed");
        Check(!cl.CheckQuota("exports", 1), "an event with no signed limit fails closed");
        Check(Serves(cl), "control: our own entitlement IS served offline");
    }

    Seed(Envelope(slug, dh, null, ours, Limit("api_calls_month", null)), ours, 0);
    using (Client cl = Make())
        Check(cl.CheckQuota("api_call", 1_000_000), "a limit signed as null is unlimited");

    Seed(Envelope(slug, dh, null, ours, null), ours, 1_000_000);
    using (Client cl = Make())
        Check(!cl.CheckQuota("api_call", 1), "a cached quota with nothing signed behind it grants nothing");

    // An entitlement that is not ours is refused, however valid its signature.
    var notOurs = new (string What, JsonObject Env)[]
    {
        ("another product", Envelope("someone-else", dh, null, ours, Limit("api_calls_month", 10))),
        ("another machine", Envelope(slug, "somebody-elses-machine", null, ours, Limit("api_calls_month", 10))),
        ("no machine", Envelope(slug, null, null, ours, Limit("api_calls_month", 10))),
        ("another licence", Envelope(slug, dh, null, "99999999-9999-9999-9999-999999999999", Limit("api_calls_month", 10))),
    };
    foreach ((string what, JsonObject env) in notOurs)
    {
        Seed(env, ours, 0);
        using Client cl = Make();
        Check(!cl.CheckQuota("api_call", 1), $"an entitlement for {what} is not served");
        Check(!Serves(cl), $"an entitlement for {what} is not an offline fallback");
    }

    // The entitlement names the licence KEY it was issued for.
    //
    // An envelope taken from another customer's cache and dropped in here carries
    // a real signature, this product, this machine, and a licence id copied out of
    // the same file — so every comparison above passes. The one thing it cannot
    // carry is a digest of the key THIS client is configured with, which refuses it.
    const string otherKey = "IDENTITY-KEY-OF-SOMEBODY-ELSE";
    Seed(Envelope(slug, dh, null, ours, Limit("api_calls_month", 10), otherKey), ours, 0);
    using (Client cl = Make())
    {
        Check(!cl.CheckQuota("api_call", 1), "an envelope issued for another licence key is not served");
        Check(!Serves(cl), "an envelope issued for another licence key is not an offline fallback");
    }

    // The engine that does not sign the field yet: refused OFFLINE, because the
    // only other anchor there is the cache document, which is written locally.
    Seed(Envelope(slug, dh, null, ours, Limit("api_calls_month", 10), null), ours, 0);
    using (Client cl = Make())
    {
        Check(!cl.CheckQuota("api_call", 1), "an offline envelope with no licence-key binding is not served");
        Check(!Serves(cl), "an offline envelope with no licence-key binding is not an offline fallback");
    }

    Check(Entitlement.LicenseKeyDigest(key) != Crypto.Sha256Hex(key),
        "the digest is not the engine's stored credential hash");
    Check(Entitlement.LicenseKeyDigest(key) != Entitlement.LicenseKeyDigest(otherKey),
        "two keys do not share a digest");

    try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
}

// --- Comment 11: the README's first example must actually run ---
// It did not. The quick start built a client with no pinned key, and the
// constructor refuses that — a cache-capable client that will serve a licence
// offline must be able to verify one. So the first thing a new integrator
// copied threw, and the working example was thirty lines further down under a
// heading about entitlements. Signed entitlements stay mandatory; the quick
// start now names the hosted engine, whose key is built in, and the
// self-hosted example pins its engine's key.
{
    Console.WriteLine("quick-start documentation test:");
    const string pubkeyB64 = "UlmFeg3G/WkRNYbN+1AuEgBda/wzJ021ciusAjNYkKE=";
    string docDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-docs-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(docDir);

    // The README's quick start, verbatim but for the cache directory.
    Config QuickStart() => new Config
    {
        ServerUrl = "https://api.sawabona.dev",
        LicenseKey = "saw_...",
        ProductSlug = "my-product",
        CacheDir = docDir,
    };

    try
    {
        using var documented = new Client(QuickStart());
        Check(true, "the README's quick start constructs a client");
    }
    catch (Exception e)
    {
        Check(false, $"the README's quick start constructs a client ({e.Message})");
    }

    // The README's self-hosted example, verbatim but for the cache directory.
    try
    {
        using var selfHosted = new Client(new Config
        {
            ServerUrl = "https://licence.example.com",
            LicenseKey = "saw_...",
            ProductSlug = "my-product",
            TrustedKeys = new Dictionary<string, string> { ["ed25519-catalog-1"] = pubkeyB64 },
            CacheDir = docDir,
        });
        Check(true, "the README's self-hosted example constructs a client");
    }
    catch (Exception e)
    {
        Check(false, $"the README's self-hosted example constructs a client ({e.Message})");
    }

    // The other half of the contract: a self-hosted engine without a key must
    // still refuse, or the README would document a default that does not exist.
    try
    {
        using var bare = new Client(new Config
        {
            ServerUrl = "https://licence.example.com",
            LicenseKey = "saw_...",
            ProductSlug = "my-product",
            CacheDir = docDir,
        });
        Check(false, "a self-hosted client with no pinned key is refused");
    }
    catch (SawabonaException e)
    {
        Check(e.Message.Contains("trust anchor"),
            "a self-hosted client with no pinned key is refused, saying why");
    }

    // And the documented development opt-out really is one.
    try
    {
        using var rollout = new Client(new Config
        {
            ServerUrl = "https://licence.example.com",
            LicenseKey = "saw_...",
            ProductSlug = "my-product",
            CacheDir = docDir,
            AllowUnsignedFallback = true,
        });
        Check(true, "AllowUnsignedFallback is the documented way to build without a key");
    }
    catch (Exception e)
    {
        Check(false, $"AllowUnsignedFallback builds ({e.Message})");
    }

    try { Directory.Delete(docDir, recursive: true); } catch (IOException) { }
}

// --- Comment 4: offline usage is recorded before it is called recorded ---
//
// Every case below was a silent drop. The buffer lived INSIDE the cached token
// entry, so a licence that had never validated had nowhere to put an event and
// BumpDelta returned; a full buffer returned; an unwritable directory threw and
// was swallowed. In each case TrackUsage went on answering "offline — usage
// tracked locally", and the caller dropped an event it believed was safe.
{
    Console.WriteLine("offline spool durability:");
    string spoolDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-spool-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(spoolDir);
    const string spoolKey = "SPOOL-KEY";
    string spoolDh = Crypto.Sha256Hex($"demo:{Environment.MachineName}");

    Cache Fresh() => new Cache(spoolDir, spoolKey, spoolDh, 72);

    // Nothing has ever validated: the case that used to be dropped.
    Check(Fresh().BumpDelta("api_call", 3, null), "an event is recorded before any token exists");
    Check(Cache.BufferedUnits(Fresh().AllBufferedDeltas(), "api_call") == 3,
        "and it is still there afterwards");

    // Staleness governs whether a TOKEN may be served, not whether usage may be
    // written down.
    var stale = new Cache(spoolDir, "STALE-KEY", spoolDh, 72);
    stale.Save(new JsonObject
    {
        ["token"] = "old", ["features"] = new JsonArray(), ["expires_at"] = "",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 7200 * 24,
    });
    Check(new Cache(spoolDir, "STALE-KEY", spoolDh, 72).BumpDelta("api_call", 2, null),
        "a stale entry does not stop an event being recorded");

    // A failure the SDK cannot repair for itself: closing the cache directory
    // proves nothing (it recreates and re-chmods its own), so the PARENT is
    // closed here, before the directory exists.
    string closed = Path.Combine(spoolDir, "closed");
    Directory.CreateDirectory(closed);
    File.SetUnixFileMode(closed, UnixFileMode.UserRead | UnixFileMode.UserExecute);
    try
    {
        var walled = new Cache(Path.Combine(closed, "cache"), spoolKey, spoolDh, 72);
        Check(!walled.BumpDelta("api_call", 1, null), "an unwritable cache directory is reported");
    }
    finally
    {
        File.SetUnixFileMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    // A refused licence owes nobody its buffered units.
    var doomed = new Cache(spoolDir, "DOOMED-KEY", spoolDh, 72);
    doomed.BumpDelta("api_call", 4, null);
    doomed.Invalidate();
    Check(new Cache(spoolDir, "DOOMED-KEY", spoolDh, 72).TakeUsageDeltas().Count == 0,
        "invalidating a licence drops its buffered usage");

    try { Directory.Delete(spoolDir, recursive: true); } catch (IOException) { }
}


// --- The server URL must protect the licence key ---
//
// The key travels in the body of every challenge and validate, so http://
// publishes it to anyone on the path. It was accepted silently. https:// is now
// the only scheme a client is built on; a local engine during development is
// reached through an opt-in that is named, is limited to loopback, and is
// refused whenever SAWABONA_ENVIRONMENT says production.
{
    Console.WriteLine("the server URL must protect the licence key:");
    string urlDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-url-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(urlDir);

    Config Cfg(string url, bool insecure = false) => new()
    {
        ServerUrl = url, LicenseKey = "SERVER-URL-TEST-KEY", ProductSlug = "demo",
        CacheDir = urlDir, AllowUnsignedFallback = true, AllowInsecureHttp = insecure,
    };

    // The refusal message, or null when construction succeeded.
    string? Refusal(Config cfg)
    {
        try { using var _ = new Client(cfg); return null; }
        catch (SawabonaException e) { return e.Message; }
    }

    Check(Refusal(Cfg("http://license.example.com"))?.Contains("must use https") == true,
        "url: plain http is refused");
    Check(Refusal(Cfg("https://license.example.com/")) is null, "url: https is accepted");
    foreach (string loopback in new[] { "http://127.0.0.1:8080/", "http://localhost:8080" })
    {
        Check(Refusal(Cfg(loopback)) is not null, $"url: {loopback} needs the development opt-in");
        Check(Refusal(Cfg(loopback, insecure: true)) is null, $"url: {loopback} is accepted with the opt-in");
    }
    Check(Refusal(Cfg("http://192.168.1.10:8080", insecure: true))?.Contains("loopback") == true,
        "url: the opt-in does not reach off the machine");
    Check(Refusal(Cfg("ftp://license.example.com"))?.Contains("scheme must be https") == true,
        "url: another scheme is refused");
    Check(Refusal(Cfg("license.example.com"))?.Contains("absolute URL") == true,
        "url: a url with no scheme is refused");

    // Production is read from the environment, so this asks the guard directly.
    string? prod = null;
    try { Client.CheckServerUrl("http://127.0.0.1:8080", true, true); }
    catch (SawabonaException e) { prod = e.Message; }
    Check(prod?.Contains("development-only") == true, "url: the opt-in is refused in production");

    try { Directory.Delete(urlDir, recursive: true); } catch (IOException) { }
}

// --- A protocol upgrade is not a revoked licence ---
//
// The challenge says which version of the proof exchange is running. The value
// was read by nobody: the kernel was always asked for 1. The day the engine
// advertises 2, this client would answer in 1, be refused with HTTP 400/403 and
// report that as LicenseInvalidException — the one error class that is
// authoritative, never retried, and invalidates the cache. A customer whose SDK
// was simply old would be told their licence was invalid and lose their offline
// grace with it.
{
    Console.WriteLine("the advertised proof_version is read:");

    string? Refusal(JsonNode? advertised)
    {
        try { Client.ReadProofVersion(advertised); return null; }
        catch (SawabonaException e) { return e.Message; }
    }

    Check(Client.ReadProofVersion(null) == Proof.Version, "proof_version: absent means version 1");
    Check(Refusal(JsonValue.Create(1)) is null, "proof_version: an advertised version 1 is accepted");

    string? future = Refusal(JsonValue.Create(2));
    Check(future?.Contains("proof_version 2") == true, "proof_version: the refusal names the version asked for");
    Check(future?.Contains("upgrade") == true, "proof_version: the refusal says what to do");
    // NOT authoritative: the cache must survive a client that is merely old.
    bool authoritative = false;
    try { Client.ReadProofVersion(JsonValue.Create(2)); }
    catch (LicenseInvalidException) { authoritative = true; }
    catch (SawabonaException) { }
    Check(!authoritative, "proof_version: an unsupported version is not a licence denial");

    foreach (JsonNode bad in new JsonNode[] { JsonValue.Create("two")!, JsonValue.Create(1.5) })
        Check(Refusal(bad)?.Contains("malformed proof_version") == true,
            $"proof_version: a malformed value ({bad.ToJsonString()}) is refused as malformed");
}

// --- The cache is a convenience online and the record offline ---
//
// A cache that cannot be written used to escape a validation the engine had
// already granted: Save threw out of the middle of ValidateOnline, the retry
// loop read it as a transport error, retried twice more and ended on "validation
// failed after 3 attempts" for a licence that was fine. And AcquireLock retried
// every IOException forever, so a directory that had become read-only did not
// fail — it hung.
{
    Console.WriteLine("cache I/O failures:");
    string root = Path.Combine(Path.GetTempPath(), "sawabona-cs-cacheio-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(root);
    const string cioKey = "CACHE-IO-KEY", cioSlug = "demo-cacheio";
    string cioDh = Crypto.Sha256Hex($"{cioSlug}:{Environment.MachineName}");

    // An engine that answers a full, valid online validation.
    int port;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        port = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string cioUrl = $"http://localhost:{port}/";
    var listener = new System.Net.HttpListener();
    listener.Prefixes.Add(cioUrl);
    listener.Start();
    var serving = new System.Threading.CancellationTokenSource();
    var pump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!serving.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = listener.GetContext(); } catch (Exception) { return; }
            string body = ctx.Request.Url!.AbsolutePath.EndsWith("/challenge")
                ? "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                  "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}"
                : "{\"token\":\"a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c\",\"expires_at\":\"2099-01-01\"}";
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });

    // A cache directory that exists and cannot be written to.
    string walled = Path.Combine(root, "walled");
    Directory.CreateDirectory(walled);
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(walled, UnixFileMode.UserRead | UnixFileMode.UserExecute); // r-x, no write
        try
        {
            using var cli = new Client(new Config
            {
                ServerUrl = cioUrl, AllowInsecureHttp = true, LicenseKey = cioKey,
                ProductSlug = cioSlug, CacheDir = walled,
                AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
            });
            Validation v = cli.Validate();
            Check(v.Valid && v.Source == "online",
                "cache I/O: an unwritable cache does not fail a validation the engine granted");
            Check(cli.LastCacheError is not null,
                "cache I/O: and the reason is reported on LastCacheError");
            Check(cli.CheckQuota("api_call", 1) == false,
                "cache I/O: the quota fails closed when the cache cannot be read");
        }
        finally
        {
            File.SetUnixFileMode(walled,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // A successful online validation still saves when the cache IS writable.
    string good = Path.Combine(root, "good");
    Directory.CreateDirectory(good);
    using (var cli = new Client(new Config
    {
        ServerUrl = cioUrl, AllowInsecureHttp = true, LicenseKey = cioKey,
        ProductSlug = cioSlug, CacheDir = good,
        AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    }))
    {
        Validation v = cli.Validate();
        Check(v.Valid && cli.LastCacheError is null, "cache I/O: control — a writable cache reports no error");
        Check(new Cache(good, cioKey, cioDh, 72).Load() is not null, "cache I/O: control — and the entry is on disk");
    }

    serving.Cancel();
    listener.Stop();
    try { pump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }

    // A lock file that can never be opened is reported, not waited on forever.
    // A directory with no write permission cannot have its .lock created.
    string locked = Path.Combine(root, "locked");
    Directory.CreateDirectory(locked);
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            var stuck = new Cache(locked, cioKey, cioDh, 72);
            var watch = Stopwatch.StartNew();
            JsonObject? miss = stuck.Load();
            watch.Stop();
            Check(miss is null, "cache I/O: a cache whose lock cannot be opened reads as a miss");
            Check(watch.Elapsed < TimeSpan.FromSeconds(5),
                $"cache I/O: and it returns promptly rather than spinning ({watch.ElapsedMilliseconds} ms)");
            // The spool is the record, not a convenience: it says so.
            Check(!stuck.BumpDelta("api_call", 1, null),
                "cache I/O: an offline usage event that cannot be written is reported, not swallowed");
        }
        finally
        {
            File.SetUnixFileMode(locked,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    // A malformed entry is a miss, never an exception: `cached_at` was read with
    // GetValue<double>, which throws when an edited file carries a string there.
    string bent = Path.Combine(root, "bent");
    Directory.CreateDirectory(bent);
    {
        var inner = new JsonObject { ["token"] = "t", ["cached_at"] = "not-a-number" };
        string data = inner.ToJsonString();
        string mac = Crypto.HmacSha256Hex(
            System.Text.Encoding.UTF8.GetBytes(Crypto.Sha256Hex("cache:" + cioDh)), data);
        File.WriteAllText(Path.Combine(bent, "license_" + Crypto.Sha256Hex(cioKey)[..16] + ".json"),
            new JsonObject { ["data"] = data, ["mac"] = mac }.ToJsonString());
        bool threwOnMalformed = false;
        JsonObject? read = null;
        try { read = new Cache(bent, cioKey, cioDh, 72).Load(); }
        catch (Exception) { threwOnMalformed = true; }
        Check(!threwOnMalformed && read is null, "cache I/O: a malformed cached_at is a miss, not a crash");
    }

    try { Directory.Delete(root, recursive: true); } catch (IOException) { }
}


// --- An authoritative denial outruns a save that began before it ---
//
// `Invalidate()` deleted the token and the spool whether or not it held the
// entry lock. A writer holding that lock over a save begun before the denial
// finished afterwards and put the refused entitlement straight back: deleting a
// file another process is atomically replacing removes nothing.
//
// Now a denial raises a generation first — its own file, so it lands whatever
// anyone else holds — and the deletions happen only while the lock is owned. A
// save that started at an older generation is refused when it reaches the lock,
// and `Load()` refuses any entry stamped before the marker, so even a write that
// somehow landed is never served.
{
    Console.WriteLine("invalidation outruns an in-flight save:");
    string raceDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-race-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(raceDir);
    const string raceKey = "RACE-LICENSE-KEY", raceSlug = "demo-race";
    string raceDh = Crypto.Sha256Hex($"{raceSlug}:{Environment.MachineName}");
    string raceEntry = Path.Combine(raceDir, "license_" + Crypto.Sha256Hex(raceKey)[..16] + ".json");
    var raceCache = new Cache(raceDir, raceKey, raceDh, 72);

    JsonObject Entry(string token) => new()
    {
        ["token"] = token,
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    };

    // Something cached, and some usage buffered, before any of this.
    raceCache.Save(Entry("an-earlier-token"));
    raceCache.BumpDelta("api_call", 3, null);
    Check(raceCache.Load() is not null, "race: control — the cache is there to begin with");
    Check(raceCache.AllBufferedDeltas()["usage_deltas"]?.AsObject().Count > 0,
        "race: control — and so is the buffered usage");

    var psi = new ProcessStartInfo
    {
        FileName = Environment.ProcessPath ?? "dotnet",
        RedirectStandardOutput = true,
        UseShellExecute = false,
    };
    if ((Environment.ProcessPath ?? "").EndsWith("dotnet"))
        psi.ArgumentList.Add(System.Reflection.Assembly.GetEntryAssembly()!.Location);
    psi.ArgumentList.Add("slowsaver");
    psi.ArgumentList.Add(raceDir);
    psi.ArgumentList.Add(raceKey);
    psi.ArgumentList.Add(raceSlug);
    psi.ArgumentList.Add("13000");   // longer than the 10 s lock deadline

    using var writer = Process.Start(psi)!;
    Check(writer.StandardOutput.ReadLine() == "locked", "race: the writer holds the entry lock");

    // The denial arrives while the writer holds the lock, so cleanup cannot run.
    var watch = Stopwatch.StartNew();
    string? cleanup = raceCache.Invalidate();
    watch.Stop();
    Check(cleanup is not null, "race: invalidation reports that cleanup did not finish");
    Check(watch.Elapsed >= TimeSpan.FromSeconds(9),
        $"race: it waited for the lock before giving up ({watch.ElapsedMilliseconds} ms)");
    Check(watch.Elapsed < TimeSpan.FromSeconds(30),
        $"race: and gave up rather than waiting for ever ({watch.ElapsedMilliseconds} ms)");
    Check(File.Exists(raceEntry),
        "race: the entry is NOT deleted while another process holds the lock");

    string? verdict = writer.StandardOutput.ReadLine();
    writer.WaitForExit(30_000);
    Check(verdict == "refused", $"race: the in-flight save is refused, not published ({verdict})");

    // The lock is free again, so these read what is really there.
    Check(raceCache.Load() is null, "race: no cache is served after the writer finishes");
    Check(File.ReadAllText(raceEntry).Contains("an-earlier-token"),
        "race: and the refused token never reached the file");
    Check(raceCache.AllBufferedDeltas()["usage_deltas"]?.AsObject().Count == 0,
        "race: buffered usage is refused with it");

    // With nobody holding the lock, a denial does clean up.
    Check(raceCache.Invalidate() is null, "race: with the lock free, cleanup finishes");
    Check(!File.Exists(raceEntry), "race: and the entry is gone");

    // A save that starts AFTER the denial lands on disk — this is not a one-way
    // door — but nothing in this PROCESS serves it until the denial is answered.
    long afterDenial = raceCache.LocalEpoch;
    raceCache.Save(Entry("a-later-token"));
    Check(raceCache.Load() is null,
        "race: the licence stays refused until the denial is answered");
    // A second Cache object naming the same file is not a second opinion. It
    // used to be: the refusal was a bool on the instance, so a process holding
    // two clients for one licence had one of them still serving.
    Check(new Cache(raceDir, raceKey, raceDh, 72).Load() is null,
        "race: and a fresh Cache object for the same licence refuses too");
    Check(raceCache.TryEstablishEpoch(afterDenial),
        "race: the validation that began after the denial answers it");
    Check(raceCache.Load()?["token"]?.GetValue<string>() == "a-later-token",
        "race: and only then is the entry served");

    try { Directory.Delete(raceDir, recursive: true); } catch (IOException) { }
}

// --- Cleanup the process may not perform is reported, never thrown ---
//
// `Validate()` raises the engine's refusal and clears the cache on the way out.
// A cache it cannot remove used to replace that refusal with an IOException, so
// the customer was told about a file instead of about their licence.
if (!OperatingSystem.IsWindows())
{
    Console.WriteLine("cleanup that cannot happen:");
    string denyDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-deny-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(denyDir);
    const string denyKey = "DENIED-LICENSE-KEY", denySlug = "demo-deny";
    string denyDh = Crypto.Sha256Hex($"{denySlug}:{Environment.MachineName}");

    new Cache(denyDir, denyKey, denyDh, 72).Save(new JsonObject
    {
        ["token"] = "cached-before-the-denial",
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });

    // An engine that refuses the licence outright.
    int denyPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        denyPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string denyUrl = $"http://localhost:{denyPort}/";
    var denyListener = new System.Net.HttpListener();
    denyListener.Prefixes.Add(denyUrl);
    denyListener.Start();
    var denyStop = new CancellationTokenSource();
    var denyPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!denyStop.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = denyListener.GetContext(); } catch (Exception) { return; }
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(
                "{\"error\":\"license_revoked\",\"message\":\"License has been revoked\"," +
                "\"status\":403,\"reason\":\"license_revoked\"}");
            ctx.Response.StatusCode = 403;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });

    // Read-only directory: the deletions cannot happen.
    File.SetUnixFileMode(denyDir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
    try
    {
        using var denied = new Client(new Config
        {
            ServerUrl = denyUrl, AllowInsecureHttp = true, LicenseKey = denyKey,
            ProductSlug = denySlug, CacheDir = denyDir,
            AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
        });
        Exception? thrown = null;
        try { denied.Validate(); } catch (Exception e) { thrown = e; }
        Check(thrown is LicenseInvalidException,
            $"cleanup: the customer is told their licence was refused ({thrown?.GetType().Name})");
        Check((thrown as LicenseInvalidException)?.Reason == "license_revoked",
            "cleanup: with the engine's own code, not a disk error");
        Check(denied.LastCacheError is not null,
            "cleanup: and the cleanup failure is on LastCacheError for operations");
    }
    finally
    {
        File.SetUnixFileMode(denyDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        denyStop.Cancel();
        denyListener.Stop();
        try { denyPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
    }

    try { Directory.Delete(denyDir, recursive: true); } catch (IOException) { }
}


// --- A redirect must not choose where the licence key goes ---
//
// HttpClient follows redirects by default, and 307/308 re-send the body
// unchanged — which is where the licence key is. A server answering one would
// hand it to a host that passed none of the checks in CheckServerUrl.
{
    Console.WriteLine("redirects are not followed:");
    int hopPort, targetPort;
    using (var p1 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    using (var p2 = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        p1.Start(); p2.Start();
        hopPort = ((System.Net.IPEndPoint)p1.LocalEndpoint).Port;
        targetPort = ((System.Net.IPEndPoint)p2.LocalEndpoint).Port;
        p1.Stop(); p2.Stop();
    }
    string hopUrl = $"http://localhost:{hopPort}/", targetUrl = $"http://localhost:{targetPort}/";

    int reached = 0;
    int redirectStatus = 307;
    var target = new System.Net.HttpListener();
    target.Prefixes.Add(targetUrl);
    target.Start();
    var hop = new System.Net.HttpListener();
    hop.Prefixes.Add(hopUrl);
    hop.Start();
    var stop = new CancellationTokenSource();

    var targetPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!stop.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = target.GetContext(); } catch (Exception) { return; }
            Interlocked.Increment(ref reached);
            byte[] raw = System.Text.Encoding.UTF8.GetBytes("{\"status\":\"ok\"}");
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });
    var hopPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!stop.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = hop.GetContext(); } catch (Exception) { return; }
            ctx.Response.StatusCode = Volatile.Read(ref redirectStatus);
            ctx.Response.AddHeader("Location", targetUrl.TrimEnd('/') + ctx.Request.Url!.AbsolutePath);
            ctx.Response.Close();
        }
    });

    string redirDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-redirect-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(redirDir);
    try
    {
        foreach (int status in new[] { 301, 302, 303, 307, 308 })
        {
            Volatile.Write(ref redirectStatus, status);
            using var cli = new Client(new Config
            {
                ServerUrl = hopUrl, AllowInsecureHttp = true,
                LicenseKey = "REDIRECT-TEST-KEY", ProductSlug = "demo", CacheDir = redirDir,
                AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
            });
            bool redirectRefused = false;
            try { cli.Validate(); } catch (SawabonaException) { redirectRefused = true; }
            Check(redirectRefused, $"redirect: HTTP {status} does not produce a validation");
        }
        Check(Volatile.Read(ref reached) == 0,
            $"redirect: the licence key never reached the target ({Volatile.Read(ref reached)} hits)");
    }
    finally
    {
        stop.Cancel();
        hop.Stop();
        target.Stop();
        try { System.Threading.Tasks.Task.WaitAll(new[] { hopPump, targetPump }, 2000); } catch (Exception) { }
        try { Directory.Delete(redirDir, recursive: true); } catch (IOException) { }
    }
}

// --- The shapes a hand-written parse reads the wrong half of ---
{
    Console.WriteLine("user information and DNS names:");
    string urlDir2 = Path.Combine(Path.GetTempPath(), "sawabona-cs-url2-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(urlDir2);

    string? Refusal(string url, bool insecure)
    {
        try
        {
            using var _ = new Client(new Config
            {
                ServerUrl = url, LicenseKey = "SERVER-URL-TEST-KEY", ProductSlug = "demo",
                CacheDir = urlDir2, AllowUnsignedFallback = true, AllowInsecureHttp = insecure,
            });
            return null;
        }
        catch (SawabonaException e) { return e.Message; }
    }

    // `a@b` is host `b` with user `a`, which is the opposite of how it reads.
    foreach (string url in new[]
    {
        "https://127.0.0.1@evil.example/",
        "https://evil.example@127.0.0.1/",
        "http://127.0.0.1@evil.example/",
        "http://evil.example@127.0.0.1/",
        "https://user:password@license.example.com/",
        "https://user@license.example.com/",
    })
        Check(Refusal(url, true)?.Contains("user information") == true,
            $"url: user information is refused ({url})");

    // A name that resolves to 127.0.0.1 is still a name.
    foreach (string url in new[]
    {
        "http://localtest.me:8080",
        "http://127.0.0.1.nip.io:8080",
        "http://loopback.example:8080",
        "http://localhost.evil.example:8080",
        "http://notlocalhost:8080",
    })
        Check(Refusal(url, true)?.Contains("loopback") == true,
            $"url: a DNS name is not a loopback address ({url})");

    foreach (string url in new[] { "http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1" })
        Check(Refusal(url, true) is null, $"url: a loopback address is accepted ({url})");
    foreach (string url in new[] { "http://192.168.1.10:1", "http://10.0.0.1:1", "http://[::2]:1", "http://0.0.0.0:1" })
        Check(Refusal(url, true) is not null, $"url: an address off this machine is refused ({url})");

    try { Directory.Delete(urlDir2, recursive: true); } catch (IOException) { }
}


// --- The development loopback mode ignores a system proxy ---
//
// `AllowInsecureHttp` says "this machine only", and a proxy quietly undoes it:
// with `http_proxy` set, HttpClient sends `GET http://127.0.0.1:9/x` to the
// proxy — with no bypass list needing to be cleared first — so the licence key
// leaves for whatever host the proxy runs on. The address being local says
// nothing about the route taken to it.
//
// Driven through a CHILD process: .NET resolves the system proxy once per
// process, so an environment variable set from inside this one would be read
// too late and the test would pass for the wrong reason.
//
// The proxy is a real socket. What it must never see is a request: not the
// challenge or the validate, whose bodies carry the key, and not the usage
// call, whose Authorization header carries the token.
{
    Console.WriteLine("the development loopback mode ignores a system proxy:");
    var proxy = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    proxy.Start();
    int proxyPort = ((System.Net.IPEndPoint)proxy.LocalEndpoint).Port;
    string? proxySaw = null;

    var watcher = System.Threading.Tasks.Task.Run(() =>
    {
        try
        {
            using var s = proxy.AcceptSocket();
            s.ReceiveTimeout = 3000;
            var buf = new byte[512];
            int n = s.Receive(buf);
            string text = System.Text.Encoding.UTF8.GetString(buf, 0, Math.Max(n, 0));
            int end = text.IndexOf('\r');
            proxySaw = end > 0 ? text.Substring(0, end) : text;
        }
        catch (Exception) { /* nothing connected: the pass condition */ }
    });

    string proxDir = Path.Combine(Path.GetTempPath(), "sawabona-cs-proxy-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(proxDir);
    try
    {
        var psi = new ProcessStartInfo
        {
            FileName = Environment.ProcessPath ?? "dotnet",
            UseShellExecute = false,
        };
        if ((Environment.ProcessPath ?? "").EndsWith("dotnet"))
            psi.ArgumentList.Add(System.Reflection.Assembly.GetEntryAssembly()!.Location);
        psi.ArgumentList.Add("proxyworker");
        psi.ArgumentList.Add(proxDir);
        psi.ArgumentList.Add("http://127.0.0.1:9");   // nothing answers here
        // Both spellings, and the bypass list emptied: the SDK must not depend
        // on a list somebody else owns.
        foreach (string v in new[] { "http_proxy", "HTTP_PROXY", "all_proxy" })
            psi.Environment[v] = $"http://127.0.0.1:{proxyPort}";
        psi.Environment["no_proxy"] = "";
        psi.Environment["NO_PROXY"] = "";

        using var worker = Process.Start(psi)!;
        worker.WaitForExit(30_000);
        watcher.Wait(TimeSpan.FromSeconds(5));

        Check(proxySaw is null, "proxy: it received nothing");
        if (proxySaw is not null) Console.WriteLine("        it saw: " + proxySaw);
    }
    finally
    {
        proxy.Stop();
        try { Directory.Delete(proxDir, recursive: true); } catch (IOException) { }
    }
}


// --- The marker cannot be reused, lost, or forged ---
{
    Console.WriteLine("the invalidation marker under concurrency and corruption:");
    string genRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-gen-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(genRoot);
    const string genKey = "GENERATION-KEY", genSlug = "demo-gen";
    string genDh = Crypto.Sha256Hex($"{genSlug}:{Environment.MachineName}");

    JsonObject Entry(string token) => new()
    {
        ["token"] = token,
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    };

    // ---- Concurrent invalidators must not write over each other -----------
    //
    // Two denials arriving together used to read the same number and write the
    // same successor, so the second undid nothing; a slow one could even write
    // a value BELOW what a faster one had already put there, handing back a
    // generation a stale entry passes. The read and the write are one operation
    // under the generation lock now, and a value already at or above the
    // intended one is left alone.
    {
        string dir = Path.Combine(genRoot, "concurrent");
        Directory.CreateDirectory(dir);
        var cache = new Cache(dir, genKey, genDh, 72);
        cache.Save(Entry("before-the-denials"));
        long start = cache.Generation();

        var workers = new List<Process>();
        for (int i = 0; i < 6; i++)
        {
            var psi = new ProcessStartInfo { FileName = Environment.ProcessPath ?? "dotnet", UseShellExecute = false };
            if ((Environment.ProcessPath ?? "").EndsWith("dotnet"))
                psi.ArgumentList.Add(System.Reflection.Assembly.GetEntryAssembly()!.Location);
            psi.ArgumentList.Add("invalidator");
            psi.ArgumentList.Add(dir);
            psi.ArgumentList.Add(genKey);
            psi.ArgumentList.Add(genSlug);
            workers.Add(Process.Start(psi)!);
        }
        foreach (Process w in workers) w.WaitForExit(30_000);

        long after = cache.Generation();
        Check(after != Cache.UnreadableGeneration, "concurrent: the marker is still readable");
        Check(after > start, $"concurrent: the generation advanced ({start} -> {after})");
        // The entry each of them was refusing must not be servable by anyone.
        Check(new Cache(dir, genKey, genDh, 72).Load() is null,
            "concurrent: and nothing from before the denials is served");
    }

    // ---- A marker that cannot be verified refuses everything --------------
    //
    // It is exactly what somebody would leave behind to resurrect a refused
    // entry, so it is terminal: no load, no save, no buffered usage, until a
    // valid generation is durably written again.
    {
        string dir = Path.Combine(genRoot, "corrupt");
        Directory.CreateDirectory(dir);
        var cache = new Cache(dir, genKey, genDh, 72);
        cache.Save(Entry("cached-while-healthy"));
        Check(cache.Load() is not null, "corrupt: control — it loads while the marker is sound");

        string marker = Path.ChangeExtension(
            Path.Combine(dir, "license_" + Crypto.Sha256Hex(genKey)[..16] + ".json"), ".gen.json");
        File.WriteAllText(marker, "{\"data\":\"{\\\"generation\\\":1}\",\"mac\":\"deadbeef\"}");

        var fresh = new Cache(dir, genKey, genDh, 72);
        Check(fresh.Generation() == Cache.UnreadableGeneration, "corrupt: the marker reads as unreadable");
        Check(fresh.Load() is null, "corrupt: nothing is served");
        Check(!fresh.BumpDelta("api_call", 1, null), "corrupt: no usage is buffered");
        bool saveRefused = false;
        try { fresh.Save(Entry("would-be-written"), fresh.Generation(), fresh.LocalEpoch); }
        catch (CacheInvalidatedException) { saveRefused = true; }
        Check(saveRefused, "corrupt: and nothing is written");

        // A denial through a corrupt marker still re-establishes a valid one —
        // there is no previous number to add to, so the clock provides it.
        string? cleanup = fresh.Invalidate();
        var repaired = new Cache(dir, genKey, genDh, 72);
        Check(cleanup is null, "corrupt: the denial completes");
        Check(repaired.Generation() != Cache.UnreadableGeneration,
            "corrupt: and leaves a marker that reads again");
        Check(repaired.Load() is null, "corrupt: the entry from before is still not served");
        // A fresh validation: capture both guards, write, answer the denial.
        long repairEpoch = repaired.LocalEpoch;
        repaired.Save(Entry("after-the-repair"), repaired.Generation(), repairEpoch);
        Check(repaired.Load() is null, "corrupt: the entry alone does not lift the refusal");
        Check(repaired.TryEstablishEpoch(repairEpoch), "corrupt: the validation answers the denial");
        Check(repaired.Load()?["token"]?.GetValue<string>() == "after-the-repair",
            "corrupt: and a fresh validation caches normally afterwards");
    }

    // ---- A marker that cannot be written still refuses, in this process ----
    //
    // The latch is set before any disk work, so a denial takes effect even when
    // nothing can be persisted. The next request is an outage — the engine is
    // unreachable — and the offline fallback must NOT hand back the entry the
    // engine refused a moment ago.
    if (!OperatingSystem.IsWindows())
    {
        string dir = Path.Combine(genRoot, "unwritable");
        Directory.CreateDirectory(dir);
        var cache = new Cache(dir, genKey, genDh, 72);
        cache.Save(Entry("cached-before-the-denial"));
        Check(cache.Load() is not null, "unwritable: control — it loads to begin with");

        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            string? cleanup = cache.Invalidate();
            Check(cleanup is not null, "unwritable: the denial reports that the marker did not land");
            Check(cleanup!.Contains("this one will not"),
                "unwritable: and says this process refuses regardless");
            Check(cache.Invalidated, "unwritable: the latch is set");
            // The outage fallback: nothing was written, and it is still refused.
            Check(cache.Load() is null, "unwritable: the offline fallback serves nothing");
            Check(!cache.BumpDelta("api_call", 1, null), "unwritable: and buffers no usage");
        }
        finally
        {
            File.SetUnixFileMode(dir,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    try { Directory.Delete(genRoot, recursive: true); } catch (IOException) { }
}


// --- A generation is a match, not a minimum ---
{
    Console.WriteLine("an entry must carry THIS generation, not a bigger one:");
    string fRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-forge-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(fRoot);
    const string fKey = "FORGED-GENERATION-KEY", fSlug = "demo-forge";
    string fDh = Crypto.Sha256Hex($"{fSlug}:{Environment.MachineName}");
    string fEntry = Path.Combine(fRoot, "license_" + Crypto.Sha256Hex(fKey)[..16] + ".json");
    string fSpool = Path.ChangeExtension(fEntry, ".usage.json");

    // What whoever runs the machine can write: the seal key is derived from
    // this machine, so the file can be re-sealed by hand. The only thing they
    // choose here is the generation, and they choose it far in the future.
    void Forge(string path, JsonObject inner)
    {
        string data = inner.ToJsonString();
        string mac = Crypto.HmacSha256Hex(
            System.Text.Encoding.UTF8.GetBytes(Crypto.Sha256Hex("cache:" + fDh)), data);
        File.WriteAllText(path, new JsonObject { ["data"] = data, ["mac"] = mac }.ToJsonString());
    }

    const long farFuture = long.MaxValue - 1;
    Forge(fEntry, new JsonObject
    {
        ["token"] = "a-token-nobody-can-revoke",
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        ["generation"] = farFuture,
    });
    Forge(fSpool, new JsonObject
    {
        ["usage_deltas"] = new JsonObject { ["api_call"] = new JsonArray(
            new JsonObject { ["units"] = 9999, ["idempotency_key"] = "forged" }) },
        ["in_flight"] = new JsonObject(),
        ["generation"] = farFuture,
    });

    // The denial comes from ANOTHER process, and this one holds the entry lock
    // past its acquisition deadline — so the marker moves, the cleanup times
    // out, and the forged files survive it.
    //
    // Which process denies matters: if this one did, its own refusal would
    // answer before the generation was ever compared, and the comparison — the
    // thing under test — would never run.
    string fLock = Path.ChangeExtension(fEntry, ".lock");
    using (File.Open(fLock, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
    {
        var denyPsi = new ProcessStartInfo
        {
            FileName = Environment.ProcessPath ?? "dotnet",
            UseShellExecute = false,
        };
        if ((Environment.ProcessPath ?? "").EndsWith("dotnet"))
            denyPsi.ArgumentList.Add(System.Reflection.Assembly.GetEntryAssembly()!.Location);
        denyPsi.ArgumentList.Add("invalidator");
        denyPsi.ArgumentList.Add(fRoot);
        denyPsi.ArgumentList.Add(fKey);
        denyPsi.ArgumentList.Add(fSlug);

        using var denier = Process.Start(denyPsi)!;
        denier.WaitForExit(40_000);      // it waits 10 s for a lock it cannot get

        Check(File.Exists(fEntry) && File.Exists(fSpool),
            "forged: the cleanup timed out, so the forged files are still on disk");
    }

    {
        // This process has issued no denial, so nothing here is latched: the
        // generation comparison is what answers.
        var reader = new Cache(fRoot, fKey, fDh, 72);
        Check(!reader.Invalidated, "forged: this process holds no refusal of its own");
        Check(reader.Generation() != Cache.UnreadableGeneration && reader.Generation() != farFuture,
            "forged: the marker is a real generation, and not the forged one");
        Check(reader.Load() is null, "forged: a generation above the marker is not served");
        Check(reader.AllBufferedDeltas()["usage_deltas"]?.AsObject().Count == 0,
            "forged: and its buffered usage is not replayed");
    }

    // Once the lock is free the files go, and the answer does not change.
    var after = new Cache(fRoot, fKey, fDh, 72);
    Check(after.Invalidate() is null, "forged: with the lock free the denial cleans up");
    Check(!File.Exists(fEntry), "forged: the entry is gone");
    Check(after.Load() is null, "forged: and nothing is served");

    try { Directory.Delete(fRoot, recursive: true); } catch (IOException) { }
}

// --- A marker that cannot be written must not stop the cleanup ---
//
// The two used to be chained: the denial gave up the moment the marker failed,
// so the token and the spool stayed on disk. That is the case where removing
// the bytes matters MOST — the marker is the only thing another process would
// have refused on, and it is not there.
//
// Here only the MARKER is unwritable: its path is occupied by a directory, so
// the atomic replace cannot land while the entry beside it deletes normally.
{
    Console.WriteLine("a marker that cannot be written still clears the files:");
    string mRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-marker-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(mRoot);
    const string mKey = "MARKER-BLOCKED-KEY", mSlug = "demo-marker";
    string mDh = Crypto.Sha256Hex($"{mSlug}:{Environment.MachineName}");
    string mEntry = Path.Combine(mRoot, "license_" + Crypto.Sha256Hex(mKey)[..16] + ".json");
    string mSpool = Path.ChangeExtension(mEntry, ".usage.json");

    var seeded = new Cache(mRoot, mKey, mDh, 72);
    seeded.Save(new JsonObject
    {
        ["token"] = "cached-before-the-denial",
        ["features"] = new JsonArray("pro"),
        ["expires_at"] = "2099-01-01",
        ["usage_deltas"] = new JsonObject(),
        ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    });
    seeded.BumpDelta("api_call", 3, null);
    Check(File.Exists(mEntry) && File.Exists(mSpool), "marker: control — both files are there");

    // Occupy the marker's own path so the replace cannot succeed.
    Directory.CreateDirectory(Path.ChangeExtension(mEntry, ".gen.json"));

    string? cleanup = new Cache(mRoot, mKey, mDh, 72).Invalidate();
    Check(cleanup is not null, "marker: the denial reports that the marker did not land");
    Check(!File.Exists(mEntry), "marker: the token was deleted anyway");
    Check(!File.Exists(mSpool), "marker: and so was the buffered usage");

    try { Directory.Delete(mRoot, recursive: true); } catch (IOException) { }
}

// --- A denial whose marker cannot be written still refuses everything here ---
{
    Console.WriteLine("a denial that cannot be persisted:");
    if (!OperatingSystem.IsWindows())
    {
        string uRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-unwritten-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(uRoot);
        const string uKey = "UNWRITTEN-MARKER-KEY", uSlug = "demo-unwritten";
        string uDh = Crypto.Sha256Hex($"{uSlug}:{Environment.MachineName}");

        JsonObject Entry(string token) => new()
        {
            ["token"] = token,
            ["features"] = new JsonArray("pro"),
            ["expires_at"] = "2099-01-01",
            ["usage_deltas"] = new JsonObject(),
            ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        };

        var seeded = new Cache(uRoot, uKey, uDh, 72);
        seeded.Save(Entry("cached-before-the-denial"));
        Check(seeded.Load() is not null, "unwritten: control — it loads to begin with");

        // A validation already in flight when the denial arrives: it captured
        // both guards a moment ago and will try to publish afterwards.
        long inflightGeneration = seeded.Generation();
        long inflightEpoch = seeded.LocalEpoch;

        File.SetUnixFileMode(uRoot, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        string? cleanup;
        try
        {
            cleanup = seeded.Invalidate();
            Check(cleanup is not null, "unwritten: the denial reports the marker did not land");

            // The in-flight save must not publish. The marker did not move, so
            // the generation alone would have let it through — the local epoch
            // is what refuses it.
            bool refusedByEpoch = false;
            try { seeded.Save(Entry("the-denied-token"), inflightGeneration, inflightEpoch); }
            catch (CacheInvalidatedException) { refusedByEpoch = true; }
            catch (CacheUnavailableException)
            {
                // The read-only directory would refuse this write anyway. That
                // is NOT what is under test: the denial has to be what stops it,
                // because on a writable disk nothing else would.
            }
            Check(refusedByEpoch, "unwritten: an in-flight save is refused by the local epoch");

            // A FRESH Cache object is not a fresh opinion.
            var fresh = new Cache(uRoot, uKey, uDh, 72);
            Check(fresh.Invalidated, "unwritten: a fresh Cache object sees the denial");
            Check(fresh.Load() is null, "unwritten: and serves nothing");
            Check(!fresh.BumpDelta("api_call", 1, null), "unwritten: and buffers no usage");
            Check(!fresh.TryEstablishEpoch(inflightEpoch),
                "unwritten: the pre-denial epoch cannot clear the refusal");
        }
        finally
        {
            File.SetUnixFileMode(uRoot,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        // Only a validation that STARTED after the denial answers it.
        var recovering = new Cache(uRoot, uKey, uDh, 72);
        long afterEpoch = recovering.LocalEpoch;
        recovering.Save(Entry("after-the-denial"), recovering.Generation(), afterEpoch);
        Check(recovering.TryEstablishEpoch(afterEpoch), "unwritten: a later validation answers it");
        Check(recovering.Load()?["token"]?.GetValue<string>() == "after-the-denial",
            "unwritten: and only then is the cache served again");

        try { Directory.Delete(uRoot, recursive: true); } catch (IOException) { }
    }
}

// --- A refusal drops the licence from memory BEFORE the disk work ---
// Invalidating the cache can wait on two locks, up to the acquire timeout each.
// The held features used to be cleared only after that, so a client whose
// licence the engine had just refused kept answering HasFeature with yes for as
// long as another process held the cache. And a cleanup that did not finish was
// reported on LastCacheError only, never on the refusal the caller was handed.
{
    Console.WriteLine("revocation: memory first, cleanup failure beside the refusal");
    string rRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-revocation-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(rRoot);
    const string rKey = "REVOCATION-KEY", rSlug = "demo-revocation";
    string rHash = Crypto.Sha256Hex(rKey)[..16];

    int rPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        rPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string rUrl = $"http://localhost:{rPort}/";
    int rDenied = 0; // 0 = grant, 1 = 403 in the engine's envelope
    var rListener = new System.Net.HttpListener();
    rListener.Prefixes.Add(rUrl);
    rListener.Start();
    var rServing = new System.Threading.CancellationTokenSource();
    var rPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!rServing.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = rListener.GetContext(); } catch (Exception) { return; }
            int status = 200;
            string body;
            if (Volatile.Read(ref rDenied) == 1)
            {
                status = 403;
                body = "{\"status\":403,\"message\":\"Licence revoked\",\"reason\":\"license_revoked\"}";
            }
            else
            {
                body = ctx.Request.Url!.AbsolutePath.EndsWith("/challenge")
                    ? "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                      "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}"
                    : "{\"token\":\"a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c\",\"expires_at\":\"2099-01-01\"}";
            }
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });

    Client RClient(string dir) => new Client(new Config
    {
        ServerUrl = rUrl, AllowInsecureHttp = true, LicenseKey = rKey, ProductSlug = rSlug,
        CacheDir = dir, AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    });

    try
    {
        // 1) The refusal lands while another process holds the cache entry.
        string held = Path.Combine(rRoot, "held");
        Directory.CreateDirectory(held);
        using (var cli = RClient(held))
        {
            Volatile.Write(ref rDenied, 0);
            cli.Validate();
            Check(cli.HasFeature("pro"), "revocation: the online validation granted pro");

            Volatile.Write(ref rDenied, 1);
            System.Threading.Tasks.Task<Exception?> refused;
            bool grantedWhileWaiting;
            using (File.Open(Path.Combine(held, "license_" + rHash + ".lock"),
                       FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                refused = System.Threading.Tasks.Task.Run<Exception?>(() =>
                {
                    try { cli.Validate(); return null; } catch (Exception e) { return e; }
                });
                // Long enough for the denial to arrive and the invalidation to
                // be waiting on the lock held above.
                Thread.Sleep(1500);
                grantedWhileWaiting = cli.HasFeature("pro");
                Check(!refused.IsCompleted, "revocation: the invalidation is waiting on the held lock");
            }
            Check(!grantedWhileWaiting,
                "revocation: a refused licence grants nothing while the cache is still being cleared");
            Exception? thrown = refused.Result;
            Check(thrown is LicenseInvalidException { Reason: "license_revoked" },
                $"revocation: the denial is what the caller gets ({thrown?.GetType().Name})");
            Check(!cli.HasFeature("pro"), "revocation: and the licence stays dropped");
        }

        // 2) The cache cannot be removed: the denial carries the reason.
        string blocked = Path.Combine(rRoot, "blocked");
        Directory.CreateDirectory(blocked);
        using (var cli = RClient(blocked))
        {
            Volatile.Write(ref rDenied, 0);
            cli.Validate();
            Check(cli.HasFeature("pro"), "revocation: online again");
            // A non-empty directory where the usage spool belongs: a real
            // removal failure, not a simulated one.
            string spool = Path.Combine(blocked, "license_" + rHash + ".usage.json");
            Directory.CreateDirectory(spool);
            File.WriteAllText(Path.Combine(spool, "keep"), "x");

            Volatile.Write(ref rDenied, 1);
            LicenseInvalidException? denial = null;
            Exception? other = null;
            try { cli.Validate(); }
            catch (LicenseInvalidException e) { denial = e; }
            catch (Exception e) { other = e; }
            Check(denial is not null, $"revocation: the refusal is not replaced ({other?.GetType().Name})");
            Check(denial?.CacheCleanupError is not null,
                "revocation: the cleanup failure travels with the refusal");
            Check(denial?.CacheCleanupError == cli.LastCacheError,
                "revocation: and is the same one LastCacheError reports");
            Check(!cli.HasFeature("pro") && !cli.CheckQuota("api_call", 1),
                "revocation: a denied licence grants nothing");
        }

        // 3) InvalidateCache reports a removal it could not finish, like the
        // other SDKs, and drops the licence anyway.
        string stuck = Path.Combine(rRoot, "stuck");
        Directory.CreateDirectory(stuck);
        using (var cli = RClient(stuck))
        {
            Volatile.Write(ref rDenied, 0);
            cli.Validate();
            string spool = Path.Combine(stuck, "license_" + rHash + ".usage.json");
            Directory.CreateDirectory(spool);
            File.WriteAllText(Path.Combine(spool, "keep"), "x");

            SawabonaException? failed = null;
            try { cli.InvalidateCache(); }
            catch (SawabonaException e) { failed = e; }
            Check(failed?.CacheCleanupError is not null,
                "revocation: InvalidateCache throws when a file stays on disk");
            Check(failed?.CacheCleanupError == cli.LastCacheError,
                "revocation: with the reason LastCacheError reports");
            Check(!cli.HasFeature("pro"), "revocation: and the licence is dropped anyway");

            Directory.Delete(spool, recursive: true);
            bool cleanThrew = false;
            try { cli.InvalidateCache(); } catch (SawabonaException) { cleanThrew = true; }
            Check(!cleanThrew, "revocation: InvalidateCache is silent when the files are gone");
        }
    }
    finally
    {
        rServing.Cancel();
        rListener.Stop();
        try { rPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { Directory.Delete(rRoot, recursive: true); } catch (IOException) { }
    }
}

// --- An outage with nothing to fall back on ends the licence in memory too ---
// A validation that failed because the server was unreachable AND no cache
// could be served threw — and left HasFeature answering with what the previous
// success had granted. Three ways to have nothing to serve: the entry is gone,
// it cannot be read, or it is older than OfflineGraceHours. None is a refusal,
// so usage buffered on disk survives; and until a validation succeeds again,
// usage is kept locally rather than sent.
{
    Console.WriteLine("outage with no usable cache:");
    string oRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-outage-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(oRoot);
    const string oKey = "OUTAGE-KEY", oSlug = "demo-outage";
    string oHash = Crypto.Sha256Hex(oKey)[..16];
    string oDh = Crypto.Sha256Hex($"{oSlug}:{Environment.MachineName}");

    int oPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        oPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string oUrl = $"http://localhost:{oPort}/";
    int oState = 0; // 0 = online, 1 = unavailable (503), 2 = denied (403)
    var oSent = new List<(long Units, string? Bearer)>();
    var oListener = new System.Net.HttpListener();
    oListener.Prefixes.Add(oUrl);
    oListener.Start();
    var oServing = new System.Threading.CancellationTokenSource();
    var oPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!oServing.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = oListener.GetContext(); } catch (Exception) { return; }
            int status = 200;
            string body;
            string path = ctx.Request.Url!.AbsolutePath;
            int st = Volatile.Read(ref oState);
            if (st == 1) { status = 503; body = "{}"; }
            else if (st == 2)
            {
                status = 403;
                body = "{\"status\":403,\"message\":\"Licence revoked\",\"reason\":\"license_revoked\"}";
            }
            else if (path.EndsWith("/licenses/usage"))
            {
                using var reader = new StreamReader(ctx.Request.InputStream);
                var j = JsonNode.Parse(reader.ReadToEnd())!.AsObject();
                lock (oSent) oSent.Add((j["units"]!.GetValue<long>(), ctx.Request.Headers["Authorization"]));
                body = "{\"status\":\"ok\"}";
            }
            else
            {
                body = path.EndsWith("/challenge")
                    ? "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                      "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}"
                    : "{\"token\":\"a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c\",\"expires_at\":\"2099-01-01\"}";
            }
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
            ctx.Response.StatusCode = status;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });

    Client OClient(string dir) => new Client(new Config
    {
        ServerUrl = oUrl, AllowInsecureHttp = true, LicenseKey = oKey, ProductSlug = oSlug,
        CacheDir = dir, AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
        OfflineGraceHours = 1,
    });
    long Spooled(string dir) => new Cache(dir, oKey, oDh, 1_000_000).BufferedUnitsAll(new JsonObject(), "api_call");

    try
    {
        foreach (string state in new[] { "missing", "unreadable", "over_age" })
        {
            string dir = Path.Combine(oRoot, state);
            Directory.CreateDirectory(dir);
            lock (oSent) oSent.Clear();
            using var cli = OClient(dir);
            Volatile.Write(ref oState, 0);
            cli.Validate();
            Check(cli.HasFeature("pro"), $"outage[{state}]: the online validation granted pro");
            // Usage buffered before the outage must survive it.
            new Cache(dir, oKey, oDh, 1_000_000).BumpDelta("api_call", 3, null);

            string entry = Path.Combine(dir, "license_" + oHash + ".json");
            if (state == "over_age")
            {
                var raw = new Cache(dir, oKey, oDh, 1_000_000);
                JsonObject inner = raw.Load()!;
                inner["cached_at"] = (double)(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 2 * 3600);
                raw.Save(inner);
            }
            else
            {
                File.Delete(entry);
                // A directory where the entry belongs: unreadable for root too.
                if (state == "unreadable") Directory.CreateDirectory(entry);
            }

            Volatile.Write(ref oState, 1);
            bool failed = false;
            try { cli.Validate(); } catch (SawabonaException) { failed = true; }
            Check(failed, $"outage[{state}]: nothing to serve, validation fails");
            Check(!cli.HasFeature("pro"), $"outage[{state}]: the features a previous success granted are dropped");

            // The server is back, but this client has not validated again.
            Volatile.Write(ref oState, 0);
            Usage u = cli.TrackUsage("api_call", 2);
            int sentBefore;
            lock (oSent) sentBefore = oSent.Count;
            Check(u.Status == "offline" && sentBefore == 0,
                $"outage[{state}]: usage while awaiting revalidation is kept, not sent ({sentBefore} sent)");
            Check(Spooled(dir) == 5, $"outage[{state}]: buffered usage survived ({Spooled(dir)})");

            if (state == "unreadable") Directory.Delete(entry);
            Check(cli.Validate().Source == "online" && cli.HasFeature("pro"),
                $"outage[{state}]: recovery restores the licence");
            Check(cli.TrackUsage("api_call", 1).Status == "ok", $"outage[{state}]: usage is sent again");
            List<long> units;
            bool allBearer;
            lock (oSent)
            {
                units = oSent.ConvertAll(x => x.Units);
                allBearer = oSent.TrueForAll(x => x.Bearer?.StartsWith("Bearer ") == true);
            }
            units.Sort();
            Check(string.Join(",", units) == "1,2,3", $"outage[{state}]: the kept events are replayed ({string.Join(",", units)})");
            Check(allBearer, $"outage[{state}]: every usage request carried a token");
            Check(Spooled(dir) == 0, $"outage[{state}]: nothing left buffered");
        }

        // A refusal ends the wait: usage is no longer silently buffered.
        string rdir = Path.Combine(oRoot, "refused");
        Directory.CreateDirectory(rdir);
        using (var cli = OClient(rdir))
        {
            Volatile.Write(ref oState, 0);
            cli.Validate();
            File.Delete(Path.Combine(rdir, "license_" + oHash + ".json"));
            Volatile.Write(ref oState, 1);
            try { cli.Validate(); } catch (SawabonaException) { }
            Volatile.Write(ref oState, 2);
            bool denied = false;
            try { cli.Validate(); } catch (LicenseInvalidException) { denied = true; }
            Check(denied && !cli.HasFeature("pro"), "outage: a later denial is thrown and grants nothing");
            bool refused = false;
            try { cli.TrackUsage("api_call", 1); } catch (SawabonaException) { refused = true; }
            Check(refused, "outage: after a refusal, usage is sent (and refused), not kept");
        }
    }
    finally
    {
        oServing.Cancel();
        oListener.Stop();
        try { oPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { Directory.Delete(oRoot, recursive: true); } catch (IOException) { }
    }
}

{
    // --- A positive answer that resumes after a denial restores nothing ---
    //
    // Two threads validate the same client. The server holds the FIRST
    // validation's answer until a second validation has been denied and
    // revoked the licence; then it releases the first answer, a success. The
    // first call must not publish what the denial took away: no success
    // result, no features, no token.
    Console.WriteLine("an obsolete validation restores nothing:");
    string obRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-obsolete-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(obRoot);
    const string obKey = "OBSOLETE-KEY", obSlug = "demo-obsolete";
    int obPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        obPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string obUrl = $"http://localhost:{obPort}/";
    int obValidateSeen = 0;      // validate requests so far
    int obDeny = 0;              // 1: every challenge is denied (403)
    int obUsageWithBearer = 0;   // usage requests that carried a token
    var obFirstArrived = new ManualResetEventSlim(false);
    var obReleaseFirst = new ManualResetEventSlim(false);
    var obListener = new System.Net.HttpListener();
    obListener.Prefixes.Add(obUrl);
    obListener.Start();
    var obServing = new System.Threading.CancellationTokenSource();
    var obPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!obServing.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = obListener.GetContext(); } catch (Exception) { return; }
            // Each request on its own thread: the held answer must not block
            // the denial that has to land while it is held.
            System.Threading.Tasks.Task.Run(() =>
            {
                int status = 200;
                string body;
                string path = ctx.Request.Url!.AbsolutePath;
                if (path.EndsWith("/challenge"))
                {
                    if (Volatile.Read(ref obDeny) == 1)
                    {
                        status = 403;
                        body = "{\"status\":403,\"message\":\"Licence revoked\",\"reason\":\"license_revoked\"}";
                    }
                    else
                    {
                        body = "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                               "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}";
                    }
                }
                else if (path.EndsWith("/licenses/validate"))
                {
                    if (Interlocked.Increment(ref obValidateSeen) == 1)
                    {
                        obFirstArrived.Set();
                        obReleaseFirst.Wait(TimeSpan.FromSeconds(20));
                    }
                    body = "{\"token\":\"a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c\",\"expires_at\":\"2099-01-01\"}";
                }
                else if (path.EndsWith("/licenses/usage"))
                {
                    if (ctx.Request.Headers["Authorization"]?.StartsWith("Bearer ") == true)
                        Interlocked.Increment(ref obUsageWithBearer);
                    body = "{\"status\":\"ok\"}";
                }
                else
                {
                    body = "{}";
                }
                byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
                try
                {
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = raw.Length;
                    ctx.Response.OutputStream.Write(raw, 0, raw.Length);
                    ctx.Response.Close();
                }
                catch (Exception) { }
            });
        }
    });
    try
    {
        using var cli = new Client(new Config
        {
            ServerUrl = obUrl, AllowInsecureHttp = true, LicenseKey = obKey, ProductSlug = obSlug,
            CacheDir = obRoot, AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 30,
        });
        // The first validation: its answer is held at the server.
        var first = System.Threading.Tasks.Task.Run(() =>
        {
            try { cli.Validate(); return "success"; }
            catch (LicenseInvalidException) { return "denied"; }
            catch (SawabonaException) { return "failed"; }
        });
        Check(obFirstArrived.Wait(TimeSpan.FromSeconds(10)), "obsolete: the first validation reached the server and is held");
        // The second validation: denied, and the denial completes.
        Volatile.Write(ref obDeny, 1);
        bool denied = false;
        try { cli.Validate(); } catch (LicenseInvalidException) { denied = true; }
        Check(denied, "obsolete: the second validation is denied");
        Check(!cli.HasFeature("pro"), "obsolete: the denial dropped the features");
        // Now the older positive answer resumes.
        Volatile.Write(ref obDeny, 0);
        obReleaseFirst.Set();
        string outcome = first.Wait(TimeSpan.FromSeconds(30)) ? first.Result : "timed out";
        Check(outcome != "success", $"obsolete: the older positive answer does not return success ({outcome})");
        Check(!cli.HasFeature("pro"), "obsolete: the older positive answer did not restore HasFeature");
        // Whatever usage does now — kept locally, or refused because the
        // invalidated cache cannot keep it — it sends nothing with the token
        // the denial revoked and the obsolete answer carried.
        try { cli.TrackUsage("api_call", 1); } catch (SawabonaException) { }
        Check(Volatile.Read(ref obUsageWithBearer) == 0,
            "obsolete: no usage request carried the revoked token");
    }
    finally
    {
        obReleaseFirst.Set();
        obServing.Cancel();
        obListener.Stop();
        try { obPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { Directory.Delete(obRoot, recursive: true); } catch (IOException) { }
    }
}
{
    // --- A malformed answer fails the validation and drops the grant ---
    // --- Usage is authenticated with the token in memory ---
    Console.WriteLine("malformed answers drop the grant / the token stays in memory:");
    string mfRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-malformed-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(mfRoot);
    const string mfKey = "MALFORMED-KEY", mfSlug = "demo-malformed";
    const string mfToken = "a.eyJmZWF0dXJlcyI6WyJwcm8iXX0.c";
    string mfHash = Crypto.Sha256Hex(mfKey)[..16];
    int mfPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        mfPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string mfUrl = $"http://localhost:{mfPort}/";
    string? mfBody = null;       // null: a well-formed success; otherwise served verbatim
    string? mfChallenge = null;  // null: a well-formed challenge; otherwise served verbatim
    var mfSent = new List<string?>();
    var mfListener = new System.Net.HttpListener();
    mfListener.Prefixes.Add(mfUrl);
    mfListener.Start();
    var mfServing = new System.Threading.CancellationTokenSource();
    var mfPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!mfServing.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = mfListener.GetContext(); } catch (Exception) { return; }
            string body;
            string path = ctx.Request.Url!.AbsolutePath;
            if (path.EndsWith("/licenses/usage"))
            {
                lock (mfSent) mfSent.Add(ctx.Request.Headers["Authorization"]);
                body = "{\"status\":\"ok\"}";
            }
            else if (path.EndsWith("/challenge"))
            {
                string? c = Volatile.Read(ref mfChallenge);
                body = c ?? "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                            "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}";
            }
            else
            {
                string? m = Volatile.Read(ref mfBody);
                body = m ?? "{\"token\":\"" + mfToken + "\",\"expires_at\":\"2099-01-01\"}";
            }
            byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentType = "application/json";
            ctx.Response.ContentLength64 = raw.Length;
            ctx.Response.OutputStream.Write(raw, 0, raw.Length);
            ctx.Response.Close();
        }
    });
    Client MfClient(string dir) => new Client(new Config
    {
        ServerUrl = mfUrl, AllowInsecureHttp = true, LicenseKey = mfKey, ProductSlug = mfSlug,
        CacheDir = dir, AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
    });
    try
    {
        // Each case: a validation body, or a challenge body, served verbatim
        // in place of the well-formed one. Every one of them used to escape
        // as something other than a SawabonaException — a JsonException, an
        // InvalidOperationException from GetValue<T>() on a value of another
        // type — and the features a previous validation granted stayed.
        const string mfPlanNumber = "a.eyJmZWF0dXJlcyI6WyJwcm8iXSwicGxhbiI6N30.c";   // {"features":["pro"],"plan":7}
        const string mfFeaturesString = "a.eyJmZWF0dXJlcyI6InBybyJ9.c";               // {"features":"pro"}
        const string mfPayloadArray = "a.WzEsMl0.c";                                   // [1,2]
        var malformed = new (string Name, string? Challenge, string? Validate)[]
        {
            ("not-json", null, "this is not json"),
            ("null", null, "null"),
            ("array", null, "[]"),
            ("token-number", null, "{\"token\":5}"),
            ("token-empty", null, "{\"token\":\"\"}"),
            // Invalid optional fields of an otherwise well-formed validation.
            ("expires-at-number", null, "{\"token\":\"" + mfToken + "\",\"expires_at\":5}"),
            ("permit-number", null, "{\"token\":\"" + mfToken + "\",\"permit\":7}"),
            ("jwt-plan-number", null, "{\"token\":\"" + mfPlanNumber + "\"}"),
            ("jwt-features-string", null, "{\"token\":\"" + mfFeaturesString + "\"}"),
            ("jwt-payload-array", null, "{\"token\":\"" + mfPayloadArray + "\"}"),
            ("jwt-payload-not-base64", null, "{\"token\":\"a.!!!.c\"}"),
            // Challenges of the wrong shape, and of the wrong field types.
            ("challenge-null", "null", null),
            ("challenge-array", "[]", null),
            ("challenge-id-number", "{\"challenge_id\":5,\"seed\":42,\"ops\":[]}", null),
            ("challenge-ops-string", "{\"challenge_id\":\"ch-001\",\"seed\":42,\"ops\":\"rotate\"}", null),
            ("challenge-seed-string", "{\"challenge_id\":\"ch-001\",\"seed\":\"42\",\"ops\":[]}", null),
            ("challenge-seed-missing", "{\"challenge_id\":\"ch-001\",\"ops\":[]}", null),
            ("challenge-require-gpv-string",
                "{\"challenge_id\":\"ch-001\",\"seed\":42,\"ops\":[],\"require_gpv\":\"yes\"}", null),
        };
        foreach (var (name, challenge, validate) in malformed)
        {
            string dir = Path.Combine(mfRoot, name);
            Directory.CreateDirectory(dir);
            using var cli = MfClient(dir);
            Volatile.Write(ref mfBody, null);
            Volatile.Write(ref mfChallenge, null);
            cli.Validate();
            Check(cli.HasFeature("pro"), $"malformed[{name}]: the first validation granted pro");
            // No usable cache: the entry the success wrote is gone.
            File.Delete(Path.Combine(dir, "license_" + mfHash + ".json"));
            Volatile.Write(ref mfBody, validate);
            Volatile.Write(ref mfChallenge, challenge);
            string failure;
            try { cli.Validate(); failure = "(no error)"; }
            catch (SawabonaException) { failure = "sdk"; }
            catch (Exception e) { failure = e.GetType().Name; }
            Check(failure == "sdk", $"malformed[{name}]: the validation fails as the SDK's own error ({failure})");
            Check(!cli.HasFeature("pro"), $"malformed[{name}]: the previous grant is dropped");
        }
        Volatile.Write(ref mfBody, null);
        Volatile.Write(ref mfChallenge, null);
        // Comment 9, part one: the cache cannot be written.
        {
            string notADir = Path.Combine(mfRoot, "notadir");
            File.WriteAllText(notADir, "x");
            string outcome;
            try
            {
                using var cli = MfClient(notADir);
                Validation v = cli.Validate();
                lock (mfSent) mfSent.Clear();
                Usage u = cli.TrackUsage("api_call", 1);
                string? bearer;
                lock (mfSent) bearer = mfSent.Count == 1 ? mfSent[0] : $"({mfSent.Count} requests)";
                outcome = v.Source == "online" && u.Status == "ok" && bearer == "Bearer " + mfToken
                    ? "ok" : $"source={v.Source} status={u.Status} bearer={bearer}";
            }
            catch (Exception e) { outcome = e.GetType().Name + ": " + e.Message; }
            Check(outcome == "ok", $"token: usage stays authenticated when the token cache cannot be written ({outcome})");
        }
        // Comment 9, part two: the token file is removed after the validation.
        {
            string dir = Path.Combine(mfRoot, "removed");
            Directory.CreateDirectory(dir);
            using var cli = MfClient(dir);
            cli.Validate();
            File.Delete(Path.Combine(dir, "license_" + mfHash + ".json"));
            lock (mfSent) mfSent.Clear();
            Usage u = cli.TrackUsage("api_call", 1);
            string? bearer;
            lock (mfSent) bearer = mfSent.Count == 1 ? mfSent[0] : $"({mfSent.Count} requests)";
            Check(u.Status == "ok" && bearer == "Bearer " + mfToken,
                $"token: usage stays authenticated after the token file was removed ({u.Status}, {bearer})");
        }
    }
    finally
    {
        mfServing.Cancel();
        mfListener.Stop();
        try { mfPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { Directory.Delete(mfRoot, recursive: true); } catch (IOException) { }
    }
}
{
    // --- A denial on one client fences the other's in-flight cache fallback ---
    //
    // Two clients of the same licence in one process share a cache file. The
    // fence a client put on its own grant — a counter moved by its own
    // refusals — did not see a denial received by the OTHER client: A, held
    // after reading a valid cached entry, published it after B had been
    // denied and had invalidated the cache. The fence now lives with the
    // licence (the cache's epoch and generation), shared by both.
    Console.WriteLine("a denial on one client fences the other's cache fallback:");
    string shRoot = Path.Combine(Path.GetTempPath(), "sawabona-cs-shared-fence-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(shRoot);
    const string shKey = "SHARED-FENCE-KEY", shSlug = "demo-shared";
    // {"features":["pro"],"exp":4102444800}: the dev-only unsigned cache path
    // dates the token before serving it.
    const string shToken = "a.eyJmZWF0dXJlcyI6WyJwcm8iXSwiZXhwIjo0MTAyNDQ0ODAwfQ.c";
    int shPort;
    using (var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0))
    {
        probe.Start();
        shPort = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
    }
    string shUrl = $"http://localhost:{shPort}/";
    int shMode = 0;               // 0: online; 1: outage (503); 2: denied (403)
    int shUsageWithBearer = 0;    // usage requests that carried a token
    var shListener = new System.Net.HttpListener();
    shListener.Prefixes.Add(shUrl);
    shListener.Start();
    var shServing = new System.Threading.CancellationTokenSource();
    var shPump = System.Threading.Tasks.Task.Run(() =>
    {
        while (!shServing.IsCancellationRequested)
        {
            System.Net.HttpListenerContext ctx;
            try { ctx = shListener.GetContext(); } catch (Exception) { return; }
            System.Threading.Tasks.Task.Run(() =>
            {
                int status = 200;
                string body;
                string path = ctx.Request.Url!.AbsolutePath;
                int mode = Volatile.Read(ref shMode);
                if (path.EndsWith("/challenge"))
                {
                    if (mode == 1) { status = 503; body = "{}"; }
                    else if (mode == 2)
                    {
                        status = 403;
                        body = "{\"status\":403,\"message\":\"Licence revoked\",\"reason\":\"license_revoked\"}";
                    }
                    else
                    {
                        body = "{\"challenge_id\":\"ch-001\",\"seed\":42,\"proof_version\":1," +
                               "\"ops\":[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]}";
                    }
                }
                else if (path.EndsWith("/licenses/validate"))
                {
                    body = "{\"token\":\"" + shToken + "\",\"expires_at\":\"2099-01-01\"}";
                }
                else if (path.EndsWith("/licenses/usage"))
                {
                    if (ctx.Request.Headers["Authorization"]?.StartsWith("Bearer ") == true)
                        Interlocked.Increment(ref shUsageWithBearer);
                    body = "{\"status\":\"ok\"}";
                }
                else
                {
                    body = "{}";
                }
                byte[] raw = System.Text.Encoding.UTF8.GetBytes(body);
                try
                {
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = raw.Length;
                    ctx.Response.OutputStream.Write(raw, 0, raw.Length);
                    ctx.Response.Close();
                }
                catch (Exception) { }
            });
        }
    });
    Client ShClient() => new Client(new Config
    {
        ServerUrl = shUrl, AllowInsecureHttp = true, LicenseKey = shKey, ProductSlug = shSlug,
        CacheDir = shRoot, AllowUnsignedFallback = true, AllowInsecureOfflineCache = true,
        RetryAttempts = 1, TimeoutSeconds = 30,
    });
    try
    {
        using var a = ShClient();
        using var b = ShClient();
        Validation first = a.Validate();
        Check(first.Valid && a.HasFeature("pro"), "shared fence: A validated online and holds pro");

        // The engine is out: A falls back to the cache, and is held right
        // after it has read the entry — valid, this process has refused
        // nothing yet — and before it publishes.
        Volatile.Write(ref shMode, 1);
        var aLoaded = new ManualResetEventSlim(false);
        var aResume = new ManualResetEventSlim(false);
        a.OnCacheEntryLoaded = () => { aLoaded.Set(); aResume.Wait(TimeSpan.FromSeconds(20)); };
        var held = System.Threading.Tasks.Task.Run(() =>
        {
            try { return a.Validate().Source; }
            catch (LicenseInvalidException) { return "denied"; }
            catch (SawabonaException) { return "failed"; }
        });
        Check(aLoaded.Wait(TimeSpan.FromSeconds(10)), "shared fence: A read the cached entry and is held before publishing");

        // Meanwhile B is denied, and the denial completes: features dropped,
        // cache invalidated.
        Volatile.Write(ref shMode, 2);
        bool denied = false;
        try { b.Validate(); } catch (LicenseInvalidException) { denied = true; }
        Check(denied, "shared fence: B's validation is denied");
        Check(!b.HasFeature("pro"), "shared fence: the denial dropped B's features");

        // A resumes with the entry it read before the denial.
        aResume.Set();
        string outcome = held.Wait(TimeSpan.FromSeconds(30)) ? held.Result : "timed out";
        Check(outcome == "failed", $"shared fence: A's held cache fallback does not succeed ({outcome})");
        Check(!a.HasFeature("pro"), "shared fence: A did not restore access");
        try { a.TrackUsage("api_call", 1); } catch (SawabonaException) { }
        Check(Volatile.Read(ref shUsageWithBearer) == 0, "shared fence: no usage went out with the denied licence's token");
    }
    finally
    {
        shServing.Cancel();
        shListener.Stop();
        try { shPump.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { Directory.Delete(shRoot, recursive: true); } catch (IOException) { }
    }
}
if (Sawabona.Tests.QuotaRefusalTests.Run() != 0) fails++;
if (Sawabona.Tests.OfflineTokenTests.Run() != 0) fails++;
if (Sawabona.Tests.BillingTests.Run() != 0) fails++;
if (Sawabona.Tests.TrustAnchorTests.Run() != 0) fails++;

if (fails > 0) { Console.WriteLine($"FAILED ({fails})"); return 1; }
Console.WriteLine("all passed");
return 0;
