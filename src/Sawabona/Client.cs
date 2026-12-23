using System.Collections.Frozen;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using System.Threading;

namespace Sawabona;

/// <summary>Construction options; unset fields take the documented defaults.</summary>
public sealed class Config
{
    public required string ServerUrl { get; init; }
    public required string LicenseKey { get; init; }
    public required string ProductSlug { get; init; }
    public string? CacheDir { get; init; }
    public int OfflineGraceHours { get; init; } = 72;
    public int RetryAttempts { get; init; } = 3;
    public int TimeoutSeconds { get; init; } = 10;
    /// <summary>Pinned {kid -> base64 Ed25519 public key} trust anchors for
    /// verifying the signed entitlement. Pin current + next for rotation. Added
    /// to the keys built in for the hosted engine
    /// (<see cref="Client.HostedTrustAnchors"/>, for a <see cref="ServerUrl"/>
    /// whose host is in <see cref="Client.HostedEngineHosts"/>); required for any
    /// other host, or the constructor throws. The SDK fails closed on a
    /// missing/unverifiable entitlement (downgrade protection).</summary>
    public IReadOnlyDictionary<string, string>? TrustedKeys { get; init; }
    /// <summary>DEVELOPMENT-ONLY escape hatch for unsigned/TLS-only operation on
    /// the ONLINE path ONLY, refused by the constructor when
    /// <c>SAWABONA_ENVIRONMENT</c> says production. Default false = signed
    /// entitlements required, everywhere: constructing a client with no trust
    /// anchor throws, and a client denies an ONLINE response that carries no
    /// signed entitlement (downgrade protection). Set true to (a) allow
    /// constructing a client with no trust anchor and (b) tolerate a missing
    /// signed entitlement online (falls back to TLS-trust), for a local engine
    /// that does not sign. This flag does NOT authorize serving an unsigned
    /// OFFLINE cache — an offline cached token is served only when its Ed25519
    /// envelope verifies against a trust anchor. The distinct
    /// <see cref="AllowInsecureOfflineCache"/> is the sole way to serve an
    /// unsigned offline cache.</summary>
    public bool AllowUnsignedFallback { get; init; } = false;
    /// <summary>DEV-ONLY escape hatch that permits serving an UNSIGNED (non
    /// signature-verified) OFFLINE cache entry — a temporal-only fallback.
    /// Default false. It is DISABLED in production (the constructor throws if set
    /// while <c>SAWABONA_ENVIRONMENT</c> is production, prod or staging) and is NEVER implied by
    /// <see cref="AllowUnsignedFallback"/> (which governs the online path only): the two
    /// concerns are deliberately separate. An unsigned offline cache is forgeable,
    /// so pin an Ed25519 key (<see cref="TrustedKeys"/>) for offline-authoritative
    /// operation. Even here, a cached token that is expired or cannot be decoded
    /// is refused.</summary>
    public bool AllowInsecureOfflineCache { get; init; } = false;
    /// <summary>Development-only: accept an <c>http://</c> <see cref="ServerUrl"/>.
    /// Loopback addresses ONLY, and the constructor refuses it, whatever the URL,
    /// whenever <c>SAWABONA_ENVIRONMENT</c> says production. Without it an <c>http://</c> URL
    /// is refused — the licence key travels in the request body, so plain HTTP
    /// hands it to anyone on the path.</summary>
    public bool AllowInsecureHttp { get; init; } = false;
}

public sealed record Validation(
    bool Valid, string Status, string Token, IReadOnlyList<string> Features,
    string Source, string? Plan, string? Tier, string? PlanName,
    long DeviceCount, long DeviceLimit)
{
    public bool HasFeature(string f) => Features.Contains(f);
}

public sealed record Usage(string Status, string Message, long CurrentUsage, long UsageLimit)
{
    public bool Offline => Status == "offline";
}

/// <summary>
/// A buffered usage event the engine refused for good during a replay
/// (<c>reason: "quota_exhausted"</c>). It has been removed from the offline
/// buffer and will never be sent again. Read them with
/// <see cref="Client.TakeDroppedUsage"/>.
/// </summary>
public sealed record DroppedUsage(
    string EventType, long Units, string IdempotencyKey, string Reason, DateTimeOffset? ResetsAt);

public sealed class Client : IDisposable
{
    private static readonly JsonSerializerOptions Compact = new() { WriteIndented = false, TypeInfoResolver = new DefaultJsonTypeInfoResolver() };

    /// <summary>
    /// The engines Sawabona hosts. A client whose <see cref="Config.ServerUrl"/>
    /// names one of these hosts (exact match, case-insensitive, port ignored)
    /// trusts <see cref="HostedTrustAnchors"/> without the caller pinning
    /// anything. Canonical source: <c>sawabona/docs/hosted-trust-anchors.json</c>
    /// in the engine repository.
    /// </summary>
    public static readonly IReadOnlySet<string> HostedEngineHosts =
        new[] { "api.sawabona.dev" }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The Ed25519 keys the hosted engine signs entitlements with,
    /// <c>{kid -> public_key_b64}</c>. Canonical source:
    /// <c>sawabona/docs/hosted-trust-anchors.json</c> in the engine repository,
    /// which a parity test checks every SDK against.
    /// </summary>
    /// <remarks>Compiled in on purpose: a licence's adversary is the machine's own
    /// user, who can install a CA and intercept https, so a key fetched at run
    /// time anchors nothing. Added to the caller's pinned keys for a hosted host
    /// only; a self-hosted engine signs with its own key, which its caller
    /// pins.</remarks>
    public static readonly IReadOnlyDictionary<string, string> HostedTrustAnchors =
        new Dictionary<string, string>
        {
            ["ed25519-catalog-1"] = "wgojmtGrKj6wPEg6f+edNf2Ughlc+gJ2hC0f0mi5PDo=",
        }.ToFrozenDictionary();

    /// <summary>The embedded keys when <paramref name="serverUrl"/> names a hosted
    /// engine, else none.</summary>
    internal static IReadOnlyDictionary<string, string> HostedTrustAnchorsFor(string serverUrl)
    {
        if (Uri.TryCreate(serverUrl, UriKind.Absolute, out Uri? parsed) && HostedEngineHosts.Contains(parsed.Host))
            return HostedTrustAnchors;
        return FrozenDictionary<string, string>.Empty;
    }

    private readonly string _serverUrl;
    private readonly string _licenseKey;
    /// <summary>Compared against the envelope's signed <c>license_key_digest</c>.</summary>
    private readonly string _licenseKeyDigest;
    private readonly string _productSlug;
    private readonly string _deviceHash;
    private readonly int _retryAttempts;
    private readonly HttpClient _http;
    private readonly Cache _cache;
    private readonly Entitlement.TrustedKeys _trustedKeys;
    private readonly bool _allowUnsignedFallback;
    private readonly bool _allowInsecureOfflineCache;
    private readonly bool _isProduction;
    private readonly object _featuresLock = new();
    // Buffered events the engine refused for good; TakeDroppedUsage hands them over.
    private readonly List<DroppedUsage> _droppedUsage = new();
    private IReadOnlyList<string> _features = Array.Empty<string>();

    // Set when a validation found neither the server nor a cache this client
    // would serve, and so dropped the features. Usage tracked in that state is
    // kept locally instead of being sent: the cached token is not this client's
    // to use until a validation succeeds again. Cleared by an online success,
    // an accepted cache fallback, and a refusal. Guarded by _featuresLock.
    private bool _awaitingRevalidation;

    // The bearer token the last accepted validation returned — an online
    // success or a verified cache fallback. Usage and replay send THIS, not
    // whatever the token file holds: a validation the engine granted is
    // authenticated whether or not the cache could be written, and a token
    // file removed or rewritten underneath does not change what this client
    // was granted. Cleared with the features on a refusal. Guarded by
    // _featuresLock.
    private string? _bearer;

    // Moves on every refusal (Revoke). A validation captures it when its
    // exchange starts and publishes its grant only if it has not moved since:
    // an older positive answer resuming after a denial must not restore what
    // the denial took away. This counter is this client's own; the licence's
    // epoch and its generation on disk, shared by every client of the same
    // licence in this process, fence the same publication (PublishGrant).
    private long _grantEpoch;

    private long GrantEpoch
    {
        get { lock (_featuresLock) { return _grantEpoch; } }
    }

    private void SetFeatures(IReadOnlyList<string> features, bool awaitingRevalidation = false)
    {
        lock (_featuresLock)
        {
            _features = features;
            _awaitingRevalidation = awaitingRevalidation;
        }
    }

    // Publish a grant — features and the token that authenticates usage —
    // unless a refusal happened since the exchange that earned it started:
    // this client's own (its grant epoch), another client of the same licence
    // in this process (the licence epoch), or another process (the generation
    // on disk). Returns false, publishing nothing, when the grant is obsolete.
    private bool PublishGrant(IReadOnlyList<string> features, string token, long grantEpochAtStart,
        long startedAtEpoch, long startedAtGeneration)
    {
        return _cache.PublishIfCurrent(startedAtEpoch, startedAtGeneration, () =>
        {
            lock (_featuresLock)
            {
                if (_grantEpoch != grantEpochAtStart) return false;
                _features = features;
                _bearer = token;
                _awaitingRevalidation = false;
                return true;
            }
        });
    }

    // An answer that was obsolete by the time it could be published: the
    // licence was denied meanwhile, by this client or by another one in this
    // process. What this client held is dropped with it — the token above
    // all, so no usage goes out under a licence the engine has refused.
    private void DropObsoleteGrant()
    {
        lock (_featuresLock)
        {
            _features = Array.Empty<string>();
            _bearer = null;
            _awaitingRevalidation = true;
        }
    }

    /// <summary>
    /// Called by <see cref="ValidateFromCache"/> after a cache entry is read and
    /// before anything is published. A test hook: it is how the test that
    /// denies the licence through another client, between the read and the
    /// publication, holds this one at exactly that point.
    /// </summary>
    internal Action? OnCacheEntryLoaded;

    private string? Bearer
    {
        get { lock (_featuresLock) { return _bearer; } }
    }

    private bool AwaitingRevalidation
    {
        get { lock (_featuresLock) { return _awaitingRevalidation; } }
    }

    public Client(Config cfg) : this(cfg, null) { }

    /// <param name="cfg">The client's configuration.</param>
    /// <param name="handler">A test seam: the HTTP handler to send through
    /// instead of the one built here. Null in every public construction.</param>
    internal Client(Config cfg, HttpMessageHandler? handler)
    {
        if (string.IsNullOrEmpty(cfg.ServerUrl) || string.IsNullOrEmpty(cfg.LicenseKey) || string.IsNullOrEmpty(cfg.ProductSlug))
            throw new SawabonaException("ServerUrl, LicenseKey and ProductSlug are required");

        // The development opt-ins weaken what the client accepts; none of them
        // is honoured in production, whatever URL it names.
        _isProduction = SawabonaEnvironment.IsProduction();
        RefuseDevelopmentOptInsInProduction(cfg, _isProduction);

        // Checked BEFORE the key is stored: it must not be assigned to a client
        // that would send it over a transport that does not protect it.
        _serverUrl = CheckServerUrl(cfg.ServerUrl, cfg.AllowInsecureHttp, _isProduction);
        _licenseKey = cfg.LicenseKey;
        _licenseKeyDigest = Entitlement.LicenseKeyDigest(cfg.LicenseKey);
        _productSlug = cfg.ProductSlug;
        _retryAttempts = cfg.RetryAttempts > 0 ? cfg.RetryAttempts : 3;
        _deviceHash = Crypto.Sha256Hex($"{cfg.ProductSlug}:{Environment.MachineName}");
        // Redirects are NOT followed. Every request this client makes carries
        // the licence key — in the body of the challenge and the validate, in
        // the Authorization header of the usage call — and HttpClient follows
        // them by default, with 307/308 re-sending the body unchanged. One
        // would hand the key to a host that passed none of the checks in
        // CheckServerUrl, a plain-HTTP one included. The 3xx comes back as a
        // response and is classified like any other unexpected status.
        // No proxy in the development loopback mode.
        //
        // The mode says "this machine only", and a system proxy quietly undoes
        // it: with `http_proxy` set, HttpClient sends
        // `GET http://127.0.0.1:9/x` to the proxy — measured, not assumed, and
        // with no bypass list needing to be cleared first — so the licence key
        // leaves for whatever host the proxy runs on. The address being local
        // says nothing about the route taken to it.
        //
        // Only the insecure path goes direct. An https deployment behind a
        // corporate proxy is a normal thing to be, and TLS is what protects the
        // key there; taking the proxy away would break it for no gain.
        bool directOnly = _serverUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase);
        _http = new HttpClient(handler ?? new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = !directOnly,
        })
        {
            Timeout = TimeSpan.FromSeconds(cfg.TimeoutSeconds > 0 ? cfg.TimeoutSeconds : 10),
        };
        string cacheDir = cfg.CacheDir ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".sawabona_license_cache");
        _cache = new Cache(cacheDir, cfg.LicenseKey, _deviceHash, cfg.OfflineGraceHours > 0 ? cfg.OfflineGraceHours : 72);
        // Trust anchors: the caller's pinned keys, plus the embedded hosted-engine
        // keys when the URL names a hosted engine. A key the caller pinned under
        // the same kid is kept.
        _trustedKeys = Entitlement.TrustedKeys.FromPins(cfg.TrustedKeys);
        foreach (KeyValuePair<string, string> anchor in HostedTrustAnchorsFor(_serverUrl))
            if (_trustedKeys.Get(anchor.Key) is null)
                _trustedKeys.WithKey(anchor.Key, anchor.Value);
        _allowUnsignedFallback = cfg.AllowUnsignedFallback;
        _allowInsecureOfflineCache = cfg.AllowInsecureOfflineCache;

        // Strict by default, everywhere, not only in production (downgrade
        // protection). This client is always cache-capable, and an unsigned cache
        // is not offline-authoritative: a local attacker can recompute the
        // (forgeable) HMAC seal, so only an Ed25519-signed entitlement verifying
        // against a trust anchor makes a cached token trustworthy offline. Refuse
        // to construct a client that has no trust anchor unless the caller
        // EXPLICITLY opts into unsigned/TLS-only operation for development via
        // AllowUnsignedFallback.
        if (_trustedKeys.IsEmpty && !_allowUnsignedFallback)
            throw new SawabonaException(
                $"no trust anchor for {_serverUrl}: the keys built into this SDK (Client.HostedTrustAnchors) " +
                $"cover the hosted engine ({string.Join(", ", HostedEngineHosts.Order(StringComparer.Ordinal))}) " +
                "only, and a self-hosted engine signs with its own key. Pin it with Config.TrustedKeys " +
                "({kid -> public_key_b64}), read once from the engine's GET /api/v1/catalog/public-key. For " +
                "development only, Config.AllowUnsignedFallback = true runs without one (TLS trust; refused in " +
                "production).");
    }

    /// <summary>The keys this client verifies entitlements against: the caller's
    /// pins plus, for a hosted engine, the built-in ones. For the tests.</summary>
    internal Entitlement.TrustedKeys TrustAnchors => _trustedKeys;

    /// <summary>
    /// Refuse, in production, every development opt-in that was turned on:
    /// <see cref="Config.AllowUnsignedFallback"/>,
    /// <see cref="Config.AllowInsecureOfflineCache"/> and
    /// <see cref="Config.AllowInsecureHttp"/>. Each weakens what the client
    /// accepts, so none is honoured there, whatever URL the client names.
    /// </summary>
    internal static void RefuseDevelopmentOptInsInProduction(Config cfg, bool production)
    {
        if (!production) return;
        var named = new List<string>();
        if (cfg.AllowUnsignedFallback) named.Add("Config.AllowUnsignedFallback");
        if (cfg.AllowInsecureOfflineCache) named.Add("Config.AllowInsecureOfflineCache");
        if (cfg.AllowInsecureHttp) named.Add("Config.AllowInsecureHttp");
        if (named.Count > 0)
            throw new SawabonaException(
                $"{string.Join(", ", named)} is a development-only option and is refused when " +
                "SAWABONA_ENVIRONMENT is production, prod or staging.");
    }

    /// <summary>
    /// Refuse a server URL the licence key must not be sent to.
    ///
    /// <para>The key travels in the body of every challenge and validate, so the
    /// transport is what keeps it secret — and <c>http://</c> keeps nothing. It
    /// was accepted silently, which also meant a client could be pointed at a
    /// plain HTTP proxy and never notice it had stopped verifying anything.</para>
    ///
    /// <para><c>https://</c> is the only scheme accepted. <c>allowInsecureHttp</c>
    /// is a development-only opt-in, it reaches loopback addresses only, and it
    /// is refused whenever <c>SAWABONA_ENVIRONMENT</c> says production.</para>
    /// </summary>
    /// <returns>the URL with any trailing slashes removed</returns>
    internal static string CheckServerUrl(string serverUrl, bool allowInsecureHttp, bool production)
    {
        string url = (serverUrl ?? "").Trim().TrimEnd('/');
        if (url.Length == 0) throw new SawabonaException("ServerUrl is required");
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed) || string.IsNullOrEmpty(parsed.Host))
            throw new SawabonaException(
                $"ServerUrl must be an absolute URL with a scheme and a host, got {serverUrl}");
        // `a@b` is host `b` with user `a`, which is the opposite of how it
        // reads — and credentials in a URL reach logs, proxies and Referer
        // headers besides. Nothing here needs them: the licence key is the
        // credential and it travels in the body.
        if (!string.IsNullOrEmpty(parsed.UserInfo))
            throw new SawabonaException($"ServerUrl must not carry user information, and {url} " +
                "does. The part before '@' is the host to a reader and credentials to a parser, " +
                "so a URL written that way reaches a different engine than it appears to.");
        string scheme = parsed.Scheme.ToLowerInvariant();
        if (scheme == "https") return url;
        if (scheme != "http")
            throw new SawabonaException(
                $"ServerUrl scheme must be https, got {scheme} — the licence key travels in the " +
                "request body and only TLS keeps it secret");
        if (!allowInsecureHttp)
            throw new SawabonaException(
                $"ServerUrl must use https, got {url}. The licence key travels in the request body, " +
                "so plain HTTP hands it to anyone on the path. For a local engine during development " +
                "set Config.AllowInsecureHttp = true");
        if (production)
            throw new SawabonaException(
                "Config.AllowInsecureHttp is a development-only option and is refused when " +
                "SAWABONA_ENVIRONMENT is production, prod or staging");
        // Asked of the PARSER's host, and a name is loopback only when it is
        // the literal "localhost": nothing is resolved, so a name whose zone
        // answers 127.0.0.1 is refused. The policy must not depend on an answer
        // somebody else controls.
        if (!IsLoopbackHost(parsed))
            throw new SawabonaException(
                $"Config.AllowInsecureHttp reaches loopback addresses only, not {parsed.Host} — " +
                "anywhere else the licence key crosses a network in the clear. A name other " +
                "than `localhost` is refused whatever it resolves to.");
        return url;
    }

    /// <summary>True for the machine itself: the literal name "localhost", the
    /// whole 127/8 block, and ::1.</summary>
    ///
    /// <remarks>
    /// Nothing is resolved. <c>Uri.IsLoopback</c> is not used on its own
    /// because it is true for any host that parses as a loopback address AND
    /// for the name "localhost" — which is right — but a name is otherwise
    /// judged by parsing it as an address, never by looking it up. A resolver's
    /// answer is chosen by whoever owns the zone, and can change between this
    /// check and the connection.
    ///
    /// <para>Internal rather than private so <see cref="Billing.BillingClient"/>
    /// applies this rule rather than a second copy of it that could drift.</para>
    /// </remarks>
    internal static bool IsLoopbackHost(Uri uri)
    {
        string host = uri.Host.Trim();
        if (host.StartsWith("[") && host.EndsWith("]"))
            host = host.Substring(1, host.Length - 2);
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return System.Net.IPAddress.TryParse(host, out System.Net.IPAddress? ip)
               && System.Net.IPAddress.IsLoopback(ip);
    }

    /// <summary>
    /// Verify a signed-entitlement envelope against the trust anchors.
    /// <list type="bullet">
    /// <item><b>No trust anchor</b> → <c>null</c>: only reachable with the
    /// development opt-in <see cref="Config.AllowUnsignedFallback"/> (the
    /// constructor refuses it otherwise), so the caller falls back to
    /// TLS-trust.</item>
    /// <item><b>Key pinned, present</b> → verify; bad sig / unknown kid /
    /// expired / device mismatch throws <see cref="LicenseInvalidException"/>.</item>
    /// <item><b>Key pinned, absent</b> → throws by default: refusing to silently
    /// downgrade to unsigned is the point of pinning a key. Only
    /// <see cref="_allowUnsignedFallback"/> turns this back into <c>null</c>.</item>
    /// </list>
    /// Runs both online and on cache load.
    /// </summary>
    private static void RequireClaim(string name, string? value)
    {
        if (string.IsNullOrEmpty(value))
            throw new LicenseInvalidException(
                $"entitlement carries no {name} — refusing an entitlement whose identity cannot be checked");
    }

    /// <summary>
    /// A valid signature says "the engine wrote this", never "the engine wrote
    /// this for me". Compare every identity the engine signed against the
    /// validation actually being performed; a claim that cannot be compared is a
    /// refusal, because an entitlement signed without one would otherwise work
    /// everywhere at once.
    /// </summary>
    /// <param name="challengeNonce">the challenge id THIS client just sent (online),
    /// or null on the cache path where no exchange is running</param>
    /// <param name="expectLicenseId">the licence the cache entry was written for, or null</param>
    /// <param name="requireKeyBinding">true on every CACHE read, where the only
    /// other anchor is the cache document itself</param>
    private void AssertEntitlementIsOurs(
        Entitlement.Claims c, string? challengeNonce, string? expectLicenseId, bool requireKeyBinding)
    {
        RequireClaim("license_id", c.LicenseId);
        RequireClaim("tenant_id", c.TenantId);
        RequireClaim("product_slug", c.ProductSlug);
        RequireClaim("jti", c.Jti);

        if (c.ProductSlug != _productSlug)
            throw new LicenseInvalidException($"entitlement is for another product ({c.ProductSlug}, not {_productSlug})");
        if (string.IsNullOrEmpty(c.DeviceHash))
            throw new LicenseInvalidException("entitlement is not bound to a device");
        if (c.DeviceHash != _deviceHash)
            throw new LicenseInvalidException("entitlement is bound to a different device");
        if (!string.IsNullOrEmpty(challengeNonce))
        {
            // Anti-replay: the engine signs the challenge it consumed, so an
            // entitlement from an earlier exchange cannot answer this one.
            if (string.IsNullOrEmpty(c.ChallengeNonce))
                throw new LicenseInvalidException("entitlement is not bound to a challenge");
            if (c.ChallengeNonce != challengeNonce)
                throw new LicenseInvalidException("entitlement answers a different challenge");
        }
        // Anti-transplant: the entitlement names the licence KEY it was issued
        // for, and the comparison is made every time the claim is there — online
        // and offline alike. Everything above compares the envelope against
        // something the holder can also copy; this compares it against the key
        // THIS client is configured with, which a transplanted envelope cannot
        // name.
        if (!string.IsNullOrEmpty(c.LicenseKeyDigestClaim))
        {
            if (c.LicenseKeyDigestClaim != _licenseKeyDigest)
                throw new LicenseInvalidException("entitlement was issued for another licence key");
        }
        else if (requireKeyBinding)
        {
            // Refused OFFLINE, where the only other anchor is the cache document
            // — written locally, and transplantable whole. Online the engine
            // answered the key we just sent it, so an envelope from an engine
            // that does not sign the field yet is still tolerated there.
            throw new LicenseInvalidException(
                "cached entitlement carries no licence-key binding — refusing an offline envelope " +
                "that cannot be tied to the configured key");
        }
        // Kept as defence in depth, never as the sole identity: this value comes
        // out of the cache document beside the envelope, and that document is
        // written locally.
        if (!string.IsNullOrEmpty(expectLicenseId) && c.LicenseId != expectLicenseId)
            throw new LicenseInvalidException("cached entitlement belongs to another licence");
    }

    private Entitlement.Claims? VerifySigned(
        JsonNode? envelope, string? challengeNonce, string? expectLicenseId, bool requireKeyBinding)
    {
        if (_trustedKeys.IsEmpty)
            return null; // no trust anchor -> TLS-trust
        if (envelope is not null)
        {
            Entitlement.Claims claims = Entitlement.Verify(envelope, _trustedKeys, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            AssertEntitlementIsOurs(claims, challengeNonce, expectLicenseId, requireKeyBinding);
            return claims;
        }
        // Key pinned but no signed entitlement — downgrade attempt or an engine
        // not signing yet. Fail closed unless the rollout escape hatch is set.
        if (_allowUnsignedFallback)
            return null;
        throw new LicenseInvalidException(
            "server returned no signed entitlement but this client has a trust anchor — refusing to downgrade to " +
            "unsigned (Config.AllowUnsignedFallback accepts one, in development only)");
    }

    private (int Status, string Body) Post(string url, string json, string? bearer)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        if (bearer is not null)
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        using HttpResponseMessage resp = _http.Send(req);
        string body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        return ((int)resp.StatusCode, body);
    }

    private static JsonObject JwtClaims(string token)
    {
        string[] parts = token.Split('.');
        if (parts.Length != 3) throw new SawabonaException("malformed JWT");
        string p = parts[1].Replace('-', '+').Replace('_', '/');
        p = p.PadRight(p.Length + (4 - p.Length % 4) % 4, '=');
        // A payload that will not decode or parse is the SDK's error, not a
        // FormatException or JsonException escaping the validation loop; and
        // one that decodes to null, a list or a number is not a set of claims
        // — read as an empty one, it granted a token with no features.
        JsonNode? payload;
        try { payload = JsonNode.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(p))); }
        catch (Exception e) when (e is FormatException or JsonException)
        {
            throw new SawabonaException("malformed JWT payload: " + e.Message);
        }
        return payload as JsonObject ?? throw new SawabonaException("JWT payload is not a JSON object");
    }

    // Check JWT exp/nbf claims as DEFENCE-IN-DEPTH ONLY — this is NOT a signature
    // check (the validation JWT is HS256 with a server-only secret). Its sole
    // purpose is to stop a stale cached token (genuinely minted but now past exp)
    // from being served during the dev-only insecure offline grace window. A token
    // with no exp/nbf passes; an undecodable one is refused, as in the Go and C SDKs.
    private static bool JwtTemporallyValid(string token, long leewaySeconds = 60)
    {
        JsonObject claims;
        try { claims = JwtClaims(token); }
        catch (Exception e) when (e is SawabonaException or FormatException or JsonException)
        {
            return false; // a token we cannot read is not one we can date
        }
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (Int64OrNull(claims["exp"]) is long exp && now > exp + leewaySeconds) return false;
        if (Int64OrNull(claims["nbf"]) is long nbf && now + leewaySeconds < nbf) return false;
        return true;
    }

    // Defensive numeric extraction: server JSON is untrusted. JsonNode.GetValue<T>()
    // throws on negative/fractional/out-of-range/non-numeric values, which would
    // escape the retry loop and crash the host. These return a default instead.
    private static long Int64Or(JsonNode? n, long def)
    {
        if (n is null || n.GetValueKind() != JsonValueKind.Number) return def;
        return n.AsValue().TryGetValue(out long v) ? v : def;
    }

    private static long? Int64OrNull(JsonNode? n)
    {
        if (n is null || n.GetValueKind() != JsonValueKind.Number) return null;
        return n.AsValue().TryGetValue(out long v) ? v : null;
    }

    /// <summary>
    /// The challenge's <c>proof_version</c>, or a refusal this client can act on.
    ///
    /// <para>Absent reads as 1 (backward compatible). A version this build cannot
    /// compute, and a value that is not a whole number at all, both raise a plain
    /// <see cref="SawabonaException"/>: NOT a <see cref="LicenseInvalidException"/>.
    /// That distinction is the whole point — an upgrade-required condition says
    /// nothing about the licence, so it must not invalidate the cache or be
    /// reported to the customer as a denial.</para>
    /// </summary>
    internal static int ReadProofVersion(JsonNode? advertised)
    {
        if (advertised is null) return Proof.Version;
        if (advertised.GetValueKind() != JsonValueKind.Number
            || !advertised.AsValue().TryGetValue(out int version))
            throw new SawabonaException(
                $"challenge advertised a malformed proof_version ({advertised.ToJsonString()})");
        if (!Proof.SupportsVersion(version))
            throw new UpgradeRequiredException(
                $"server requires proof_version {version} but this client only supports " +
                $"{Proof.Version}; upgrade the Sawabona SDK", version, Proof.Version);
        return version;
    }

    private static IReadOnlyList<string> StrList(JsonNode? n)
    {
        var list = new List<string>();
        if (n is JsonArray a)
            foreach (JsonNode? x in a)
                if (x is not null && x.GetValueKind() == JsonValueKind.String) list.Add(x.GetValue<string>());
        return list;
    }

    private Validation ValidateOnline()
    {
        // 1. challenge
        var chReq = new JsonObject
        {
            ["license_key"] = _licenseKey, ["product_slug"] = _productSlug, ["device_hash"] = _deviceHash,
        };
        // Read BEFORE the exchange begins, both of them, because they answer
        // different questions. The generation on disk says whether ANOTHER
        // process has denied this licence since; the local epoch says whether
        // THIS one has — and a denial whose marker could not be written moves
        // only the second. Either moving means the save at the end would publish
        // what the engine has just refused.
        long startedAtEpoch = _cache.LocalEpoch;
        long startedAtGeneration = _cache.Generation();
        long grantEpochAtStart = GrantEpoch;
        (int st, string body) = SafePost($"{_serverUrl}/api/v1/geometric-proof/challenge", chReq.ToJsonString(Compact), null);
        // The challenge answers the same authoritative denials as validate: an
        // unknown, revoked or wrong-product licence is refused HERE, before any
        // proof. Treating it as an outage meant retrying and then serving the
        // cached entitlement of a licence the engine had just refused.
        if (st is 400 or 401 or 403 or 404) throw Refusal($"challenge denied: HTTP {st}: {body}", st, body);
        if (st < 200 || st >= 300) throw new SawabonaException($"challenge request failed: {st}");
        // The shape is checked at the boundary, before anything is indexed or
        // handed to the proof kernel. JSON null, an array, a challenge_id that
        // is a number, a require_gpv that is a string: each threw something
        // other than a SawabonaException out of here — past the retry loop,
        // past the fallback, and past the step that drops a previous grant.
        if (ParseObject(body) is not JsonObject ch)
            throw new SawabonaException("invalid challenge JSON: not an object");
        string challengeId = RequiredString(ch, "challenge_id", "challenge");
        if (ch["ops"] is not JsonArray ops)
            throw new SawabonaException("challenge 'ops' is missing or not an array");
        ulong seed = RequiredUInt64(ch, "seed", "challenge");
        // No target_set: the challenge does not announce the figure family.
        // Reading it here defaulted to "greek" — one of three
        // families, so two proofs in three were computed against the wrong one.
        bool requireGpv = OptionalBool(ch, "require_gpv", "challenge") ?? false;
        // The version the engine says the exchange runs at. Absent means 1 — the
        // only version that has ever shipped, and what every engine predating the
        // field speaks. The value was IGNORED and the kernel always asked for 1,
        // so the day the engine advertises 2 this client would answer in 1,
        // receive HTTP 400/403, and report that as a LicenseInvalidException: a
        // protocol upgrade read to the customer as a revoked licence, and the
        // cache invalidated with it.
        int proofVersion = ReadProofVersion(ch["proof_version"]);

        // 2. proof via the kernel
        (string proof, string? gpv) = Proof.Compute(_licenseKey, _deviceHash, challengeId, seed,
            ops.ToJsonString(Compact), proofVersion, requireGpv);

        // 3. submit
        var proofObj = new JsonObject { ["challenge_id"] = challengeId, ["proof"] = proof };
        if (gpv is not null) proofObj["gpv_proof"] = gpv;
        var sub = new JsonObject
        {
            ["license_key"] = _licenseKey, ["product_slug"] = _productSlug,
            ["client_id"] = _deviceHash, ["proof"] = proofObj,
            // The server binds the challenge to the device hash sent at challenge
            // time and rejects a validate without the matching fingerprint
            // (anti-replay across devices).
            ["device_fingerprint"] = _deviceHash,
        };
        (st, body) = SafePost($"{_serverUrl}/api/v1/licenses/validate", sub.ToJsonString(Compact), null);
        // 404 included: an unknown licence answers 404 on validate — the engine's own e2e suite asserts it. Classifying it as retryable meant the SDK retried, gave up, and then SERVED THE CACHE: a licence deleted at the engine kept working for the whole offline grace period. The challenge stage now classifies the same four statuses.
        if (st is 400 or 401 or 403 or 404) throw Refusal($"HTTP {st}: {body}", st, body);
        if (st < 200 || st >= 300) throw new SawabonaException($"server returned status {st}");
        // The shape is checked at the boundary, not discovered by indexing: a
        // body that is not JSON threw a JsonException, a token that was not a
        // string an InvalidOperationException — neither a SawabonaException, so
        // neither went through the retry and fallback path, and the features a
        // previous validation granted stayed in memory behind a validation
        // that had failed.
        if (ParseObject(body) is not JsonObject vr) throw new SawabonaException("invalid validation JSON");
        string? token = StringField(vr, "token");
        if (string.IsNullOrEmpty(token)) throw new SawabonaException("validation response missing a string token");

        // Authoritative claims: prefer the Ed25519-signed entitlement (the only
        // artifact this client can cryptographically verify, against a pinned
        // public key). It supersedes the HS256 JWT and the unsigned body. Fall
        // back to JWT-decoded claims only when no key is pinned / the server
        // isn't signing yet (and enforce is off).
        JsonNode? envelope = vr["signed_entitlement"];
        Entitlement.Claims? signed = VerifySigned(envelope, challengeId, null, false);

        IReadOnlyList<string> feats;
        string? plan, tier, planName;
        if (signed is not null)
        {
            feats = signed.Features;
            plan = signed.Plan;
            tier = signed.Tier;
            planName = signed.PlanName;
        }
        else
        {
            JsonObject claims = JwtClaims(token);
            feats = FeaturesClaim(claims["features"]);
            plan = OptionalString(claims, "plan", "JWT claim");
            tier = OptionalString(claims, "tier", "JWT claim");
            planName = OptionalString(claims, "plan_name", "JWT claim");
        }

        // The engine has ALREADY granted this validation. The cache is a
        // convenience from here on — it saves the next start-up a round trip and
        // carries the offline grace window — so a cache that cannot be written
        // must not turn a granted licence into a failure. It did: Save threw
        // straight out of here, the retry loop caught it as a transport error,
        // retried the whole exchange twice more and ended on "validation failed
        // after 3 attempts" for a licence the engine had just approved.
        //
        // Swallowed, not hidden: the reason is kept on LastCacheError, so a host
        // that wants to log or surface it can, and the offline grace window
        // quietly not existing is at least discoverable.
        //
        // One cache failure is NOT swallowed: the cache refusing the entry
        // because a denial landed while this exchange was in flight. That is
        // not a persistence problem, it is this answer being obsolete — and
        // the in-memory grant is published under the same rule, after the
        // save, so an older positive answer resuming after a denial restores
        // nothing: not the features, not the token, not a success result.
        bool obsolete = !TrySaveCache(token, feats, plan, tier, planName, vr, envelope, signed?.LicenseId,
            startedAtGeneration, startedAtEpoch);
        if (obsolete || !PublishGrant(feats, token, grantEpochAtStart, startedAtEpoch, startedAtGeneration))
        {
            DropObsoleteGrant();
            throw new SawabonaException(
                "the licence was denied while this validation was in flight; its result is obsolete");
        }
        return new Validation(true, "success", token, feats, "online", plan, tier, planName,
            Int64Or(vr["device_count"], -1), Int64Or(vr["device_limit"], -1));
    }

    // Post that surfaces transport failures as SawabonaException (caught for retry/fallback).
    private (int, string) SafePost(string url, string json, string? bearer)
    {
        try { return Post(url, json, bearer); }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            throw new SawabonaException("transport error: " + e.Message);
        }
    }

    /// <summary>
    /// Why the last best-effort cache write or removal did not land, or null if
    /// it did.
    ///
    /// <para>Read it after <see cref="Validate"/> to find out that this process
    /// has no offline grace window. A failed write is not a validation failure
    /// and never throws: the licence is valid either way.</para>
    ///
    /// <para>After a refusal or <see cref="InvalidateCache"/>, it holds why the
    /// cache files were not fully removed — the same text as
    /// <see cref="SawabonaException.CacheCleanupError"/>.</para>
    /// </summary>
    public string? LastCacheError { get; private set; }

    // Returns false when the validation this entry came from is OBSOLETE: a
    // denial landed while it was in flight, so the cache refused the entry or
    // could not establish its epoch. A cache that merely could not be written
    // returns true — the grant stands, the offline window just does not exist.
    private bool TrySaveCache(string token, IReadOnlyList<string> feats, string? plan, string? tier,
        string? planName, JsonObject vr, JsonNode? signedEntitlement, string? licenseId,
        long startedAtGeneration, long startedAtEpoch)
    {
        try
        {
            SaveCache(token, feats, plan, tier, planName, vr, signedEntitlement, licenseId,
                startedAtGeneration, startedAtEpoch);
            LastCacheError = null;
            if (!_cache.TryEstablishEpoch(startedAtEpoch))
            {
                LastCacheError =
                    "the licence was denied again while this validation was in flight; the " +
                    "entry it wrote is not served and a fresh validation is needed";
                return false;
            }
            return true;
        }
        catch (CacheInvalidatedException e)
        {
            LastCacheError = e.Message;
            return false;
        }
        catch (Exception e) when (
            e is CacheUnavailableException or IOException or UnauthorizedAccessException)
        {
            LastCacheError = e.Message;
            return true;
        }
    }

    // A response body as a JSON object, or null when it is not one — not JSON
    // at all, JSON null, an array, a number. Never throws.
    private static JsonObject? ParseObject(string body)
    {
        try { return JsonNode.Parse(body) as JsonObject; }
        catch (JsonException) { return null; }
    }

    // A field that is a string, or null when absent or of another type.
    private static string? StringField(JsonObject o, string name)
    {
        JsonNode? n = o[name];
        if (n is not JsonValue v) return null;
        return v.TryGetValue(out string? s) ? s : null;
    }

    // The validated reads of a server document. Each answers the field or
    // raises the SDK's own error — the one the validation loop retries, falls
    // back on, and drops the previous grant behind — never the
    // InvalidOperationException JsonNode.GetValue<T>() throws on a value of
    // another type. `where` names the document for the message.

    // Present and a non-empty string.
    private static string RequiredString(JsonObject o, string name, string where)
    {
        JsonNode? n = o[name];
        if (n is JsonValue v && v.TryGetValue(out string? s) && s.Length > 0) return s;
        throw new SawabonaException($"{where} '{name}' is missing or not a non-empty string");
    }

    // Absent or JSON null → null; a string → itself; anything else is an error.
    private static string? OptionalString(JsonObject o, string name, string where)
    {
        JsonNode? n = o[name];
        if (n is null) return null;
        if (n is JsonValue v && v.TryGetValue(out string? s)) return s;
        throw new SawabonaException($"{where} '{name}' is not a string");
    }

    // Absent or JSON null → null; true/false → itself; anything else is an error.
    private static bool? OptionalBool(JsonObject o, string name, string where)
    {
        JsonNode? n = o[name];
        if (n is null) return null;
        JsonValueKind kind = n.GetValueKind();
        if (kind == JsonValueKind.True) return true;
        if (kind == JsonValueKind.False) return false;
        throw new SawabonaException($"{where} '{name}' is not a boolean");
    }

    // Present and a whole number that fits an unsigned 64-bit integer.
    private static ulong RequiredUInt64(JsonObject o, string name, string where)
    {
        JsonNode? n = o[name];
        if (n is not null && n.GetValueKind() == JsonValueKind.Number && n.AsValue().TryGetValue(out ulong v))
            return v;
        throw new SawabonaException($"{where} '{name}' is missing or not a whole number");
    }

    // The JWT's `features`: absent → none; a list of strings → itself; a
    // string, a number or a list holding anything else is an error, as in the
    // Python SDK. (StrList, which skips what it does not understand, reads
    // the cache entries this client sealed itself.)
    private static IReadOnlyList<string> FeaturesClaim(JsonNode? n)
    {
        if (n is null) return Array.Empty<string>();
        if (n is not JsonArray a) throw new SawabonaException("JWT 'features' claim is not a list of strings");
        var list = new List<string>(a.Count);
        foreach (JsonNode? x in a)
        {
            if (x is JsonValue v && v.TryGetValue(out string? s)) list.Add(s);
            else throw new SawabonaException("JWT 'features' claim is not a list of strings");
        }
        return list;
    }

    private void SaveCache(string token, IReadOnlyList<string> feats, string? plan, string? tier, string? planName, JsonObject vr, JsonNode? signedEntitlement = null, string? licenseId = null, long startedAtGeneration = 0, long startedAtEpoch = 0)
    {
        var arr = new JsonArray();
        foreach (string f in feats) arr.Add(f);
        var inner = new JsonObject
        {
            ["token"] = token,
            ["features"] = arr,
            ["expires_at"] = OptionalString(vr, "expires_at", "validation response") ?? "",
        };
        if (OptionalString(vr, "permit", "validation response") is string permit) inner["permit"] = permit;
        if (Int64OrNull(vr["quota"]) is long quota) inner["quota"] = quota;
        if (plan is not null) inner["plan"] = plan;
        if (tier is not null) inner["tier"] = tier;
        if (planName is not null) inner["plan_name"] = planName;
        inner["usage_deltas"] = new JsonObject();
        // Parallel {event_type -> stable idempotency key} map for the buffered
        // deltas above. Fresh token => no buffered deltas yet; Cache.Save merges
        // in (and preserves the keys of) any deltas buffered while offline.
        inner["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        // Persist the signed envelope so it can be re-verified on cache load.
        // DeepClone detaches it from the response document.
        if (signedEntitlement is not null) inner["signed_entitlement"] = signedEntitlement.DeepClone();
        // The licence this entry was written for. Without it, an envelope lifted
        // from another licence's cache file verifies perfectly and is served.
        if (licenseId is not null) inner["license_id"] = licenseId;
        _cache.Save(inner, startedAtGeneration, startedAtEpoch);
    }

    /// <summary>Online-first validation with retry + cache fallback.</summary>
    ///
    /// <remarks>
    /// A refusal (HTTP 400/401/403/404, or a cached entitlement this client will not
    /// serve) drops the features before the cache is deleted, and the cache is
    /// not served again until an online validation succeeds. If the files cannot
    /// be removed, the refusal is still what is thrown; the reason is on
    /// <see cref="SawabonaException.CacheCleanupError"/>.
    /// </remarks>
    public Validation Validate()
    {
        for (int attempt = 1; attempt <= _retryAttempts; attempt++)
        {
            try { return ValidateOnline(); }
            catch (LicenseInvalidException refusal)
            {
                // The denial is what the caller must see. Clearing the cache is
                // housekeeping that follows it, and a disk error there used to
                // replace the refusal with an IOException — so the customer was
                // told about a file instead of about their licence. The reason
                // travels on the refusal and stays on LastCacheError for
                // whoever operates the process.
                refusal.CacheCleanupError = Revoke();
                throw;
            }
            catch (UpgradeRequiredException)
            {
                // Permanent, and not a licence refusal: retrying cannot make
                // this build newer, and serving the cache would hide the only
                // action an operator can take. The cache is left alone — the
                // licence is not what is wrong.
                throw;
            }
            catch (SawabonaException)
            {
                if (attempt < _retryAttempts)
                {
                    double s = Math.Min(0.1 * Math.Pow(2, attempt - 1), 30);
                    Thread.Sleep((int)(s * 1000));
                    continue;
                }
                Validation? cv = ValidateFromCache(out string? cleanupError);
                if (cv is not null) return cv;
                // Neither the server nor a cache this client accepts said yes:
                // what a previous success granted must stop answering
                // HasFeature with yes. Not a refusal — the cache files and the
                // buffered usage stay for the next replay.
                SetFeatures(Array.Empty<string>(), awaitingRevalidation: true);
                throw new SawabonaException($"license validation failed after {_retryAttempts} attempts")
                {
                    CacheCleanupError = cleanupError,
                };
            }
        }
        throw new SawabonaException("license validation failed");
    }

    // On a refusal that drops the entry, cleanupError says why its files were
    // not fully removed — for the caller to attach to its own refusal.
    private Validation? ValidateFromCache(out string? cleanupError)
    {
        cleanupError = null;
        // Read before the entry is: a denial that lands after this point —
        // from this client, from another client of the same licence in this
        // process, or from another process — makes the entry obsolete, and
        // the publication at the end checks all three.
        long grantEpochAtStart = GrantEpoch;
        long startedAtEpoch = _cache.LocalEpoch;
        long startedAtGeneration = _cache.Generation();
        JsonObject? e = _cache.Load();
        string? token = e is null ? null : StringField(e, "token");
        if (e is null || token is null) return null;
        OnCacheEntryLoaded?.Invoke();
        IReadOnlyList<string> feats = StrList(e["features"]);
        string? plan = StringField(e, "plan");
        string? tier = StringField(e, "tier");
        string? planName = StringField(e, "plan_name");

        JsonNode? envelope = e["signed_entitlement"];
        if (envelope is not null && !_trustedKeys.IsEmpty)
        {
            // Cryptographically RE-VERIFY the cached envelope on load. A forged
            // cache entry no longer carries a valid server signature — this is
            // what closes the forgeable-cache-seal gap. Also enforces nbf/exp.
            try
            {
                Entitlement.Claims claims =
                    VerifySigned(envelope, null, StringField(e, "license_id"), true)!;
                feats = claims.Features;
                plan = claims.Plan;
                tier = claims.Tier;
                planName = claims.PlanName;
            }
            catch (LicenseInvalidException)
            {
                cleanupError = Revoke();
                return null;
            }
        }
        else if (!(_allowInsecureOfflineCache && !_isProduction))
        {
            // No verifiable signed entitlement → refuse the offline fallback and
            // invalidate the entry. This covers every case that must never be
            // served offline: a pinned-but-unsigned entry, no trust anchor at all,
            // and the online-TLS-only rollout (AllowUnsignedFallback — an ONLINE
            // flag that deliberately does NOT authorize the offline cache here).
            // Serving an unsigned offline cache is possible ONLY via the
            // distinct, non-production AllowInsecureOfflineCache dev flag below.
            cleanupError = Revoke();
            return null;
        }
        else
        {
            // DEV-ONLY insecure offline cache (never in production): fall back to
            // the JWT temporal check (defence-in-depth, NOT a signature check —
            // see JwtClaims). Reject an EXPIRED token; otherwise serve the
            // unsigned body claims already read above.
            if (!JwtTemporallyValid(token))
            {
                cleanupError = Revoke();
                return null;
            }
        }

        // Mirror the online path: populate the client's held feature state so
        // HasFeature works in the offline cache-fallback scenario the cache exists for.
        // Published under the same fence as an online grant: a refusal that
        // landed while this entry was being read and verified wins, whichever
        // client of this licence received it.
        if (!PublishGrant(feats, token, grantEpochAtStart, startedAtEpoch, startedAtGeneration))
        {
            DropObsoleteGrant();
            return null;
        }
        return new Validation(true, "cache_fallback", token, feats, "cache_fallback",
            plan, tier, planName, -1, -1);
    }

    // Flush usage buffered while offline to the server, then clear (replay-and-
    // clear). Reads and clears the buffer atomically (Cache.TakeUsageDeltas); on
    // a failed replay the not-yet-sent delta is re-buffered (BumpDelta) so nothing
    // is silently lost. Best-effort: any transport failure, a throttle (429 with
    // no reason) or any other refusal leaves the delta buffered under its own key
    // for the next attempt. The one exception is 429 with reason
    // "quota_exhausted": the period's allowance cannot hold the event, so it can
    // never be counted where it belongs. The bucket is retired — removed from the
    // spool and recorded for TakeDroppedUsage — instead of being replayed forever,
    // filling the buffer and, after the reset, being charged to a period it was
    // never part of.
    private void ReplayOfflineUsage(string? bearer)
    {
        IReadOnlyDictionary<string, IReadOnlyList<BufferedDelta>> deltas = _cache.ClaimUsageDeltas();
        if (deltas.Count == 0) return;
        foreach (var kv in deltas)
        {
            string eventType = kv.Key;
            // One POST per bucket, each under its own key: units buffered under
            // different keys are never summed into one request.
            foreach (BufferedDelta bucket in kv.Value)
            {
                long units = bucket.Units;
                string idem = bucket.IdempotencyKey;
                // Keyless: the licence is derived from the Bearer JWT — no plaintext
                // key in the URL. Body is {units, event_type, idempotency_key}. The
                // stable per-bucket key lets the server dedupe a delta whose PRIOR
                // response was lost after commit — a re-buffered retry with the SAME
                // key returns the original result WITHOUT re-incrementing, so a lost
                // response can no longer re-bill offline usage.
                var b = new JsonObject { ["units"] = units, ["event_type"] = eventType, ["idempotency_key"] = idem };
                int st;
                string respBody;
                try
                {
                    (st, respBody) = Post($"{_serverUrl}/api/v1/licenses/usage", b.ToJsonString(Compact), bearer);
                }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
                {
                    _cache.ReleaseDelta(eventType, units, idem); // unreachable/lost — back to the buffer under the SAME key
                    continue;
                }
                if (QuotaRefusal(st, respBody) is { } quota)
                {
                    _cache.AcknowledgeDelta(eventType, idem);
                    lock (_droppedUsage)
                        _droppedUsage.Add(new DroppedUsage(eventType, units, idem, quota.Reason, quota.ResetsAt));
                    continue;
                }
                if (st < 200 || st >= 300)
                {
                    _cache.ReleaseDelta(eventType, units, idem); // released under the SAME key so the retry dedupes
                    continue;
                }
                // Acknowledged, and only now removed. Everything between the
                // claim and this line is recoverable: the bucket is on disk, in
                // flight, under the key the server deduped on.
                _cache.AcknowledgeDelta(eventType, idem);
            }
        }
    }

    // The engine's quota refusal read off a usage response; null for anything
    // else — notably a 429 without a reason, which is the request throttle and
    // is retried.
    private static (string Reason, DateTimeOffset? ResetsAt)? QuotaRefusal(int status, string body)
    {
        if (status != 429) return null;
        JsonObject? j;
        try { j = JsonNode.Parse(body) as JsonObject; }
        catch (JsonException) { return null; }
        if (j?["reason"] is not JsonValue rv || !rv.TryGetValue(out string? reason) || reason != "quota_exhausted")
            return null;
        DateTimeOffset? resetsAt = null;
        if (j["resets_at"] is JsonValue tv && tv.TryGetValue(out string? raw)
            && DateTimeOffset.TryParse(raw, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out DateTimeOffset parsed))
            resetsAt = parsed;
        return ("quota_exhausted", resetsAt);
    }

    /// <summary>
    /// Return, and forget, the buffered usage events the engine refused for good
    /// (<c>reason: "quota_exhausted"</c>) during a replay. They are already out of
    /// the offline buffer and will never be sent again. Each is returned once.
    /// </summary>
    public IReadOnlyList<DroppedUsage> TakeDroppedUsage()
    {
        lock (_droppedUsage)
        {
            var dropped = _droppedUsage.ToArray();
            _droppedUsage.Clear();
            return dropped;
        }
    }

    /// <summary>
    /// Track a usage event; transport failure → recorded locally, Status "offline".
    /// Throws <see cref="UsageQuotaExhaustedException"/> when the period's
    /// allowance is used up; that event is not buffered.
    /// </summary>
    public Usage TrackUsage(string eventType, long quantity = 1, IReadOnlyDictionary<string, string>? metadata = null)
    {
        // Keyless usage contract: the licence is derived from the Bearer JWT
        // (validate-issued token) — the plaintext key never goes in the URL.
        // Body is exactly {units, event_type}; `metadata` is kept for signature
        // compatibility but is not part of the keyless contract, so it is not sent.
        _ = metadata;
        // One stable idempotency key for THIS live event. Sent on the live POST so
        // a lost response after a server commit dedupes on retry, and REUSED as the
        // buffered bucket's key when the event has to be recorded offline — so the
        // later buffered->replay POST carries the same key the live POST already
        // sent, and the server counts it exactly once.
        string idem = Guid.NewGuid().ToString("N");
        var body = new JsonObject { ["units"] = quantity, ["event_type"] = eventType, ["idempotency_key"] = idem };

        if (AwaitingRevalidation)
        {
            // The last validation found neither server nor usable cache: the
            // cached token is not this client's to send. Keep the event for the
            // replay after the next successful validation.
            if (!_cache.BumpDelta(eventType, quantity, idem))
                throw new SawabonaException(
                    "Usage could not be tracked: the licence awaits revalidation AND the event " +
                    "could not be recorded locally, so it is lost unless you retry it.");
            return new Usage("offline", "Usage tracked locally", -1, -1);
        }

        // The token the last accepted validation returned, held in memory. It
        // used to be re-read from the token file on every call, so a validation
        // the engine had just granted sent its usage unauthenticated whenever
        // the cache could not be written, and a token file removed underneath
        // did the same. The file is read only by a client that has not
        // validated yet in this process.
        string? bearer = Bearer;
        if (bearer is null && _cache.Load() is JsonObject cached) bearer = StringField(cached, "token");
        try
        {
            ReplayOfflineUsage(bearer);

            (int st, string resp) = Post($"{_serverUrl}/api/v1/licenses/usage", body.ToJsonString(Compact), bearer);
            if (QuotaRefusal(st, resp) is { } quota)
            {
                // Nothing was counted, and the event is NOT buffered: it can
                // never be counted in this period.
                throw new UsageQuotaExhaustedException(
                    "usage quota exhausted; the allowance resets at " +
                    (quota.ResetsAt?.ToString("o") ?? "an unknown time"),
                    quota.Reason, quota.ResetsAt);
            }
            if (st is 401 or 403) throw new SawabonaException($"usage tracking authorization failed: {st}");
            if (st < 200 || st >= 300) throw new SawabonaException($"usage tracking failed: {st}");
            JsonObject j = JsonNode.Parse(resp) as JsonObject ?? new JsonObject();
            return new Usage(
                StringField(j, "status") ?? "ok",
                StringField(j, "message") ?? "",
                Int64Or(j["current_usage"], -1),
                Int64Or(j["usage_limit"], -1));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
        {
            // "Tracked locally" was returned whatever happened, including when
            // nothing had been written. The caller then dropped an event it
            // believed was safe.
            if (!_cache.BumpDelta(eventType, quantity, idem))
                throw new SawabonaException(
                    "Usage could not be tracked: the server is unreachable AND the event " +
                    "could not be recorded locally, so it is lost unless you retry it.");
            return new Usage("offline", "Usage tracked locally", -1, -1);
        }
    }

    /// <summary>The signed limit an event type is counted against, or null if none is.</summary>
    // Which signed limit each event type is counted against. One table, so the
    // limit of a spelling and the spellings of a limit cannot disagree.
    private static readonly (string Event, string Limit)[] SignedLimits =
    {
        ("api_call", "api_calls_month"), ("api_calls", "api_calls_month"),
        ("device", "devices"), ("devices", "devices"),
    };

    private static string? SignedLimitForEvent(string eventType)
    {
        foreach (var (ev, limit) in SignedLimits)
            if (ev == eventType) return limit;
        return null;
    }

    // Every spelling counted against a signed limit.
    private static List<string> EventTypesSharing(string limitName)
    {
        var list = new List<string>(2);
        foreach (var (ev, limit) in SignedLimits)
            if (limit == limitName) list.Add(ev);
        return list;
    }

    /// <summary>
    /// Optimistic local pre-check: can <paramref name="quantity"/> more units
    /// fit under the signed limit, as far as this client knows?
    ///
    /// <para>This is not the engine's answer. It compares the signed monthly
    /// limit with the usage this client has buffered offline and not yet sent.
    /// It does not know what the engine has already counted this period — usage
    /// sent and acknowledged earlier, usage from other devices — nor that the
    /// month rolled over. So it can answer true to an event the engine will
    /// refuse. The engine's <c>429 quota_exhausted</c> on <see cref="TrackUsage"/>
    /// is the decision; use this to skip work that is certainly over the limit,
    /// never to prove there is room.</para>
    ///
    /// <para>The cache file is sealed with a key derivable on this machine, so the
    /// number it carries is the limited party's own writing. The limit therefore
    /// comes from a re-verified <c>entitlements.limits</c>: a number caps, a
    /// signed null is unlimited, and everything else — no envelope, no pinned
    /// key, an event with no signed limit, a limit the engine did not sign —
    /// fails closed.</para>
    /// </summary>
    public bool CheckQuota(string eventType, long quantity = 1)
    {
        try
        {
            return CheckQuotaCore(eventType, quantity);
        }
        catch (CacheUnavailableException)
        {
            // A cache that cannot be read cannot say how much has been used, and
            // a quota answered without that number is answered in the customer's
            // favour every time. Refuse.
            return false;
        }
    }

    private bool CheckQuotaCore(string eventType, long quantity)
    {
        JsonObject? e = _cache.Load();
        if (e is null) return false;
        string? limitName = SignedLimitForEvent(eventType);
        JsonNode? envelope = e["signed_entitlement"];
        if (limitName is null || envelope is null || _trustedKeys.IsEmpty) return false;

        Entitlement.Claims claims;
        try
        {
            claims = Entitlement.Verify(envelope, _trustedKeys, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            // A cache read, so the licence-key binding is required here for the
            // same reason it is on the offline validation path.
            AssertEntitlementIsOurs(claims, null, StringField(e, "license_id"), true);
        }
        catch (LicenseInvalidException) { return false; }

        if (claims.Entitlements?["limits"] is not JsonObject limits) return false;
        if (!limits.TryGetPropertyValue(limitName, out JsonNode? limit)) return false; // not signed -> no allowance
        if (limit is null) return true;                                                // signed as unlimited
        if (Int64OrNull(limit) is not long max) return false;
        // Every bucket, in both files, under every spelling that shares this
        // signed limit: "api_call" and "api_calls" are one allowance, so usage
        // buffered under either counts against it. Each bucket keeps its
        // spelling and its key; the replay is untouched.
        long current = _cache.BufferedUnitsAll(e, EventTypesSharing(limitName));
        return current + quantity <= max;
    }

    public bool HasFeature(string feature)
    {
        lock (_featuresLock) { return _features.Contains(feature); }
    }

    /// <summary>Make this licence's cache unusable and forget the held features.
    /// Throws <see cref="SawabonaException"/> when cache files could not be
    /// removed, like the other SDKs.</summary>
    ///
    /// <remarks>
    /// The licence is dropped first, so it is dropped even when this throws:
    /// the entry is refused on load whatever happened to the files, because the
    /// invalidation marker is what decides. A file left behind is still worth
    /// telling the caller about, since another process or the next start could
    /// find it. The reason is on <see cref="SawabonaException.CacheCleanupError"/>
    /// and on <see cref="LastCacheError"/>.
    /// </remarks>
    public void InvalidateCache()
    {
        string? cleanupError = Revoke();
        if (cleanupError is not null)
        {
            throw new SawabonaException($"licence dropped, but the cache was not fully removed: {cleanupError}")
            {
                CacheCleanupError = cleanupError,
            };
        }
    }

    /// <summary>The one way this client drops its licence. Returns why cleanup
    /// did not finish, or null when it did; never throws.</summary>
    ///
    /// <remarks>
    /// Memory is cleared FIRST, before any file is touched. The cache work can
    /// wait on two locks, up to the acquire timeout each, and a revoked licence
    /// must not answer <see cref="HasFeature"/> with yes while it does.
    /// </remarks>
    private string? Revoke()
    {
        lock (_featuresLock)
        {
            _features = Array.Empty<string>();
            _bearer = null;
            _awaitingRevalidation = false;
            _grantEpoch++;
        }
        try
        {
            LastCacheError = _cache.Invalidate();
        }
        catch (Exception e) when (
            e is CacheUnavailableException or IOException or UnauthorizedAccessException)
        {
            LastCacheError = e.Message;
        }
        return LastCacheError;
    }

    public void Dispose() => _http.Dispose();

    /// <summary>Build a refusal carrying the engine's own envelope.</summary>
    /// <remarks>
    /// A refusal a customer can act on has to say WHICH refusal it is: `reason` is
    /// the stable machine code a caller branches on, the sentence what it shows —
    /// both read by <see cref="ReadEngineRefusal"/>. A body that is not the envelope
    /// yields the message alone — absent is honest, and a fabricated code would be
    /// branched on.
    /// </remarks>
    internal static LicenseInvalidException Refusal(string message, int status, string body)
    {
        var (detail, reason) = ReadEngineRefusal(body);
        return new LicenseInvalidException(message, status, detail, reason);
    }

    /// <summary>
    /// The sentence and the code of an engine refusal body, each null when absent.
    /// </summary>
    /// <remarks>
    /// The engine answers a refusal as <c>{error, message, status, reason}</c>:
    /// <c>message</c> is the sentence for a person, <c>reason</c> the stable machine
    /// code, and <c>error</c> a generic code such as <c>bad_request</c>. A body with
    /// no <c>message</c> but a sentence in <c>error</c> is still read. So the sentence is
    /// <c>message</c> first and <c>error</c> only as a fallback, and the code is
    /// <c>reason</c> only. Internal so that <see cref="Sawabona.Billing.BillingClient"/>
    /// reads refusals by the same rule, as it reads <see cref="SawabonaEnvironment.IsProduction"/>.
    /// A body that is not JSON reads as nothing.
    /// </remarks>
    internal static (string? Sentence, string? Reason) ReadEngineRefusal(string? body)
    {
        JsonObject? o = null;
        try
        {
            o = JsonNode.Parse(body ?? "") as JsonObject;
        }
        catch (JsonException)
        {
            // A proxy's page, or nothing at all: the status is all there is.
        }
        static string? Text(JsonObject? o, string k)
            => o?[k] is JsonValue v && v.TryGetValue(out string? s) && !string.IsNullOrWhiteSpace(s) ? s.Trim() : null;
        return (Text(o, "message") ?? Text(o, "error"), Text(o, "reason"));
    }
}
