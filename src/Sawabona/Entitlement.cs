using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Sawabona;

/// <summary>
/// Client-side verification of the Ed25519 <b>signed entitlement</b> envelope.
///
/// <para>The validation response carries an HS256 JWT (<c>token</c>) — symmetric,
/// so only the server can verify it; this client trusts TLS online — and a
/// <c>signed_entitlement</c> envelope this client CAN verify against a
/// build-time-pinned public key. The verifier runs both online and on cache
/// load; verifying a cached envelope closes the forgeable-offline-cache-seal
/// gap.</para>
///
/// <para>There is deliberately no <c>alg</c> field: the algorithm is fixed
/// Ed25519, removing the JWT algorithm-confusion attack surface.</para>
/// </summary>
public static class Entitlement
{
    public const int SchemaVersion = 1;
    public const string TokenType = "entitlement_v1";

    /// <summary>
    /// Domain separator for <see cref="LicenseKeyDigest"/>. A separator, and not
    /// a bare <c>sha256(key)</c>, so the value compared here is not the same
    /// string as the <c>key_hash</c> the engine stores: the digest sits in an
    /// artifact the licence holder keeps on disk and must not double as the
    /// stored credential hash.
    /// </summary>
    public const string LicenseKeyBindingDomain = "sawabona-entitlement-key-binding:v1:";

    /// <summary>
    /// The digest binding a signed entitlement to the licence key presented.
    ///
    /// <para>Every other identity claim names something the holder can also read
    /// off somebody else's envelope. The <c>license_id</c> a cached envelope was
    /// compared against came out of the cache file beside it, and that file is
    /// written locally — so an envelope lifted from another licence's cache,
    /// copied with its <c>license_id</c> line, verified perfectly and was served.
    /// This digest is derived from the key the client is <b>configured</b> with,
    /// so a transplanted envelope names a key the client does not hold.</para>
    ///
    /// <para>Every SDK computes the same string: lowercase hex SHA-256 over
    /// <see cref="LicenseKeyBindingDomain"/> concatenated with the licence key.</para>
    /// </summary>
    public static string LicenseKeyDigest(string licenseKey) =>
        Crypto.Sha256Hex(LicenseKeyBindingDomain + licenseKey);

    /// <summary>The signed claims recovered from a verified payload.</summary>
    public sealed record Claims(
        int SchemaVersion, string? TokenType, string? Kid, string? LicenseId, string? TenantId,
        string? ProductSlug, string? Plan, string? Tier, string? PlanName,
        IReadOnlyList<string> Features,
        string? DeviceHash, string? ChallengeNonce,
        // Binds the envelope to the licence KEY, not merely the licence row's id.
        // Null only on envelopes signed before the field existed — an offline
        // envelope without it is refused.
        string? LicenseKeyDigestClaim,
        string? Jti, long Iat, long Nbf, long Exp,
        // The SIGNED allowance: {features: [...], limits: {name: n|null}}. Null when
        // the engine signed none — which a caller must read as "no allowance",
        // never as "unlimited".
        JsonObject? Entitlements = null);

    /// <summary>
    /// A set of pinned <c>{kid -> public key}</c> trust anchors. Pin the
    /// publisher's key(s) at build/init time; ship more than one to allow
    /// rotation. Never fetch the key from the server — when the adversary is the
    /// client operator, a fetched key is no trust anchor.
    /// </summary>
    public sealed class TrustedKeys
    {
        private readonly Dictionary<string, Ed25519PublicKeyParameters> _keys = new();

        public TrustedKeys WithKey(string kid, string publicKeyB64)
        {
            byte[] raw;
            try { raw = Convert.FromBase64String(publicKeyB64); }
            catch (FormatException e) { throw new LicenseInvalidException("bad pinned key base64: " + e.Message); }
            if (raw.Length != 32)
                throw new LicenseInvalidException($"pinned Ed25519 key must be 32 bytes, got {raw.Length}");
            try { _keys[kid] = new Ed25519PublicKeyParameters(raw, 0); }
            catch (ArgumentException e) { throw new LicenseInvalidException("invalid pinned Ed25519 key: " + e.Message); }
            return this;
        }

        public static TrustedKeys FromPins(IReadOnlyDictionary<string, string>? pins)
        {
            var tk = new TrustedKeys();
            if (pins is not null)
                foreach (var kv in pins) tk.WithKey(kv.Key, kv.Value);
            return tk;
        }

        public bool IsEmpty => _keys.Count == 0;

        internal Ed25519PublicKeyParameters? Get(string kid) =>
            _keys.TryGetValue(kid, out var k) ? k : null;
    }

    /// <summary>
    /// Verify a signed-entitlement envelope and return its claims. <b>Every</b>
    /// failure throws <see cref="LicenseInvalidException"/> — an authoritative
    /// denial. Callers MUST NOT fall back to the unsigned body or a cached value
    /// on error. <paramref name="nowSeconds"/> is unix time in seconds.
    /// </summary>
    public static Claims Verify(JsonNode? envelope, TrustedKeys keys, long nowSeconds)
    {
        if (envelope is not JsonObject env)
            throw new LicenseInvalidException("entitlement envelope is not an object");

        if ((env["schema_version"]?.GetValue<int>() ?? -1) != SchemaVersion)
            throw new LicenseInvalidException(
                $"unsupported entitlement schema_version {env["schema_version"]} (this SDK speaks {SchemaVersion})");

        string? kid = env["kid"]?.GetValue<string>();
        Ed25519PublicKeyParameters? pub = kid is not null ? keys.Get(kid) : null;
        if (pub is null)
            // Unknown kid -> denial (never "skip the check").
            throw new LicenseInvalidException($"no pinned public key for kid {kid}");

        string? payloadB64 = env["payload_b64"]?.GetValue<string>();
        string? signatureB64 = env["signature"]?.GetValue<string>();
        if (payloadB64 is null || signatureB64 is null)
            throw new LicenseInvalidException("malformed entitlement envelope");

        byte[] payload, sig;
        try { payload = Convert.FromBase64String(payloadB64); sig = Convert.FromBase64String(signatureB64); }
        catch (FormatException e) { throw new LicenseInvalidException("malformed entitlement envelope: " + e.Message); }

        var verifier = new Ed25519Signer();
        verifier.Init(false, pub);
        verifier.BlockUpdate(payload, 0, payload.Length);
        if (!verifier.VerifySignature(sig))
            throw new LicenseInvalidException("entitlement signature verification failed");

        JsonObject p;
        try
        {
            if (JsonNode.Parse(payload) is not JsonObject parsed)
                throw new LicenseInvalidException("entitlement payload is not an object");
            p = parsed;
        }
        catch (System.Text.Json.JsonException e)
        {
            throw new LicenseInvalidException("entitlement payload is not valid JSON: " + e.Message);
        }

        // The signed copies are authoritative — reject a swapped envelope.
        if ((p["schema_version"]?.GetValue<int>() ?? -1) != SchemaVersion)
            throw new LicenseInvalidException("entitlement schema_version mismatch");
        if (p["kid"]?.GetValue<string>() != kid)
            throw new LicenseInvalidException("entitlement kid mismatch between envelope and signed payload");
        if (p["token_type"]?.GetValue<string>() != TokenType)
            throw new LicenseInvalidException($"unexpected entitlement token_type {p["token_type"]}");

        var features = new List<string>();
        if (p["features"] is JsonArray fa)
            foreach (var f in fa)
                if (f?.GetValue<string>() is string s) features.Add(s);

        var claims = new Claims(
            SchemaVersion,
            p["token_type"]?.GetValue<string>(),
            p["kid"]?.GetValue<string>(),
            p["license_id"]?.GetValue<string>(),
            p["tenant_id"]?.GetValue<string>(),
            p["product_slug"]?.GetValue<string>(),
            p["plan"]?.GetValue<string>(),
            p["tier"]?.GetValue<string>(),
            p["plan_name"]?.GetValue<string>(),
            features,
            p["device_hash"]?.GetValue<string>(),
            p["challenge_nonce"]?.GetValue<string>(),
            p["license_key_digest"]?.GetValue<string>(),
            p["jti"]?.GetValue<string>(),
            p["iat"]?.GetValue<long>() ?? 0,
            p["nbf"]?.GetValue<long>() ?? 0,
            p["exp"]?.GetValue<long>() ?? 0,
            p["entitlements"] as JsonObject);

        // Authenticity != currency: enforce the temporal window. Reject an
        // expired entitlement even within an offline grace window.
        if (nowSeconds < claims.Nbf)
            throw new LicenseInvalidException($"entitlement not yet valid (nbf={claims.Nbf}, now={nowSeconds})");
        if (nowSeconds >= claims.Exp)
            throw new LicenseInvalidException($"entitlement expired (exp={claims.Exp}, now={nowSeconds})");

        return claims;
    }
}
