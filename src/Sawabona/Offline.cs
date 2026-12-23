using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Sawabona;

/// <summary>
/// The stable codes an offline token is refused with. Lowercase, underscores,
/// never reworded once published.
/// </summary>
public static class OfflineRefusal
{
    /// <summary>
    /// Not an envelope this SDK can read: too large, not JSON, a field missing
    /// or of the wrong type, bad base64, a payload that is not a JSON object, or
    /// a timestamp that is not <c>YYYY-MM-DDTHH:MM:SSZ</c>.
    /// </summary>
    public const string Unreadable = "offline_token_unreadable";
    /// <summary><c>kid</c> names no key the caller pinned.</summary>
    public const string UnknownKey = "offline_token_unknown_key";
    /// <summary>The signature does not verify over the payload with that key.</summary>
    public const string SignatureInvalid = "offline_token_signature_invalid";
    /// <summary>
    /// A <c>schema_version</c> other than 1, or a <c>token_type</c> other than
    /// <c>offline_license_token_v1</c>: a different signed artefact, or a newer one.
    /// </summary>
    public const string Unsupported = "offline_token_unsupported";
    /// <summary>The token is for another product.</summary>
    public const string WrongProduct = "offline_token_wrong_product";
    /// <summary><c>now</c> is more than <see cref="Offline.ClockSkewSeconds"/> before <c>issued_at</c>.</summary>
    public const string NotYetValid = "offline_token_not_yet_valid";
    /// <summary><c>now</c> is at or after <c>expires_at</c>.</summary>
    public const string Expired = "offline_token_expired";

    /// <summary>Every refusal code, in the order the checks run.</summary>
    public static IReadOnlyList<string> All { get; } = Array.AsReadOnly(new[]
    {
        Unreadable, UnknownKey, SignatureInvalid, Unsupported, WrongProduct, NotYetValid, Expired,
    });
}

/// <summary>
/// A refused offline token. <see cref="Reason"/> is one of
/// <see cref="OfflineRefusal.All"/>, to branch on; <see cref="Detail"/> is the
/// sentence to show.
/// </summary>
public sealed class OfflineTokenRefused : SawabonaException
{
    /// <summary>The stable code, one of <see cref="OfflineRefusal.All"/>.</summary>
    public string Reason { get; }
    /// <summary>The sentence, for display. It may be reworded.</summary>
    public string Detail { get; }

    public OfflineTokenRefused(string reason, string detail)
        : base($"{detail} ({reason})")
    {
        Reason = reason;
        Detail = detail;
    }
}

/// <summary>The verified payload of an offline token.</summary>
/// <param name="Kid">The key that signed it.</param>
/// <param name="LicenseKeyHash">SHA-256 hex of the licence key, for a product that also holds the key.</param>
/// <param name="IssuedAt">UTC.</param>
/// <param name="ExpiresAt">UTC.</param>
/// <param name="Scope">
/// What of the product the licence covers, in the vendor's words. Null means
/// all of it; the product decides what a word opens.
/// </param>
/// <param name="Metadata">The vendor's own labels on the licence. Empty when the token carries none.</param>
/// <param name="Quantity">How many of the product the licence counts (seats, units), at least 1. Null when the token states none.</param>
/// <param name="MaxActivations">
/// How many machines the licence may run on: the engine's "Max activations",
/// signed for a licence that counts machines, at least 1. Null when the token
/// states no ceiling, as every token issued before the field did. The SDK
/// counts nothing against it; the product does. Last and defaulted, so code
/// that builds the record with the earlier parameters still compiles.
/// </param>
public sealed record OfflineLicence(
    string Kid,
    string LicenseId,
    string LicenseKeyHash,
    string TenantId,
    string ProductSlug,
    string PlanSlug,
    string Tier,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt,
    IReadOnlyList<string>? Scope,
    IReadOnlyDictionary<string, string> Metadata,
    int? Quantity,
    int? MaxActivations = null);

/// <summary>
/// Verifying an <b>offline licence token</b> with no network at all.
///
/// <para>The engine issues it to <c>POST /api/v1/licenses/{id}/offline-token</c>
/// (an operator) or <c>POST /api/v1/licenses/self/offline-token</c> (the holder,
/// where the plan allows): one JSON envelope,
/// <c>{schema_version, payload_b64, signature, kid}</c>, whose <c>signature</c> is
/// Ed25519 over the decoded bytes of <c>payload_b64</c>. The product owner's
/// registered key signs it, or the engine's catalogue key when the owner
/// registered none; <c>kid</c> names which.</para>
///
/// <para>This needs nothing but the bytes, the pinned keys and the time. It
/// opens no connection and builds no <see cref="Client"/>.</para>
///
/// <para>The keys are the caller's, passed in code
/// (<see cref="Entitlement.TrustedKeys"/>). Never read them from a file or the
/// environment the holder controls, and never fetch them: on a machine the
/// holder owns, a key the program obtains at run time is no anchor.</para>
///
/// <para>Every Sawabona SDK runs the same checks in the same order, and all
/// are held to <c>sawabona/docs/security/offline_token_kat.json</c>.</para>
/// </summary>
public static class Offline
{
    /// <summary>Envelope and payload <c>schema_version</c> this SDK reads.</summary>
    public const int SchemaVersion = 1;
    /// <summary>The payload's <c>token_type</c>.</summary>
    public const string TokenType = "offline_license_token_v1";
    /// <summary>
    /// How far <c>now</c> may be before <c>issued_at</c> and still be accepted: a
    /// machine clock a few minutes behind the engine's must not refuse a fresh token.
    /// </summary>
    public const int ClockSkewSeconds = 300;
    /// <summary>The largest envelope read. An engine envelope is under 2 KiB.</summary>
    public const int MaxBytes = 64 * 1024;

    static readonly string[] PayloadStrings =
    {
        "license_id", "license_key_hash", "tenant_id", "product_slug",
        "plan_slug", "tier", "issued_at", "expires_at",
    };

    /// <summary>
    /// Verify an offline token and return its payload.
    ///
    /// <para><paramref name="envelope"/> is the file's bytes.
    /// <paramref name="productSlug"/> is the product this build is.
    /// <paramref name="now"/> is the current time; the machine's clock is the
    /// only one an air-gapped site has.</para>
    ///
    /// <para>The checks run in this order and the first failure is thrown as
    /// <see cref="OfflineTokenRefused"/>: the envelope is readable, <c>kid</c> is
    /// pinned, the signature verifies, the versions and type are this SDK's, the
    /// payload is complete, the product matches, and <c>now</c> is inside
    /// <c>[issued_at - 300 s, expires_at)</c>.</para>
    /// </summary>
    public static OfflineLicence VerifyOfflineToken(
        ReadOnlySpan<byte> envelope, Entitlement.TrustedKeys keys, string productSlug, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(productSlug);

        if (envelope.Length > MaxBytes)
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable,
                $"the token is {envelope.Length} bytes, over the {MaxBytes} read");

        Dictionary<string, JsonElement> env;
        using (JsonDocument doc = ParseObject(envelope.ToArray(), "not an offline-token envelope", out env))
        {
            if (!(env.TryGetValue("schema_version", out var sv) && IsNonNegativeInteger(sv)
                  && IsString(env, "payload_b64") && IsString(env, "signature") && IsString(env, "kid")))
                throw new OfflineTokenRefused(OfflineRefusal.Unreadable,
                    "not an offline-token envelope: schema_version, payload_b64, signature and kid are required");

            string envVersion = sv.GetRawText();
            byte[] payloadBytes = Decode(env["payload_b64"].GetString()!, "payload_b64");
            byte[] signature = Decode(env["signature"].GetString()!, "signature");
            if (signature.Length != 64)
                throw new OfflineTokenRefused(OfflineRefusal.Unreadable, "signature is not 64 bytes of base64");

            string kid = env["kid"].GetString()!;
            Ed25519PublicKeyParameters key = keys.Get(kid)
                ?? throw new OfflineTokenRefused(OfflineRefusal.UnknownKey, $"no pinned key for kid '{kid}'");
            var verifier = new Ed25519Signer();
            verifier.Init(false, key);
            verifier.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
            if (!verifier.VerifySignature(signature))
                throw new OfflineTokenRefused(OfflineRefusal.SignatureInvalid,
                    $"the signature does not verify with key '{kid}'");

            return ReadPayload(payloadBytes, envVersion, kid, productSlug, now);
        }
    }

    static OfflineLicence ReadPayload(
        byte[] payloadBytes, string envVersion, string kid, string productSlug, DateTimeOffset now)
    {
        using JsonDocument doc = ParseObject(payloadBytes, "the signed payload is not a token", out var p);
        if (!(p.TryGetValue("schema_version", out var version) && p.TryGetValue("token_type", out var tokenType)))
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, "the signed payload is not a token");

        // The only JSON spelling of the integer 1 is "1": 1.0 and 1e0 are not it.
        if (envVersion != "1" || version.ValueKind != JsonValueKind.Number || version.GetRawText() != "1")
            throw new OfflineTokenRefused(OfflineRefusal.Unsupported,
                $"schema_version {envVersion} / {version.GetRawText()} (this SDK reads {SchemaVersion})");
        if (tokenType.ValueKind != JsonValueKind.String || tokenType.GetString() != TokenType)
            throw new OfflineTokenRefused(OfflineRefusal.Unsupported,
                $"token_type {tokenType.GetRawText()} is not {TokenType}");

        var missing = PayloadStrings.Where(f => !IsString(p, f)).ToList();
        List<string>? scope = null;
        if (p.TryGetValue("scope", out var s) && s.ValueKind != JsonValueKind.Null)
        {
            if (s.ValueKind == JsonValueKind.Array && s.EnumerateArray().All(w => w.ValueKind == JsonValueKind.String))
                scope = s.EnumerateArray().Select(w => w.GetString()!).ToList();
            else
                missing.Add("scope");
        }
        var metadata = new Dictionary<string, string>(StringComparer.Ordinal);
        if (p.TryGetValue("metadata", out var md) && md.ValueKind != JsonValueKind.Null)
        {
            if (md.ValueKind == JsonValueKind.Object
                && md.EnumerateObject().All(e => e.Value.ValueKind == JsonValueKind.String))
                foreach (JsonProperty e in md.EnumerateObject()) metadata[e.Name] = e.Value.GetString()!;
            else
                missing.Add("metadata");
        }
        int? quantity = Count(p, "quantity", missing);
        int? maxActivations = Count(p, "max_activations", missing);
        if (missing.Count > 0)
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable,
                "the signed payload is incomplete: " + string.Join(", ", missing));

        string Str(string field) => p[field].GetString()!;
        DateTimeOffset issuedAt = ParseUtc(Str("issued_at"), "issued_at");
        DateTimeOffset expiresAt = ParseUtc(Str("expires_at"), "expires_at");

        if (!string.Equals(Str("product_slug"), productSlug, StringComparison.Ordinal))
            throw new OfflineTokenRefused(OfflineRefusal.WrongProduct,
                $"the token is for '{Str("product_slug")}', this is '{productSlug}'");
        if (now < issuedAt.AddSeconds(-ClockSkewSeconds))
            throw new OfflineTokenRefused(OfflineRefusal.NotYetValid,
                $"the token is valid from {Str("issued_at")}; check this machine's clock");
        if (now >= expiresAt)
            throw new OfflineTokenRefused(OfflineRefusal.Expired, $"the token expired at {Str("expires_at")}");

        return new OfflineLicence(
            kid, Str("license_id"), Str("license_key_hash"), Str("tenant_id"), Str("product_slug"),
            Str("plan_slug"), Str("tier"), issuedAt, expiresAt, scope?.AsReadOnly(),
            new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(metadata), quantity,
            maxActivations);
    }

    /// <summary>
    /// A count read the way <c>quantity</c> and <c>max_activations</c> are: absent
    /// or null is none, a whole number from 1 to <see cref="int.MaxValue"/> is that
    /// number, and anything else is named in <paramref name="missing"/>, never read
    /// as "no limit".
    /// </summary>
    private static int? Count(Dictionary<string, JsonElement> p, string field, List<string> missing)
    {
        if (!p.TryGetValue(field, out var v) || v.ValueKind == JsonValueKind.Null) return null;
        // A whole number written as digits: 1.5, 1e2 and "50" are not one.
        if (IsNonNegativeInteger(v) && v.TryGetInt32(out int n) && n >= 1) return n;
        missing.Add(field);
        return null;
    }

    /// <summary>
    /// Parse a JSON object, strictly: valid UTF-8, no key written twice in any
    /// object, and no escaped lone surrogate in any string or key.
    /// </summary>
    static JsonDocument ParseObject(byte[] bytes, string what, out Dictionary<string, JsonElement> fields)
    {
        // JsonDocument checks a string's UTF-8 only when it is read, and never
        // for a key it is not asked for: check the whole text first.
        if (!System.Text.Unicode.Utf8.IsValid(bytes))
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what}: not UTF-8");
        JsonDocument doc;
        try { doc = JsonDocument.Parse(bytes); }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what}: {e.Message}");
        }
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            doc.Dispose();
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what}: not a JSON object");
        }
        if (StrictnessFault(bytes) is string fault)
        {
            doc.Dispose();
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what}: {fault}");
        }
        fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
            fields[prop.Name] = prop.Value;
        return doc;
    }

    /// <summary>
    /// What JsonDocument lets through and the contract refuses: a key written
    /// twice in one object (JsonDocument keeps both, and which one a lookup
    /// finds is not a choice to leave to it), and a <c>\uD800</c>-<c>\uDFFF</c>
    /// escape that is not a high surrogate followed by an escaped low one. Null
    /// when there is neither. The text is already known to be valid JSON.
    /// </summary>
    static string? StrictnessFault(byte[] bytes)
    {
        var reader = new Utf8JsonReader(bytes);
        var keys = new Stack<HashSet<string>>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    keys.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    keys.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    if (reader.ValueIsEscaped && HasLoneSurrogate(reader.ValueSpan))
                        return "a key holds a lone surrogate escape";
                    string key = reader.GetString()!;
                    if (!keys.Peek().Add(key))
                        return $"the key '{key}' is written twice in one object";
                    break;
                case JsonTokenType.String:
                    if (reader.ValueIsEscaped && HasLoneSurrogate(reader.ValueSpan))
                        return "a string holds a lone surrogate escape";
                    break;
            }
        }
        return null;
    }

    /// <summary>Scan a string's raw, still-escaped bytes for an unpaired surrogate escape.</summary>
    static bool HasLoneSurrogate(ReadOnlySpan<byte> raw)
    {
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] != (byte)'\\') continue;
            if (raw[i + 1] != (byte)'u') { i++; continue; }
            int unit = Hex4(raw, i + 2);
            i += 5;
            if (unit is >= 0xDC00 and <= 0xDFFF) return true;
            if (unit is >= 0xD800 and <= 0xDBFF)
            {
                bool paired = i + 6 < raw.Length && raw[i + 1] == (byte)'\\' && raw[i + 2] == (byte)'u'
                              && Hex4(raw, i + 3) is >= 0xDC00 and <= 0xDFFF;
                if (!paired) return true;
                i += 6;
            }
        }
        return false;
    }

    static int Hex4(ReadOnlySpan<byte> raw, int at)
    {
        int v = 0;
        for (int k = at; k < at + 4; k++)
        {
            byte c = raw[k];
            int d = c switch
            {
                >= (byte)'0' and <= (byte)'9' => c - '0',
                >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
                >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
                _ => 0,
            };
            v = v * 16 + d;
        }
        return v;
    }

    static bool IsString(Dictionary<string, JsonElement> obj, string field) =>
        obj.TryGetValue(field, out var v) && v.ValueKind == JsonValueKind.String;

    static bool IsNonNegativeInteger(JsonElement v)
    {
        if (v.ValueKind != JsonValueKind.Number) return false;
        string raw = v.GetRawText();
        return raw.Length > 0 && raw.All(c => c is >= '0' and <= '9');
    }

    /// <summary>
    /// Standard base64 with padding, canonical: <see cref="Convert.FromBase64String"/>
    /// alone skips whitespace and ignores stray trailing bits, so the decoded
    /// bytes must encode back to exactly the text given.
    /// </summary>
    static byte[] Decode(string value, string what)
    {
        byte[] bytes;
        try { bytes = Convert.FromBase64String(value); }
        catch (FormatException)
        {
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what} is not base64");
        }
        if (Convert.ToBase64String(bytes) != value)
            throw new OfflineTokenRefused(OfflineRefusal.Unreadable, $"{what} is not base64");
        return bytes;
    }

    /// <summary><c>YYYY-MM-DDTHH:MM:SSZ</c>, the one form the engine writes, as UTC.</summary>
    static DateTimeOffset ParseUtc(string s, string what)
    {
        DateTimeOffset? parsed = TryParseUtc(s);
        return parsed ?? throw new OfflineTokenRefused(OfflineRefusal.Unreadable,
            $"{what} '{s}' is not YYYY-MM-DDTHH:MM:SSZ");
    }

    static DateTimeOffset? TryParseUtc(string s)
    {
        if (s.Length != 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T'
            || s[13] != ':' || s[16] != ':' || s[19] != 'Z')
            return null;
        int? Num(int from, int to)
        {
            int acc = 0;
            for (int i = from; i < to; i++)
            {
                if (s[i] is < '0' or > '9') return null;
                acc = acc * 10 + (s[i] - '0');
            }
            return acc;
        }
        if (Num(0, 4) is not int y || Num(5, 7) is not int m || Num(8, 10) is not int d
            || Num(11, 13) is not int hh || Num(14, 16) is not int mm || Num(17, 19) is not int ss)
            return null;
        if (y < 1 || m < 1 || m > 12 || d < 1 || d > DateTime.DaysInMonth(y, m)
            || hh > 23 || mm > 59 || ss > 59)
            return null;
        return new DateTimeOffset(y, m, d, hh, mm, ss, TimeSpan.Zero);
    }
}
