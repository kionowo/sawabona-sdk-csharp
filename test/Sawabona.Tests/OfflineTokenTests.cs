using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Sawabona;

namespace Sawabona.Tests;

/// <summary>
/// The offline-token Known-Answer Test, shared with every SDK and checked
/// against the engine's signer: <c>sawabona/docs/security/offline_token_kat.json</c>,
/// read from the engine's checkout beside this repository and never copied.
/// A missing file FAILS: a test that passes because it found no input checks nothing.
/// </summary>
public static class OfflineTokenTests
{
    static int _failures;

    static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) _failures++;
    }

    /// <summary>This repository's root, from where this source file sits.</summary>
    static string RepoRoot([CallerFilePath] string here = "") =>
        Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));

    static JsonObject LoadKat()
    {
        string path = Path.GetFullPath(Path.Combine(
            RepoRoot(), "..", "sawabona", "docs", "security", "offline_token_kat.json"));
        if (!File.Exists(path))
            throw new FileNotFoundException(
                $"the offline-token KAT is not at {path}. It is the engine's; " +
                "check out kionowo/sawabona beside this repository.");
        return JsonNode.Parse(File.ReadAllText(path))!.AsObject();
    }

    static byte[] EnvelopeBytes(JsonObject c)
    {
        if (c["envelope_text"] is JsonNode text) return Encoding.UTF8.GetBytes(text.GetValue<string>());
        if (c["envelope_b64"] is JsonNode b64) return Convert.FromBase64String(b64.GetValue<string>());
        return Encoding.UTF8.GetBytes(c["envelope"]!.ToJsonString());
    }

    static OfflineLicence Verify(JsonObject c, Entitlement.TrustedKeys keys) =>
        Offline.VerifyOfflineToken(
            EnvelopeBytes(c), keys, c["product_slug"]!.GetValue<string>(),
            DateTimeOffset.FromUnixTimeSeconds(c["now"]!.GetValue<long>()));

    /// <summary>
    /// An escaped surrogate PAIR is one character, not a lone surrogate: an
    /// emoji written as <c>\ud83d\ude00</c> is accepted in the envelope and in
    /// the signed payload. The payload is signed here with the KAT's documented
    /// seed, since the KAT itself carries no such case.
    /// </summary>
    static void EscapedPairsAreAccepted(JsonObject kat, Entitlement.TrustedKeys keys)
    {
        const string pair = "\\ud83d\\ude00";
        var valid = kat["accepted"]!.AsArray()[0]!.AsObject();
        string product = valid["product_slug"]!.GetValue<string>();
        var now = DateTimeOffset.FromUnixTimeSeconds(valid["now"]!.GetValue<long>());

        string env = valid["envelope"]!.ToJsonString();
        string withNote = env.Substring(0, env.Length - 1) + ",\"note\":\"" + pair + "\"}";
        string got;
        try { Offline.VerifyOfflineToken(Encoding.UTF8.GetBytes(withNote), keys, product, now); got = "accepted"; }
        catch (OfflineTokenRefused e) { got = e.Reason; }
        Check(got == "accepted", $"an escaped surrogate pair in the envelope is accepted (got {got})");

        byte[] seed = new byte[32];
        for (int i = 0; i < 32; i++) seed[i] = (byte)((i * 7 + 11) % 256);
        var payload = valid["payload"]!.AsObject().DeepClone().AsObject();
        payload.Remove("metadata");
        string pj = payload.ToJsonString();
        byte[] payloadBytes = Encoding.UTF8.GetBytes(
            pj.Substring(0, pj.Length - 1) + ",\"metadata\":{\"label\":\"" + pair + "\"}}");
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(seed, 0));
        signer.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
        var signed = new JsonObject
        {
            ["schema_version"] = 1,
            ["payload_b64"] = Convert.ToBase64String(payloadBytes),
            ["signature"] = Convert.ToBase64String(signer.GenerateSignature()),
            ["kid"] = kat["kid"]!.GetValue<string>(),
        };
        try
        {
            OfflineLicence l = Offline.VerifyOfflineToken(
                Encoding.UTF8.GetBytes(signed.ToJsonString()), keys, product, now);
            Check(l.Metadata.TryGetValue("label", out var label) && label == "\U0001F600",
                  "an escaped surrogate pair in the payload is accepted and read as one character");
        }
        catch (OfflineTokenRefused e)
        {
            Check(false, $"an escaped surrogate pair in the payload is accepted (refused {e.Reason})");
        }
    }

    public static int Run()
    {
        _failures = 0;
        Console.WriteLine("offline token KAT:");
        JsonObject kat;
        try { kat = LoadKat(); }
        catch (FileNotFoundException e) { Check(false, e.Message); return _failures; }

        string kid = kat["kid"]!.GetValue<string>();
        var keys = new Entitlement.TrustedKeys().WithKey(kid, kat["pubkey_b64"]!.GetValue<string>());

        var accepted = kat["accepted"]!.AsArray();
        var refused = kat["refused"]!.AsArray();
        Check(accepted.Count > 0 && refused.Count > 0, $"the KAT has cases ({accepted.Count} accepted, {refused.Count} refused)");

        foreach (JsonNode? node in accepted)
        {
            var c = node!.AsObject();
            string name = c["name"]!.GetValue<string>();
            OfflineLicence l;
            try { l = Verify(c, keys); }
            catch (OfflineTokenRefused e) { Check(false, $"{name}: refused {e.Message}"); continue; }
            var p = c["payload"]!.AsObject();
            string P(string f) => p[f]!.GetValue<string>();
            List<string>? scope = p["scope"] is JsonArray a ? a.Select(w => w!.GetValue<string>()).ToList() : null;
            bool sameScope = scope is null ? l.Scope is null : l.Scope is not null && l.Scope.SequenceEqual(scope);
            var metadata = p["metadata"] is JsonObject mo
                ? mo.ToDictionary(kv => kv.Key, kv => kv.Value!.GetValue<string>())
                : new Dictionary<string, string>();
            bool sameMetadata = l.Metadata.Count == metadata.Count
                && metadata.All(kv => l.Metadata.TryGetValue(kv.Key, out var v) && v == kv.Value);
            int? quantity = p["quantity"] is JsonNode qn ? qn.GetValue<int>() : null;
            Check(sameMetadata && l.Quantity == quantity,
                  $"{name}: metadata ({l.Metadata.Count} entries) and quantity ({l.Quantity?.ToString() ?? "none"}) recovered");
            int? maxActivations = p["max_activations"] is JsonNode mn ? mn.GetValue<int>() : null;
            Check(l.MaxActivations == maxActivations,
                  $"{name}: max_activations ({l.MaxActivations?.ToString() ?? "none"}) recovered");
            Check(l.Kid == kid && l.LicenseId == P("license_id") && l.LicenseKeyHash == P("license_key_hash")
                  && l.TenantId == P("tenant_id") && l.ProductSlug == P("product_slug")
                  && l.PlanSlug == P("plan_slug") && l.Tier == P("tier") && sameScope,
                  $"{name}: accepted, payload recovered");
            Check(l.IssuedAt == DateTimeOffset.Parse(P("issued_at"), CultureInfo.InvariantCulture).ToUniversalTime()
                  && l.ExpiresAt == DateTimeOffset.Parse(P("expires_at"), CultureInfo.InvariantCulture).ToUniversalTime()
                  && l.IssuedAt.Offset == TimeSpan.Zero && l.ExpiresAt.Offset == TimeSpan.Zero,
                  $"{name}: issued_at and expires_at in UTC");
        }

        foreach (JsonNode? node in refused)
        {
            var c = node!.AsObject();
            string name = c["name"]!.GetValue<string>();
            string want = c["reason"]!.GetValue<string>();
            string got;
            try { Verify(c, keys); got = "accepted"; }
            catch (OfflineTokenRefused e) { got = e.Reason; }
            Check(got == want, $"{name}: refused with {want} (got {got})");
        }

        EscapedPairsAreAccepted(kat, keys);

        Check(kat["clock_skew_seconds"]!.GetValue<int>() == Offline.ClockSkewSeconds,
              "the clock skew is the KAT's");
        var kinds = refused.Select(n => n!["reason"]!.GetValue<string>()).ToHashSet();
        Check(kinds.SetEquals(OfflineRefusal.All),
              "every refusal code is exercised by the KAT, and the KAT uses no other");

        string readme = File.ReadAllText(Path.Combine(RepoRoot(), "README.md"));
        foreach (string code in OfflineRefusal.All)
            Check(readme.Contains($"`{code}`"), $"README lists `{code}`");

        return _failures;
    }
}
