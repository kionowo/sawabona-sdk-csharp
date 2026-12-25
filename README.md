# Sawabona .NET SDK

A C# / .NET client for the [Sawabona](https://sawabona.dev) licensing platform.

The geometric proof is computed by the shared `sawabona-proof` kernel through
its C ABI (`libsawabona_proof_ffi`) via P/Invoke — **the same code** every other
SDK runs — so proofs are byte-identical. HTTP (`HttpClient`), JSON
(`System.Text.Json`), HMAC/SHA-256 (`System.Security.Cryptography`) and Base64
are from the base class library, with **one NuGet dependency**:
`BouncyCastle.Cryptography` (2.4.0), which verifies the Ed25519 signature on the
entitlement envelope — .NET has no built-in Ed25519. Licence: Apache-2.0.

## Installation

```sh
dotnet add package Sawabona.Sdk
```

**.NET:** 8 or later (the package targets `net8.0`).

**Platforms:** the proof kernel ships inside the package, prebuilt, for Linux
x64 and arm64 (glibc 2.28 or later; not musl/Alpine), macOS x64 (10.12 or
later) and arm64 (11.0 or later), and Windows x64. .NET loads the right one
from the package's `runtimes/<rid>/native/` at run time: there is nothing to
build, install or put on a library path. A publish for one runtime
(`dotnet publish -r linux-x64`) keeps only that runtime's library. On any
other platform `Validate()` cannot load the kernel; `Offline` and
`BillingClient` do not need it.

**Dependency:** `BouncyCastle.Cryptography` (Ed25519 verification).

**Licence:** Apache-2.0. The kernel is Apache-2.0 too; its NOTICE is
reproduced in this package's NOTICE.

### From a checkout

For contributors. The tests read the engine's conformance vectors and
Known-Answer Tests from a `sawabona` checkout beside this one, and `make test`
builds the kernel's C ABI from it with a Rust toolchain (`cargo`):

```sh
git clone https://github.com/kionowo/sawabona.git
git clone https://github.com/kionowo/sawabona-sdk-csharp.git
cd sawabona-sdk-csharp
make test
```

With the engine elsewhere, pass `SAWABONA_FFI_DIR=/path/to/sawabona` to
`make`. `make test-released` runs the same suite against the released kernel
instead (Linux x86_64, no Rust). `make pack` downloads the kernel for the five
platforms from the engine's `sawabona-proof-ffi-v0.1.0` release, checks it
against the pinned `native/sawabona-proof-ffi-0.1.0.SHA256SUMS`, and writes
the package to `dist/`; `make smoke` builds a fresh project against that
package and runs the kernel from it.

## Usage

```csharp
using Sawabona;

using var client = new Client(new Config
{
    ServerUrl   = "https://api.sawabona.dev",
    LicenseKey  = "saw_...",
    ProductSlug = "my-product",
});

try
{
    Validation v = client.Validate();
    if (v.Valid)
    {
        Console.WriteLine($"plan={v.Plan} source={v.Source}");
        if (v.HasFeature("advanced_export")) { /* ... */ }
    }

    Usage u = client.TrackUsage("api_call");
    if (u.Offline) { /* recorded locally; flushed on a later online call */ }

    if (!client.CheckQuota("api_call")) { /* over quota */ }
}
catch (LicenseInvalidException e)
{
    // HTTP 400/401/403/404 — licence dropped. e.Reason is the engine's stable
    // code (e.g. "license_expired"), e.StatusCode the HTTP status, e.Detail the
    // engine's sentence; each is null when the refusal did not arrive in the
    // engine's error envelope. e.CacheCleanupError is non-null if the cache
    // files could not be removed.
}
catch (SawabonaException) { /* transport/server error */ }
```

The licence key and the product slug are yours. `https://api.sawabona.dev` is
the engine Sawabona hosts, and its signing key is built into the SDK, so there
is nothing to configure. A self-hosted engine signs with its own key, which you
pin (see "Trust and production" below).

## Trust and production

`Validate()` also returns a **signed entitlement**: an Ed25519 envelope the SDK
verifies (via BouncyCastle) against a **trust anchor**, a public key compiled
into your program. This is the real client-side integrity check (the `token`
JWT is HS256 and can't be verified client-side), and it runs online **and on
cache load**, so a forged offline cache is rejected too. Signed entitlements are
required **everywhere by default**, not only in production.

- **The hosted engine needs no pinning.** For a `ServerUrl` whose host is
  `api.sawabona.dev` (any case, any port), the SDK trusts the hosted engine's
  key, which it carries as `Client.HostedTrustAnchors` (hosts in
  `Client.HostedEngineHosts`, both in `src/Sawabona/Client.cs`). It is built in
  rather than fetched because a licence's adversary is the machine's own user,
  who can install a certificate authority and answer in the engine's place: a
  key the program obtains at run time anchors nothing.
- **A self-hosted engine: pin its key.** For any other host nothing is built
  in, and a client with no key is refused when it is built, with a
  `SawabonaException` that says how to fix it. Read the key once from
  `GET https://<engine>/api/v1/catalog/public-key`
  (`{"public_key_b64": "...", "kid": "..."}`) and embed `{kid → key}` as a
  constant, as below. A key you pin for the hosted engine is added to the
  built-in one.

```csharp
// A self-hosted engine's public key, from its GET /api/v1/catalog/public-key.
// The hosted engine needs none.
const string pubkeyB64 = "<public_key_b64>";

using var client = new Client(new Config
{
    ServerUrl   = "https://licence.example.com",
    LicenseKey  = "saw_...",
    ProductSlug = "my-product",
    TrustedKeys = new Dictionary<string, string> { ["ed25519-catalog-1"] = pubkeyB64 }, // pin current + next
});
```

- **Verification is fail-closed.** A bad signature, an unknown `kid`, an
  expired entitlement, another product, machine, challenge or licence key,
  **or a response with no signed entitlement at all** (a downgrade attempt)
  throws `LicenseInvalidException`. The SDK never falls back to the unsigned
  body or to a cache it cannot verify, and `Features`, `Plan` and `Tier` come
  from the **verified** entitlement.
- **Development opt-ins**, set in code, for a local engine that does not sign:
  `AllowUnsignedFallback` accepts an unsigned online answer (TLS trust, and it
  lets a client with no trust anchor be built), `AllowInsecureOfflineCache`
  serves an unsigned offline cache, `AllowInsecureHttp` accepts `http://` to a
  loopback address. **Each is refused, with a `SawabonaException`, when the
  client is built in production**, whatever its URL.
- **`SAWABONA_ENVIRONMENT` is the only variable the SDK reads** to learn where
  it runs: `production`, `prod` or `staging` (trimmed, any case) is production;
  unset or empty is not. `ENVIRONMENT` and `NODE_ENV` belong to your
  application and mean nothing to the SDK.

| `Config` option | Default | Meaning |
|---|---|---|
| `TrustedKeys` | none | Pinned Ed25519 keys, `{kid → public_key_b64}`, added to the built-in key of the hosted engine. Required for any other host |
| `AllowUnsignedFallback` | `false` | Development only, refused in production. Accept an unsigned online answer, and build a client with no trust anchor. Never serves an unsigned offline cache |
| `AllowInsecureOfflineCache` | `false` | Development only, refused in production. Serve an unsigned offline cache (never an expired or undecodable token) |
| `AllowInsecureHttp` | `false` | Development only, refused in production. Accept an `http://` URL, to a loopback address only. Needed for a local engine |

## Verifying an offline token (no network)

A machine with no network gets its licence as a file: the offline token the
engine issues to `POST /api/v1/licenses/{id}/offline-token` (the vendor's
operator) or `POST /api/v1/licenses/self/offline-token` (the holder, where
the plan allows). `Offline.VerifyOfflineToken` reads it with nothing but the
bytes, the pinned keys and the clock. It builds no `Client` and opens no
connection.

```csharp
using Sawabona;

// Pinned in the build: the vendor's registered key, or the engine's
// catalogue key (`GET /api/v1/catalog/public-key`). Pin the next one beside
// the current one before a rotation.
var keys = new Entitlement.TrustedKeys().WithKey("ed25519-catalog-1", pubkeyB64);
byte[] bytes = File.ReadAllBytes(path);
try
{
    OfflineLicence licence = Offline.VerifyOfflineToken(bytes, keys, "my-product", DateTimeOffset.UtcNow);
    Console.WriteLine($"{licence.PlanSlug} until {licence.ExpiresAt:u}");
}
catch (OfflineTokenRefused refused) when (refused.Reason == OfflineRefusal.Expired)
{
    // ask for a new file
}
catch (OfflineTokenRefused refused)
{
    Console.Error.WriteLine(refused.Message);
}
```

The keys are passed in code. Never read them from a file or the environment
the holder controls, and never fetch them: a key the program obtains at run
time is no anchor on a machine its holder owns.

The checks run in this order, and the first failure is the refusal. Each
`Reason` is a stable code, never reworded; `OfflineRefusal` holds them as
constants and `OfflineRefusal.All` lists them in this order:

| Check | `Reason` when it fails |
|---|---|
| At most 64 KiB, UTF-8 JSON with no key written twice and no lone surrogate escape, the four envelope fields with their types, valid base64, a 64-byte signature | `offline_token_unreadable` |
| `kid` is a pinned key | `offline_token_unknown_key` |
| The signature verifies over the decoded payload | `offline_token_signature_invalid` |
| `schema_version` 1 in the envelope and the payload, `token_type` `offline_license_token_v1` | `offline_token_unsupported` |
| No key written twice and no lone surrogate escape in the payload, every payload field present with its type (metadata an object of strings, quantity and max_activations whole numbers of at least 1), `issued_at` and `expires_at` as `YYYY-MM-DDTHH:MM:SSZ` | `offline_token_unreadable` |
| `product_slug` is the product passed | `offline_token_wrong_product` |
| `now` is not more than 300 s (`Offline.ClockSkewSeconds`) before `issued_at` | `offline_token_not_yet_valid` |
| `now` is before `expires_at` | `offline_token_expired` |

On success, `OfflineLicence` carries `Kid`, `LicenseId`, `LicenseKeyHash`,
`TenantId`, `ProductSlug`, `PlanSlug`, `Tier`, `IssuedAt` and `ExpiresAt`
(`DateTimeOffset`, UTC), and `Scope`: null means the whole product, a list
names what of it the licence covers, in the vendor's words. `Metadata`
(`IReadOnlyDictionary<string, string>`) holds the vendor's own labels on the
licence and is empty when the token carries none. `Quantity` (`int?`) is how
many of the product the licence counts, at least 1, and null when the token
states none. `MaxActivations` (`int?`) is how many machines the licence may run
on, the engine's "Max activations" (payload field `max_activations`), at least
1, and null when the token states no ceiling, as tokens issued before the field
do.
`OfflineTokenRefused` is a `SawabonaException`; `Detail` is its sentence
alone.

The machine's clock is the only one an air-gapped site has, so a holder who
sets it back extends the token. The token itself is bound to no machine: a
product that honours `MaxActivations` keeps its own count.

Every SDK checks itself against the same Known-Answer Test,
`sawabona/docs/security/offline_token_kat.json`, which the engine re-signs.
`make test-offline` runs it from the engine's checkout beside this repository.

## Behaviour

Identical to the other SDKs: online-first `Validate()` with retry/backoff,
authoritative `Features`/`Plan` from the **verified signed entitlement** (or the
JWT claims, only under the development opt-in `AllowUnsignedFallback`), `400/401/403/404` →
`LicenseInvalidException` (cache invalidated), cache fallback within the offline
grace window; `TrackUsage` with `Bearer` auth + offline-delta fallback;
an optimistic local `CheckQuota` (signed limit minus usage buffered offline —
it does not see what the engine already counted, and the engine's
`429 quota_exhausted` on `TrackUsage` is the decision); one HMAC-sealed JSON
cache file per license.

**A refused licence is dropped at once.** A refusal is a server denial
(`400/401/403/404`) or a cached entitlement the client will not serve. On a refusal
the client clears its features first, so `HasFeature()` answers `false` before
any file is touched. Then it deletes the cache. The cache stays refused — no
offline fallback, `CheckQuota()` false — until an online validation succeeds.

If the cache files cannot be removed, you still get the refusal. Its
`CacheCleanupError` property says why (a string); otherwise it is `null`. The
same text is on `client.LastCacheError`.

`client.InvalidateCache()` drops the licence the same way. If a file stays on
disk it throws `SawabonaException`, with the reason in `CacheCleanupError`. The
licence is dropped either way.

`AllowInsecureOfflineCache` (development only, refused in production) serves an
unsigned cached token, but never one that is expired or cannot be decoded.

**When the allowance is used up.** The engine answers `429` with
`reason: "quota_exhausted"` and a `resets_at` date. That event can never be
counted: sent again it is refused again, and sent after the reset it would be
charged to the wrong period. So the SDK does not keep it:

- a live `TrackUsage` throws `UsageQuotaExhaustedException` (a
  `SawabonaException`) with `Reason` and `ResetsAt` (`DateTimeOffset?`), and
  does not buffer the event;
- a buffered event refused this way during replay is removed from the buffer
  and never sent again. `client.TakeDroppedUsage()` returns it as a
  `DroppedUsage` (`EventType`, `Units`, `IdempotencyKey`, `Reason`,
  `ResetsAt`); each is returned once.

A `429` without a `reason` is the engine's request throttle. A buffered event
it refuses stays in the buffer and is retried later with the same key, as after
a network error.

## Billing management (server-side)

`Sawabona.Billing.BillingClient` lets **your own backend** run your customers'
billing page: show the subscription, change plan, cancel at the end of the paid
period, resume, and open the payment provider's billing portal.

> **Never in the browser, never in the shipped app.** Every billing call
> authenticates with an engine **API key**, and that key manages billing for
> every one of your tenants. Keep it in your server's secret store. `Client`
> above is what ships inside your application; it carries a licence key, which
> answers for one customer and cannot change anybody's subscription. Your app
> asks your backend, and your backend calls this.

`BillingClient` never touches the proof kernel, so a backend that uses only
billing needs no `libsawabona_proof_ffi`. Its methods are asynchronous and take
an optional `CancellationToken`.

```csharp
using Sawabona;
using Sawabona.Billing;

using var billing = new BillingClient(
    "https://api.sawabona.dev",
    Environment.GetEnvironmentVariable("SAWABONA_API_KEY")!); // a server secret

try
{
    Subscription sub = await billing.GetSubscriptionAsync(tenantId, "stripe");
    if (sub.Canceling) Console.WriteLine($"ends {sub.CurrentPeriodEnd}");

    // Every call names the provider: there is no default.
    await billing.CancelAsync(tenantId, "stripe");   // stops renewal; access runs to period end
    await billing.ResumeAsync(tenantId, "stripe");   // undoes it while the period runs
    PlanChange pc = await billing.ChangePlanAsync(tenantId, "pro", BillingInterval.Annual, "stripe");
    // pc.Effective is "immediately" or "at_renewal"

    string? portal = await billing.GetBillingPortalUrlAsync(
        tenantId, "https://app.example.com/account", "stripe");
    if (portal is null) { /* no subscription to manage */ }
}
catch (BillingRefusedException e)
{
    // the engine's decision: e.Status, e.Reason (stable code, may be null), e.Message
}
catch (SawabonaException) { /* the engine was not reached (cause in InnerException); worth retrying */ }
```

| Method | Engine call |
|---|---|
| `GetPaymentCapabilitiesAsync(provider, tenant?)` | `GET /api/v1/payment-capabilities` |
| `GetSubscriptionAsync(tenant, provider)` | `GET /api/v1/subscription` |
| `CancelAsync(tenant, provider)` | `POST /api/v1/subscription/cancel` |
| `ResumeAsync(tenant, provider)` | `POST /api/v1/subscription/resume` |
| `ChangePlanAsync(tenant, planSlug, interval, provider)` | `POST /api/v1/subscription/plan` |
| `GetBillingPortalUrlAsync(tenant, returnUrl, provider)` | `POST /api/v1/billing-portal` (`null` on 404) |

Any non-2xx answer throws `BillingRefusedException` (a `SawabonaException`)
with `Status`, `Reason` and `Message`. A request that never completed throws a
plain `SawabonaException` with the cause as `InnerException`, never a refusal;
your own cancellation propagates as `OperationCanceledException`. Times are
`DateTimeOffset?`, null when the engine sends none. The constructor refuses an
empty key, a URL carrying user information (`user@host`), and any URL that is
not `https://`, except `http://` to a loopback address for a local engine — and
even that is refused when `SAWABONA_ENVIRONMENT` is `production`, `prod` or
`staging`. An `HttpClient` you pass in (e.g. from
`IHttpClientFactory`) is not disposed by the billing client; give it a handler
with `AllowAutoRedirect = false`, as the default one has. `make test-billing`
runs the tests on their own.

## Related SDKs

Nine languages share the same kernel and surface; the list is in the engine's
[SDK index](https://docs.sawabona.dev/SDKS/). The Python, Rust, TypeScript and
.NET SDKs are on PyPI, crates.io, npm and NuGet.

## License

Apache-2.0.
