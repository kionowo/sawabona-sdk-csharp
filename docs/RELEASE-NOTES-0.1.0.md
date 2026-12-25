# Sawabona.Sdk 0.1.0

The first release of the Sawabona .NET SDK on NuGet.

```sh
dotnet add package Sawabona.Sdk
```

## What it does

- **Validate a licence** against a Sawabona engine over HTTPS (`Client`,
  `Config`): online-first `Validate()` with retry and backoff. The geometric
  proof is computed by the shared `sawabona-proof` kernel through its C ABI
  (`libsawabona_proof_ffi`) via P/Invoke, the same code every other SDK runs,
  so proofs are byte-identical.
- **Verify the signed entitlement** (Ed25519, through BouncyCastle) against a
  trust anchor compiled into your program, online and on cache load, and
  everywhere by default. The hosted engine's key (`api.sawabona.dev`) is built
  in; a self-hosted engine's key is pinned in `TrustedKeys`, and a client with
  no trust anchor is refused when it is built. Verification is fail-closed: a
  bad signature, an unknown `kid`, an expired entitlement, another product,
  machine, challenge or licence key, or a response with no signed entitlement
  at all throws `LicenseInvalidException`. `Features`, `Plan` and `Tier` come
  from the verified entitlement. The development opt-ins
  (`AllowUnsignedFallback`, `AllowInsecureOfflineCache`, `AllowInsecureHttp`)
  are refused when `SAWABONA_ENVIRONMENT` is `production`, `prod` or
  `staging`, the only variable the SDK reads for this.
- **Drop a refused licence at once**: on a `400/401/403/404` or a cached
  entitlement the client will not serve, `HasFeature()` answers `false` before
  any file is touched, then the cache is deleted. A cache that cannot be
  removed is reported in `CacheCleanupError` and `LastCacheError`.
- **Work through an outage**: one HMAC-sealed JSON cache file per licence,
  served within the offline grace window; usage tracked offline is buffered
  and flushed on a later online call.
- **Track usage** (`TrackUsage`, `Bearer` auth) and pre-check a signed limit
  (`CheckQuota`, optimistic and local). An allowance used up (`429`
  `quota_exhausted`) throws `UsageQuotaExhaustedException` with `ResetsAt`,
  and the event is not kept; buffered events refused that way are returned by
  `TakeDroppedUsage()`.
- **Read an offline licence token with no network**
  (`Offline.VerifyOfflineToken`): eight checks in a fixed order, each refusal
  an `OfflineTokenRefused` with a stable `Reason` code (`OfflineRefusal`), the
  payload returned as `OfflineLicence`, including `Scope`, `Metadata`,
  `Quantity` and `MaxActivations`.
- **Manage subscriptions from your server** (`Sawabona.Billing.BillingClient`):
  payment capabilities, read the subscription, change plan, cancel at period
  end, resume, and the provider's billing portal; a refusal is
  `BillingRefusedException`. It never touches the proof kernel.

Like every Sawabona SDK, it checks itself against the engine's offline-token
Known-Answer Test.

## Platforms

.NET 8 or later (`net8.0`). The proof kernel, `sawabona-proof-ffi` 0.1.0,
ships inside the package for Linux x64 and arm64 (glibc 2.28 or later; not
musl), macOS x64 (10.12 or later) and arm64 (11.0 or later), and Windows x64,
and .NET loads it from the package with nothing to configure.

## Requirements

`BouncyCastle.Cryptography` 2.4.0.

## Licence

Apache-2.0. The kernel is Apache-2.0 too; its NOTICE is reproduced in this
package's NOTICE.
