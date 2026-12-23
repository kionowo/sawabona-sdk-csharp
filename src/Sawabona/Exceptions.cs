namespace Sawabona;

/// <summary>Base type for all SDK failures (transport, server, protocol).</summary>
public class SawabonaException : Exception
{
    public SawabonaException(string message) : base(message) { }

    /// <summary>With the cause kept: a transport failure says nothing useful on its own.</summary>
    public SawabonaException(string message, Exception inner) : base(message, inner) { }

    /// <summary>
    /// Why the cached licence files were not fully removed after this refusal,
    /// or null when they were (or nothing was refused).
    /// </summary>
    ///
    /// <remarks>
    /// The refusal is still what is thrown: a cleanup failure never replaces
    /// it. The licence is already dropped from memory and refused on load, so
    /// the files left behind grant nothing to this process. They are worth
    /// reporting because another process, or the next start, could still find
    /// them. The same text is on <see cref="Client.LastCacheError"/>.
    /// </remarks>
    public string? CacheCleanupError { get; internal set; }
}

/// <summary>
/// Authoritative license rejection (HTTP 400/401/403/404). Not retryable; the
/// token cache is invalidated when this is thrown.
/// </summary>
/// <remarks>
/// A refusal a customer can act on has to say WHICH refusal it is. The engine
/// answers an error envelope carrying `status`, a human `message`, and `reason` —
/// a stable machine code, lowercase with underscores, never reworded once
/// published. Collapsing the three into one opaque string is how "Activation limit
/// reached (3/3). Deactivate a device first." — actionable — reached a customer as
/// "Invalid license key", which is not.
///
/// `reason` is what a caller branches on; `message` is what it shows. Both are
/// absent when the refusal did not arrive in the envelope, so a caller must
/// tolerate their absence rather than assume them.
/// </remarks>
public sealed class LicenseInvalidException : SawabonaException
{
    /// <summary>HTTP status of the refusal; null when it did not arrive in the envelope.</summary>
    public int? StatusCode { get; }
    /// <summary>The engine's own sentence, for display.</summary>
    public string? Detail { get; }
    /// <summary>Stable machine code, for branching. Null means nobody has named this one.</summary>
    public string? Reason { get; }

    public LicenseInvalidException(
        string message, int? statusCode = null, string? detail = null, string? reason = null)
        : base(message)
    {
        StatusCode = statusCode;
        Detail = detail;
        Reason = reason;
    }
}

/// <summary>
/// The on-disk token cache could not be reached.
///
/// Distinct from every other failure here because it says nothing about the
/// licence: an unwritable directory, a lock nobody releases, a file the process
/// may not open. Where the cache is a convenience — saving a token an online
/// validation already granted — this is swallowed and reported once. Where the
/// cache is the record — an offline usage event that exists nowhere else — it
/// reaches the caller, because "tracked locally" about an event that was not
/// written is the one answer that loses money.
/// </summary>
public sealed class CacheUnavailableException : SawabonaException
{
    public CacheUnavailableException(string message) : base(message) { }
}

/// <summary>
/// A cache write was abandoned because the licence was denied while it was in
/// flight.
///
/// <para>Not a failure of the validation that produced it — that one may well
/// have succeeded before the denial arrived. It says only that what it produced
/// must not reach the disk, because an authoritative denial landed in between
/// and the entry would otherwise be served after it.</para>
/// </summary>
public sealed class CacheInvalidatedException : SawabonaException
{
    public CacheInvalidatedException(string message) : base(message) { }
}

/// <summary>
/// The engine speaks a version of the proof exchange this client does not
/// implement.
///
/// <para>It is NOT a licence refusal: the licence may be perfectly good, and
/// treating it as one would invalidate a cache that is still correct. It is
/// also not transient, which is what it used to be — the mismatch raised a
/// plain <see cref="SawabonaException"/>, so <c>Validate()</c> retried it,
/// replaced the message with "license validation failed after N attempts", and
/// then SERVED THE CACHE. A client too old to speak the protocol went on
/// working, and the one action an operator could take was in a string that had
/// been thrown away.</para>
/// </summary>
public sealed class UpgradeRequiredException : SawabonaException
{
    /// <summary>What the engine advertised.</summary>
    public int ServerVersion { get; }

    /// <summary>What this build implements.</summary>
    public int ClientVersion { get; }

    public UpgradeRequiredException(string message, int serverVersion, int clientVersion)
        : base(message)
    {
        ServerVersion = serverVersion;
        ClientVersion = clientVersion;
    }
}

/// <summary>
/// The plan's usage allowance for the current billing period is used up
/// (HTTP 429, <c>reason: "quota_exhausted"</c>).
/// </summary>
/// <remarks>
/// Thrown by <see cref="Client.TrackUsage"/>. Nothing was counted, and the event
/// is NOT buffered: sent again in this period it is refused again, and sent
/// after <see cref="ResetsAt"/> it would be charged to a period it was never
/// part of. A 429 without a reason is the engine's request throttle, which is
/// temporary; that one is not this exception.
/// </remarks>
public sealed class UsageQuotaExhaustedException : SawabonaException
{
    /// <summary>Always 429.</summary>
    public int StatusCode => 429;
    /// <summary>The engine's stable code: <c>quota_exhausted</c>.</summary>
    public string Reason { get; }
    /// <summary>Start of the next billing period; null when the engine sent none this client could read.</summary>
    public DateTimeOffset? ResetsAt { get; }

    public UsageQuotaExhaustedException(string message, string reason, DateTimeOffset? resetsAt)
        : base(message)
    {
        Reason = reason;
        ResetsAt = resetsAt;
    }
}
