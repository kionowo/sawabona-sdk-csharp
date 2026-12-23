using System.IO;
using System.Security.Cryptography;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using System.Threading;

namespace Sawabona;

// HMAC-sealed, one-file-per-license token cache. Mirrors the other SDKs:
// seal key = bytes of sha256_hex("cache:" + deviceHash); MAC = HMAC-SHA256 over
// the compact serialized inner object.
//
// Inter-process locking
// --------------------------
// Every read-modify-write on a cache entry (token save/replace, usage-delta
// bump, load, invalidate) serializes on an EXCLUSIVE lock held on a ".lock"
// file ADJACENT to the entry — never on the entry itself, because the entry is
// atomically replaced (File.Move overwrite), which would swap the locked handle
// out from under a waiting process. The lock uses a FileStream opened with
// FileShare.None, which yields true cross-process mutual exclusion on both Unix
// (advisory flock under the hood) and Windows. The lock file is created once
// and never deleted (unlinking lock files is itself racy).
// One buffered offline usage bucket as taken from the on-disk buffer: the
// accumulated Units plus the STABLE per-bucket IdempotencyKey. An event type
// holds a LIST of them; units under different keys never share a bucket. The key is minted
// once when the bucket is first created and preserved verbatim across
// accumulation, take-and-clear, a failed/lost replay + re-buffer, and a
// license-token refresh — so a delta whose server response was lost after commit
// dedupes (server scope UNIQUE(license_id, idempotency_key)) instead of
// double-billing on retry.
internal readonly record struct BufferedDelta(long Units, string IdempotencyKey);

internal sealed class Cache
{
    private static readonly JsonSerializerOptions Compact = new() { WriteIndented = false, TypeInfoResolver = new DefaultJsonTypeInfoResolver() };

    // Poll interval while blocking on a contended lock. Small enough to keep
    // hand-off latency low, large enough not to busy-spin a core.
    private static readonly TimeSpan LockPollInterval = TimeSpan.FromMilliseconds(5);

    // How long a contended lock is waited for before the attempt is abandoned.
    // Long enough that a slow but live holder is never cut off, short enough that
    // a holder which will never release does not stop the program.
    private static readonly TimeSpan LockAcquireTimeout = TimeSpan.FromSeconds(10);

    private readonly string _dir;
    private readonly string _licenseKey;
    private readonly byte[] _sealKey;
    private readonly int _graceHours;

    internal Cache(string cacheDir, string licenseKey, string deviceHash, int graceHours)
    {
        _dir = cacheDir;
        _licenseKey = licenseKey;
        _sealKey = Encoding.UTF8.GetBytes(Crypto.Sha256Hex("cache:" + deviceHash));
        _graceHours = graceHours;
    }

    private string Path() =>
        System.IO.Path.Combine(_dir, "license_" + Crypto.Sha256Hex(_licenseKey)[..16] + ".json");

    // Lock path is a sibling of the entry (…json → …lock). It is intentionally a
    // DIFFERENT file from the entry so the entry can be atomically replaced
    // without disturbing the held lock handle.
    private string LockPath() => System.IO.Path.ChangeExtension(Path(), ".lock");

    /// <summary>
    /// Where offline usage is buffered, SEPARATE from the cached token.
    ///
    /// It used to live inside the token entry, so a licence that had never
    /// validated had nowhere to put an event: BumpDelta read the entry, found
    /// none and returned, while TrackUsage went on reporting "offline — usage
    /// tracked locally". A usage event happens before anything has been
    /// validated, which is the normal order, so its home cannot be the
    /// validation's home. Same seal and the SAME lock as the entry.
    /// </summary>
    private string SpoolPath() => System.IO.Path.ChangeExtension(Path(), ".usage.json");

    /// <summary>
    /// Where the invalidation generation lives — its own file, beside the entry.
    ///
    /// <para><b>Why a generation and not just a delete.</b> A validation reads
    /// the cache, talks to the engine, and writes back. The engine's answer can
    /// be an authoritative denial arriving while ANOTHER thread or process is
    /// still inside that window, holding the lock over a save it began before
    /// the denial existed. Deleting the file then does nothing: the writer
    /// finishes afterwards and publishes the entitlement that was just
    /// refused.</para>
    ///
    /// <para>So a denial bumps a number here first. A writer captures that
    /// number when it STARTS, and its save is dropped under the lock if the
    /// number has moved since — and <see cref="Load"/> refuses any entry
    /// stamped with an older one, so even a write that somehow lands is never
    /// served.</para>
    ///
    /// <para>It is a separate file on purpose: <see cref="Invalidate"/> must be
    /// able to make the cache unusable even when it cannot take the entry lock,
    /// and it must not touch the token or the spool without owning it.</para>
    /// </summary>
    private string GenerationPath() => System.IO.Path.ChangeExtension(Path(), ".gen.json");

    /// <summary>The lock that serialises a read-modify-write of the marker.</summary>
    ///
    /// <remarks>
    /// <b>Separate from the entry lock, and that is the point.</b> The whole
    /// reason the marker exists is that <see cref="Invalidate"/> must be able to
    /// act while somebody else holds the entry lock. Serialising the marker on
    /// that same lock would put the denial back behind the writer it is trying
    /// to outrun.
    /// </remarks>
    private string GenerationLockPath() => System.IO.Path.ChangeExtension(Path(), ".gen.lock");

    /// <summary>The value a marker that cannot be trusted reads as.</summary>
    ///
    /// <remarks>
    /// Not "no invalidation" and not a number: a marker we cannot verify is
    /// exactly what somebody would leave behind to resurrect a refused entry,
    /// so it refuses everything — <see cref="Load"/>, <see cref="Save(JsonObject, long)"/>
    /// and every spool write — until a valid one is durably written again.
    /// </remarks>
    internal const long UnreadableGeneration = long.MaxValue;

    /// <summary>
    /// What this PROCESS knows about one licence's cache, shared by every
    /// <see cref="Cache"/> object that names the same file.
    ///
    /// <para><b>Why it is not a field.</b> It used to be a bool on the instance.
    /// A process holding two clients for the same licence — a host that builds
    /// one per request, a library used twice — had two Cache objects and two
    /// bools, so one of them being told "revoked" left the other serving the
    /// entitlement the engine had just refused. The refusal belongs to the
    /// licence, not to whoever happens to be holding it.</para>
    ///
    /// <para>Two numbers rather than a flag, because a flag cannot say WHICH
    /// denial. <see cref="Local"/> counts the denials this process has issued;
    /// <see cref="Established"/> is the one a durable entry was last written
    /// for. The cache is refused exactly while they differ — so a denial that
    /// lands between a validation and its save leaves them apart, and the save
    /// cannot close the gap it was not answering.</para>
    /// </summary>
    private sealed class LicenceEpoch
    {
        private long _local;
        private long _established;

        /// <summary>
        /// Held while a denial is recorded and while a grant is published. A
        /// publication checks the epoch and writes the grant under it, so a
        /// denial either precedes the check — and the grant is refused — or
        /// waits for the publication to finish. Nothing slips in between.
        /// </summary>
        internal readonly object Gate = new();

        /// <summary>Denials this process has issued for this licence.</summary>
        internal long Local => Volatile.Read(ref _local);

        /// <summary>The denial a durable entry was last written for.</summary>
        internal long Established => Volatile.Read(ref _established);

        /// <summary>Refused exactly while a denial has not been answered.</summary>
        internal bool Refused => Local != Established;

        /// <summary>Record a denial. Returns the epoch it created.</summary>
        internal long Invalidate() => Interlocked.Increment(ref _local);

        /// <summary>
        /// Answer the denial <paramref name="capturedLocal"/>, and only that one.
        ///
        /// <para>A compare-and-set, not an assignment. A validation captures the
        /// epoch before it starts and establishes it after its entry is durably
        /// written; if a denial arrived in between, <see cref="Local"/> has moved
        /// past what was captured and this answers nothing — which is right,
        /// because the entry just written predates that denial.</para>
        /// </summary>
        internal bool TryEstablish(long capturedLocal)
        {
            long prior = Volatile.Read(ref _established);
            while (prior < capturedLocal)
            {
                long seen = Interlocked.CompareExchange(ref _established, capturedLocal, prior);
                if (seen == prior) break;
                prior = seen;
            }
            // Re-read AFTER the write: a denial that slipped in leaves the two
            // apart, and apart is refused.
            return !Refused;
        }
    }

    /// <summary>Every licence this process has an opinion about, by cache file.</summary>
    ///
    /// <remarks>
    /// Keyed by the canonical path of the entry, which already encodes the
    /// directory and the licence key's digest — so two Cache objects naming the
    /// same file share one opinion, and two licences never do. Never pruned: one
    /// small record per licence a process has touched, and forgetting one is
    /// forgetting a refusal.
    /// </remarks>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, LicenceEpoch>
        Epochs = new(StringComparer.Ordinal);

    private LicenceEpoch Epoch => Epochs.GetOrAdd(EpochKey(), _ => new LicenceEpoch());

    private string EpochKey()
    {
        try { return System.IO.Path.GetFullPath(Path()); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // A path that will not canonicalise is one nothing can read either;
            // key on what we were given so two Cache objects still agree.
            return Path();
        }
    }

    /// <summary>The denial count this process has reached for this licence.</summary>
    ///
    /// <remarks>
    /// A client reads this BEFORE an online validation and hands it back to
    /// <see cref="Save(JsonObject, long, long)"/>: it is how a save says which
    /// state of the world it was computed against.
    /// </remarks>
    internal long LocalEpoch => Epoch.Local;

    /// <summary>Whether this process has refused this licence and not yet re-established it.</summary>
    internal bool Invalidated => Epoch.Refused;

    /// <summary>
    /// Answer the denial <paramref name="capturedLocalEpoch"/> — the one a
    /// validation started under — now that its entry is durably on disk.
    /// </summary>
    internal bool TryEstablishEpoch(long capturedLocalEpoch) =>
        Epoch.TryEstablish(capturedLocalEpoch);

    /// <summary>
    /// Run <paramref name="publish"/> only if no denial of this licence has
    /// landed since the caller read <paramref name="startedAtLocalEpoch"/> and
    /// <paramref name="startedAtGeneration"/> — none by this process (the
    /// epoch) and none by another, as far as the marker on disk says (the
    /// generation). Returns what <paramref name="publish"/> returned, or false
    /// without calling it.
    ///
    /// <para><b>Why the cache decides this.</b> A client used to fence its grant
    /// with a counter of its own, moved by its own refusals. Two clients of the
    /// same licence in one process — a host that builds one per request, a
    /// library used twice — then had two counters: a denial on one left the
    /// other free to publish an entry it had read before the denial, and the
    /// refused entitlement was back in memory. The denial belongs to the
    /// licence, so the fence does too: this process's opinion of the licence
    /// lives here, shared by every client naming the same cache file, and the
    /// publication is atomic with <see cref="Invalidate"/> under its gate.</para>
    /// </summary>
    internal bool PublishIfCurrent(long startedAtLocalEpoch, long startedAtGeneration, Func<bool> publish)
    {
        lock (Epoch.Gate)
        {
            if (Epoch.Local != startedAtLocalEpoch) return false;
            long now = Generation();
            if (now == UnreadableGeneration || now != startedAtGeneration) return false;
            return publish();
        }
    }

    /// <summary>The invalidation generation on disk; 0 when there is none.</summary>
    ///
    /// <remarks>
    /// Read without the entry lock, deliberately. It is one small file replaced
    /// atomically, so a reader sees either the old number or the new one, and
    /// both are safe: the old one makes a writer publish (which the denial then
    /// bumps past, and <see cref="Load"/> refuses), the new one makes it stop.
    /// Anything unreadable or tampered reads as <see cref="UnreadableGeneration"/>.
    /// </remarks>
    internal long Generation()
    {
        try
        {
            if (!File.Exists(GenerationPath())) return 0;
            string raw = File.ReadAllText(GenerationPath());
            if (JsonNode.Parse(raw) is not JsonObject outer) return UnreadableGeneration;
            if (outer["data"]?.GetValue<string>() is not string data) return UnreadableGeneration;
            if (outer["mac"]?.GetValue<string>() is not string mac) return UnreadableGeneration;
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(Mac(data)), Encoding.UTF8.GetBytes(mac)))
                return UnreadableGeneration;
            if (JsonNode.Parse(data) is not JsonObject inner) return UnreadableGeneration;
            JsonNode? n = inner["generation"];
            if (n is null || n.GetValueKind() != JsonValueKind.Number) return UnreadableGeneration;
            if (!n.AsValue().TryGetValue(out long g)) return UnreadableGeneration;
            // A negative generation is not a generation. Treat it the way a
            // torn file is treated rather than letting it compare below zero.
            return g < 0 ? UnreadableGeneration : g;
        }
        catch (Exception e) when (
            e is IOException or UnauthorizedAccessException or JsonException
              or InvalidOperationException or FormatException)
        {
            return UnreadableGeneration;
        }
    }

    /// <summary>
    /// Raise the marker past what this call observed, under the generation
    /// lock. Returns the generation now on disk, or null when it could not be
    /// written.
    /// </summary>
    ///
    /// <remarks>
    /// <para><b>The read and the write are one operation.</b> Two denials
    /// arriving together used to read the same number and write the same
    /// successor, so the second undid nothing; worse, a slow one could write a
    /// value BELOW what a faster one had already put there, handing back a
    /// generation a stale entry passes. Under this lock the read that decides
    /// the next value happens after the previous writer released, and a value
    /// already at or above the intended one is left alone.</para>
    ///
    /// <para>The next value is <c>max(observed + 1, now in unix milliseconds)</c>.
    /// The counter alone is enough while the file is readable; the clock is what
    /// re-establishes a valid generation after an unreadable marker, where there
    /// is no previous number to add one to.</para>
    /// </remarks>
    private long? BumpGeneration()
    {
        using FileStream? handle = TryAcquireNamedLock(GenerationLockPath());
        if (handle is null) return null;

        long observed = Generation();
        long clock = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long next = observed == UnreadableGeneration ? clock : Math.Max(observed + 1, clock);
        // Never overwrite something already at least as invalidating.
        if (observed != UnreadableGeneration && observed >= next) return observed;

        var inner = new JsonObject { ["generation"] = next };
        string serialized = inner.ToJsonString(Compact);
        var outer = new JsonObject { ["data"] = serialized, ["mac"] = Mac(serialized) };
        string path = GenerationPath();
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(_dir);
            File.WriteAllText(tmp, outer.ToJsonString(Compact));
            RestrictPermissions(tmp);
            File.Move(tmp, path, overwrite: true); // atomic replace
            return next;
        }
        catch (Exception)
        {
            try { File.Delete(tmp); } catch (IOException) { /* best effort */ }
            return null;
        }
    }

    /// <summary>
    /// Whether this cache may be read or extended at all, before any file is
    /// opened.
    /// </summary>
    ///
    /// <remarks>
    /// Two terminal conditions, and neither is about the entry itself: this
    /// process has refused the licence (<see cref="LicenceEpoch.Refused"/>), or the
    /// marker on disk cannot be trusted. Both mean "refuse" rather than "read
    /// and decide", because reading and deciding is what an attacker who edits
    /// the marker is counting on.
    /// </remarks>
    private bool CacheIsRefused() => Epoch.Refused || Generation() == UnreadableGeneration;

    // An absent or tampered spool reads as empty, never as a reason to drop the
    // event: it is STARTED on the next write.
    // The buffered (not yet claimed) buckets.
    private JsonObject ReadSpoolLocked() =>
        ReadSpoolDocLocked()["usage_deltas"] as JsonObject ?? new JsonObject();

    // Buckets a replay has CLAIMED and the server has not yet acknowledged.
    // Absent in a file written before this section existed: absent reads as
    // empty, never as an error.
    private JsonObject ReadInFlightLocked() =>
        ReadSpoolDocLocked()["in_flight"] as JsonObject ?? new JsonObject();

    private JsonObject ReadSpoolDocLocked()
    {
        // A refused licence owes nobody its buffered usage, and a marker that
        // cannot be verified refuses everything.
        if (CacheIsRefused()) return new JsonObject();
        try
        {
            string raw = File.ReadAllText(SpoolPath());
            if (JsonNode.Parse(raw) is not JsonObject outer) return new JsonObject();
            if (outer["data"]?.GetValue<string>() is not string data) return new JsonObject();
            if (outer["mac"]?.GetValue<string>() is not string mac) return new JsonObject();
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(Mac(data)), Encoding.UTF8.GetBytes(mac)))
                return new JsonObject(); // tampered
            if (JsonNode.Parse(data) is not JsonObject inner) return new JsonObject();
            // The spool belongs to THIS generation and no other. Older is the
            // obvious case — usage buffered before the licence was refused is
            // owed to nobody. Newer matters just as much: the seal is derived
            // from this machine, so whoever runs it can write a spool stamped
            // far in the future, and "not older" would let that one survive
            // every denial there will ever be. Equal, or nothing.
            if (EntryGeneration(inner) != Generation()) return new JsonObject();
            return inner;
        }
        catch (Exception e) when (
            e is FileNotFoundException or DirectoryNotFoundException or IOException
              or JsonException or InvalidOperationException or UnauthorizedAccessException)
        {
            return new JsonObject();
        }
    }

    // Seal and atomically replace the spool, REPORTING whether it landed. Every
    // failure used to be silent while the caller was told the event was recorded.
    // The in-flight section belongs to the replay, not to the caller changing
    // the buffer — carry it over rather than dropping it.
    private bool WriteSpoolLocked(JsonObject deltas) =>
        WriteSpoolDocLocked(new JsonObject
        {
            ["usage_deltas"] = deltas.DeepClone(),
            ["in_flight"] = ReadInFlightLocked().DeepClone(),
        });

    private bool WriteSpoolDocLocked(JsonObject doc)
    {
        // Nothing is buffered for a licence this process has refused, and
        // nothing is written while the marker cannot be verified: the write
        // would carry a generation that is not a generation.
        if (CacheIsRefused()) return false;
        JsonObject stamped = doc.DeepClone().AsObject();
        stamped["generation"] = Generation();
        string serialized = stamped.ToJsonString(Compact);
        var outer = new JsonObject { ["data"] = serialized, ["mac"] = Mac(serialized) };
        string path = SpoolPath();
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            Directory.CreateDirectory(_dir);
            File.WriteAllText(tmp, outer.ToJsonString(Compact));
            RestrictPermissions(tmp);
            File.Move(tmp, path, overwrite: true); // atomic replace
            return true;
        }
        catch (Exception)
        {
            try { File.Delete(tmp); } catch (IOException) { /* best effort */ }
            return false;
        }
    }

    private string Mac(string serialized) => Crypto.HmacSha256Hex(_sealKey, serialized);

    // One stable idempotency key per buffered delta bucket. Hex-only ("N"), well
    // inside the server's 1..255 length bound.
    private static string GenKey() => Guid.NewGuid().ToString("N");

    // Fetch (or create + attach) a child JsonObject on `parent`.
    private static JsonObject EnsureObject(JsonObject parent, string name)
    {
        if (parent[name] is not JsonObject o)
        {
            o = new JsonObject();
            parent[name] = o;
        }
        return o;
    }

    // Acquire the exclusive inter-process entry lock, blocking until granted or
    // until the deadline. Dispose the returned handle (via `using`) to release
    // it; the lock FILE is never deleted. FileShare.None is what provides
    // cross-process exclusion — a second opener (this or another process) gets a
    // sharing violation until the holder disposes its handle.
    //
    // Two things this used to get wrong, both of which hang the caller forever.
    //
    // It looped with no deadline, so a holder that never releases — a crashed
    // process on a filesystem that keeps the handle, a stuck NFS mount — parked
    // the calling thread for the life of the program with nothing logged.
    //
    // And it retried EVERY IOException, not only the sharing violation it meant
    // to wait for. A read-only directory, a full disk and an exhausted file-
    // descriptor table are all IOException, and none of them stops being true
    // however long you wait: the loop spun on them at 200 polls a second.
    //
    // Now: only genuine contention waits, it waits a bounded time, and every
    // other error is raised straight away as CacheUnavailableException — which
    // callers turn into a cache miss or an explicit failure, each according to
    // what the cache means to them.
    private FileStream AcquireLock() => AcquireNamedLock(LockPath());

    /// <summary>Take one named lock file exclusively, within the deadline.</summary>
    ///
    /// <remarks>
    /// Named rather than fixed because there are two: the ENTRY lock, which
    /// guards the token and the spool, and the GENERATION lock, which guards the
    /// invalidation marker. They must not be the same one — a denial has to be
    /// able to raise the marker while another process holds the entry.
    /// </remarks>
    private FileStream AcquireNamedLock(string lockPath)
    {
        try
        {
            Directory.CreateDirectory(_dir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CacheUnavailableException(
                $"the licence cache directory {_dir} could not be created: {e.Message}");
        }

        DateTime deadline = DateTime.UtcNow + LockAcquireTimeout;
        while (true)
        {
            try
            {
                var fs = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                RestrictPermissions(lockPath);
                return fs;
            }
            catch (IOException e) when (IsSharingViolation(e))
            {
                if (DateTime.UtcNow >= deadline)
                    throw new CacheUnavailableException(
                        $"the licence cache lock {lockPath} was held by another process for more than " +
                        $"{LockAcquireTimeout.TotalSeconds:0.#}s");
                Thread.Sleep(LockPollInterval);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Not contention: waiting cannot make it true.
                throw new CacheUnavailableException(
                    $"the licence cache lock {lockPath} could not be opened: {e.Message}");
            }
        }
    }

    // A sharing violation is Win32 32/33 on Windows and EAGAIN/EACCES-flavoured
    // on Unix; .NET surfaces both as IOException with an HResult carrying the
    // platform errno. Everything that is NOT one is a condition to report, so an
    // HResult this does not recognise is deliberately treated as "not contention"
    // — reporting a wait as an error is recoverable, waiting forever is not.
    private static bool IsSharingViolation(IOException e)
    {
        int code = e.HResult & 0xFFFF;
        if (OperatingSystem.IsWindows())
            return code is 32 or 33; // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
        return code is 11 or 13 or 35; // EAGAIN / EACCES / EWOULDBLOCK
    }

    // Acquire the lock, or null when the cache cannot be reached at all. For the
    // paths where an unreachable cache is simply a miss.
    private FileStream? TryAcquireLock() => TryAcquireNamedLock(LockPath());

    private FileStream? TryAcquireNamedLock(string lockPath)
    {
        try { return AcquireNamedLock(lockPath); }
        catch (CacheUnavailableException) { return null; }
    }

    // Read + unseal the entry WITHOUT the staleness check. Caller holds the lock.
    // Returns the inner object, or null if missing / unreadable / tampered.
    private JsonObject? ReadInnerLocked()
    {
        try
        {
            string raw = File.ReadAllText(Path());
            if (JsonNode.Parse(raw) is not JsonObject outer) return null;
            if (outer["data"]?.GetValue<string>() is not string data) return null;
            if (outer["mac"]?.GetValue<string>() is not string mac) return null;
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(Mac(data)), Encoding.UTF8.GetBytes(mac))) return null; // tampered
            if (JsonNode.Parse(data) is not JsonObject inner) return null;
            NormalizeUsage(inner); // an entry written by an earlier version reads as buckets
            return inner;
        }
        catch (Exception e) when (
            e is FileNotFoundException or DirectoryNotFoundException or IOException
              or JsonException or InvalidOperationException
              or FormatException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal JsonObject? Load()
    {
        // Any unreadable or corrupt cache file is a MISS (mirrors C/Go): a
        // missing file or directory, malformed JSON, an unexpected node shape, a
        // permission error, or a lock that cannot be taken must not reach the
        // caller — the online path simply re-fetches. `cached_at` was read with
        // GetValue<double>, which THROWS when an edited file carries a string
        // there: a malformed entry crashed the host instead of being ignored.
        // Before a file is opened: this process has refused the licence, or the
        // marker cannot be trusted. Either is terminal until a valid generation
        // is durably written again.
        if (CacheIsRefused()) return null;

        using FileStream? lockHandle = TryAcquireLock();
        if (lockHandle is null) return null;
        try
        {
            JsonObject? inner = ReadInnerLocked();
            if (inner is null) return null;
            // The entry belongs to THIS generation and no other.
            //
            // Older is the case this protocol was built for: the entitlement
            // that was refused, written by a save which had already begun.
            //
            // Newer is the one "not older" left open, and it is worse. The seal
            // is derived from this machine — the module header says so — and
            // whoever runs the machine can therefore write an entry stamped
            // `long.MaxValue - 1`. Under a `<` comparison that entry outlives
            // every denial that will ever be issued. Under equality it is
            // refused the moment the marker does not say the same number, which
            // is immediately, because only a save under the lock puts the
            // marker's own value there.
            if (EntryGeneration(inner) != Generation()) return null;
            double cachedAt = CachedAtSeconds(inner);
            double ageH = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() - cachedAt) / 3600.0;
            if (ageH > _graceHours) return null; // stale
            return inner;
        }
        catch (Exception e) when (
            e is IOException or UnauthorizedAccessException or JsonException
              or InvalidOperationException or FormatException or OverflowException)
        {
            return null;
        }
    }

    // `cached_at` as seconds, or 0 (i.e. "as old as possible") for anything that
    // is not a number. Absent, a string, a boolean: all read as stale rather than
    /// <summary>The generation an entry or spool document was written at.</summary>
    ///
    /// <remarks>
    /// Absent reads as 0, which is also what <see cref="Generation"/> answers
    /// when no invalidation has ever happened — so an entry written before this
    /// protocol existed still loads on a cache nobody has invalidated, and stops
    /// loading the moment somebody does. A stamp that is present but is not a
    /// number reads as 0 too: the entry is then judged by the marker alone,
    /// which is the direction that refuses.
    /// </remarks>
    private static long EntryGeneration(JsonObject inner)
    {
        JsonNode? n = inner["generation"];
        if (n is null || n.GetValueKind() != JsonValueKind.Number) return 0;
        return n.AsValue().TryGetValue(out long g) ? g : 0;
    }

    // as an exception.
    private static double CachedAtSeconds(JsonObject inner)
    {
        JsonNode? node = inner["cached_at"];
        if (node is null || node.GetValueKind() != JsonValueKind.Number) return 0;
        return node.AsValue().TryGetValue(out double v) ? v : 0;
    }

    // Persist a freshly-minted server token. This is a read-modify-write: prior
    // buffered offline usage buckets are re-read under the SAME lock and merged
    // in, so a token refresh (whose inner carries an empty usage_deltas) does not
    // silently ERASE deltas that BumpDelta accumulated while offline. Every
    // bucket keeps its key verbatim; only buckets with the SAME key are summed.
    internal void Save(JsonObject inner) => Save(inner, Generation(), LocalEpoch);

    /// <summary>Persist a token, unless the licence was denied since the caller began.</summary>
    ///
    /// <param name="startedAtGeneration">
    /// The generation read BEFORE the work that produced <paramref name="inner"/>
    /// — for a validation, before the challenge. Under the lock, a generation
    /// that has moved since means an authoritative denial landed while this
    /// save was in flight, and publishing now would put the refused
    /// entitlement back on disk.
    /// </param>
    /// <exception cref="CacheInvalidatedException">
    /// when the licence was denied meanwhile. Nothing is written.
    /// </exception>
    /// <param name="startedAtLocalEpoch">
    /// The value of <see cref="LocalEpoch"/> read before the same work. The
    /// generation on disk answers "did another process deny this?"; this answers
    /// "did WE?" — and the two are not the same question, because a denial whose
    /// marker could not be written moves only this one.
    /// </param>
    internal void Save(JsonObject inner, long startedAtGeneration, long startedAtLocalEpoch)
    {
        if (LocalEpoch != startedAtLocalEpoch)
            throw new CacheInvalidatedException(
                "this process denied the licence while the token was being fetched; " +
                "the cache was not written");

        long before = Generation();
        if (before == UnreadableGeneration)
            throw new CacheInvalidatedException(
                $"the licence cache invalidation marker {GenerationPath()} cannot be read or " +
                "verified; nothing is written until a valid one is re-established");

        using var _ = AcquireLock();
        long now = Generation();
        if (now == UnreadableGeneration)
            throw new CacheInvalidatedException(
                $"the licence cache invalidation marker {GenerationPath()} became unreadable " +
                "while this token was being fetched; the cache was not written");
        if (now != startedAtGeneration)
            throw new CacheInvalidatedException(
                "the licence was invalidated while this token was being fetched; " +
                "the cache was not written");
        JsonObject? existing = ReadInnerLocked();
        NormalizeUsage(inner);
        if (existing?["usage_deltas"] is JsonObject prior && prior.Count > 0)
            inner["usage_deltas"] = MergeBuckets(prior, (JsonObject)inner["usage_deltas"]!);
        // Re-read under the lock: a denial issued in this process between the
        // two checks moves the local epoch without necessarily touching the
        // marker, and it must still stop this write.
        if (LocalEpoch != startedAtLocalEpoch)
            throw new CacheInvalidatedException(
                "this process denied the licence while the token was being fetched; " +
                "the cache was not written");
        inner["generation"] = now;
        WriteInnerLocked(inner);
    }

    // Atomically seal + write the inner object. Caller holds the lock. A UNIQUE
    // temp file (never a fixed ".tmp", which two processes would collide on) is
    // written then atomically renamed over the target.
    private void WriteInnerLocked(JsonObject inner)
    {
        string serialized = inner.ToJsonString(Compact);
        var outer = new JsonObject { ["data"] = serialized, ["mac"] = Mac(serialized) };
        string tmp = Path() + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(tmp, outer.ToJsonString(Compact));
            RestrictPermissions(tmp);
            File.Move(tmp, Path(), overwrite: true); // atomic replace
        }
        catch (Exception e)
        {
            try { File.Delete(tmp); } catch (IOException) { /* best effort */ }
            // Named, so a caller can tell "the cache could not be written" from
            // "the licence is bad". The atomic replace is the step that fails on
            // a full disk or a directory that has become read-only, and it used
            // to surface as a raw IOException from the middle of a successful
            // validation.
            if (e is IOException or UnauthorizedAccessException)
                throw new CacheUnavailableException(
                    $"the licence cache entry {Path()} could not be written: {e.Message}");
            throw;
        }
    }

    // Owner-only (0600) permissions on Unix; no-op on platforms without POSIX modes.
    private static void RestrictPermissions(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            try { File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
            catch (IOException) { /* best effort */ }
            catch (UnauthorizedAccessException) { /* best effort */ }
        }
    }

    // Genuinely new usage with no caller-supplied key: its own bucket, under a
    // freshly minted key.
    internal bool BumpDelta(string eventType, long quantity) => BumpDelta(eventType, quantity, null);

    // Buffer one offline usage delta atomically. The read (raw, no staleness
    // check — a stale-but-present entry still buffers) and the write both happen
    // under a SINGLE lock acquisition, so concurrent processes each merge into
    // the freshest on-disk state and no delta is lost or duplicated.
    //
    // `idempotencyKey` carries the stable key when RE-buffering a delta that was
    // already taken (a failed/lost replay) or a lost-response live event, so the
    // retried POST reuses the SAME key and the server dedupes it. Units join only
    // a bucket carrying that same key; any other key is its own bucket, because
    // folding them together is how a committed key's units got re-sent under
    // another key (dropped or double-billed). When null a key is minted.
    // Buffer one offline usage delta and REPORT whether it landed on disk. It
    // returned nothing before, and every failure was silent: no cached token, a
    // full buffer, an unwritable directory. The caller was told the event was
    // recorded and went on.
    internal bool BumpDelta(string eventType, long quantity, string? idempotencyKey)
    {
        try
        {
            return BumpDeltaCore(eventType, quantity, idempotencyKey);
        }
        catch (Exception)
        {
            // Reported, not thrown past the caller: an event that could not be
            // recorded is an answer, not a crash. The caller decides.
            return false;
        }
    }

    private bool BumpDeltaCore(string eventType, long quantity, string? idempotencyKey)
    {
        using var _ = AcquireLock();
        JsonObject deltas = ReadSpoolLocked();
        int cap = MaxOfflineUsageEvents();
        if (deltas[eventType] is not JsonArray list)
        {
            if (deltas.Count >= cap) return false; // bound distinct event types
            list = new JsonArray();
            deltas[eventType] = list;
        }
        JsonObject? same = null;
        if (idempotencyKey is not null)
            foreach (JsonNode? n in list)
                if (n is JsonObject b && StringOrNull(b["idempotency_key"]) == idempotencyKey) { same = b; break; }
        if (same is not null)
            same["units"] = UnitsOf(same["units"]) + quantity; // the same logical event, re-buffered
        else if (list.Count >= cap)
            return false; // bound one event type's bucket list too
        else
            list.Add(Bucket(quantity, idempotencyKey ?? GenKey()));
        return WriteSpoolLocked(deltas);
    }

    // Atomically READ AND CLEAR the buffered offline usage buckets under the SAME
    // per-entry lock as the other RMW ops (Save/BumpDelta/Load/Invalidate). The
    // read (raw, no staleness check — a stale-but-present entry still holds real
    // buffered usage) and the clearing write happen under a SINGLE lock
    // acquisition, so a replay cannot double-send: whatever this returns is
    // simultaneously removed from the on-disk buffer. Every bucket is returned,
    // so each replays under its own key. Empty when there is no entry or nothing
    // buffered.
    /// <summary>
    /// Move every buffered bucket into the in-flight section and return it,
    /// with anything a previous run left in flight.
    ///
    /// The move is on disk BEFORE anything is returned, so the units are never
    /// held only in memory. <see cref="TakeUsageDeltas"/> emptied the spool and
    /// handed the only copy to the caller: a process that died there — or after
    /// a POST the server committed but whose response was lost — lost usage the
    /// customer had really consumed, silently and unrecoverably.
    /// </summary>
    internal IReadOnlyDictionary<string, IReadOnlyList<BufferedDelta>> ClaimUsageDeltas()
    {
        // An unreachable cache has nothing to replay. Nothing is lost by saying
        // so: the buckets stay on disk for the next attempt.
        using FileStream? lockHandle = TryAcquireLock();
        if (lockHandle is null) return EmptyDeltas;
        JsonObject doc = ReadSpoolDocLocked();
        var buffered = doc["usage_deltas"] as JsonObject ?? new JsonObject();
        var inFlight = doc["in_flight"] as JsonObject ?? new JsonObject();

        // An entry written before the spool existed still carries its deltas
        // inside it. Claim those too, or an upgrade strands them.
        JsonObject? inner = ReadInnerLocked();
        var legacy = inner?["usage_deltas"] as JsonObject;
        if (legacy is not null && legacy.Count > 0)
            foreach (var kv in legacy.ToList())
            {
                if (kv.Value is not JsonArray list) continue;
                if (buffered[kv.Key] is not JsonArray into)
                {
                    into = new JsonArray();
                    buffered[kv.Key] = into;
                }
                foreach (JsonNode? n in list) if (n is not null) into.Add(n.DeepClone());
            }

        if (buffered.Count == 0 && inFlight.Count == 0) return EmptyDeltas;

        foreach (var kv in buffered.ToList())
        {
            if (kv.Value is not JsonArray list) continue;
            if (inFlight[kv.Key] is not JsonArray into)
            {
                into = new JsonArray();
                inFlight[kv.Key] = into;
            }
            foreach (JsonNode? n in list) if (n is not null) into.Add(n.DeepClone());
        }
        // Not claimed until it is written: replaying what is still buffered on
        // disk would send it twice.
        if (!WriteSpoolDocLocked(new JsonObject
            {
                ["usage_deltas"] = new JsonObject(),
                ["in_flight"] = inFlight.DeepClone(),
            })) return EmptyDeltas;
        if (legacy is not null && legacy.Count > 0 && inner is not null)
        {
            inner["usage_deltas"] = new JsonObject();
            WriteInnerLocked(inner);
        }

        var taken = new Dictionary<string, IReadOnlyList<BufferedDelta>>();
        foreach (var kv in inFlight)
        {
            var list = new List<BufferedDelta>();
            if (kv.Value is JsonArray arr)
                foreach (JsonNode? n in arr)
                    if (n is JsonObject b && StringOrNull(b["idempotency_key"]) is string k)
                        list.Add(new BufferedDelta(UnitsOf(b["units"]), k));
            taken[kv.Key] = list;
        }
        return taken.Count == 0 ? EmptyDeltas : taken;
    }

    /// <summary>Drop one in-flight bucket: the server has taken it.</summary>
    internal void AcknowledgeDelta(string eventType, string key) =>
        RewriteInFlight(eventType, key, null);

    /// <summary>
    /// Put one in-flight bucket back in the buffer, under its own key. A
    /// release that does not land is not a loss: the bucket stays in flight and
    /// the next claim returns it.
    /// </summary>
    internal void ReleaseDelta(string eventType, long units, string key) =>
        RewriteInFlight(eventType, key, units);

    private void RewriteInFlight(string eventType, string key, long? release)
    {
        // Best effort by construction: the bucket is already on disk, in the
        // in-flight section, so a rewrite that cannot happen leaves it there for
        // the next claim rather than losing it.
        using FileStream? lockHandle = TryAcquireLock();
        if (lockHandle is null) return;
        JsonObject doc = ReadSpoolDocLocked();
        var buffered = doc["usage_deltas"] as JsonObject ?? new JsonObject();
        var inFlight = doc["in_flight"] as JsonObject ?? new JsonObject();

        var kept = new JsonArray();
        if (inFlight[eventType] is JsonArray held)
            foreach (JsonNode? n in held)
                if (n is JsonObject b && StringOrNull(b["idempotency_key"]) != key)
                    kept.Add(b.DeepClone());
        if (kept.Count > 0) inFlight[eventType] = kept; else inFlight.Remove(eventType);

        if (release is long units)
        {
            // Merge only into a bucket carrying the SAME key; a different key
            // is never merged, so replay stays strictly per-key.
            var list = buffered[eventType] as JsonArray ?? new JsonArray();
            JsonObject? same = null;
            foreach (JsonNode? n in list)
                if (n is JsonObject b && StringOrNull(b["idempotency_key"]) == key) same = b;
            // SET, never add: two processes can release the same in-flight
            // bucket, and adding doubled its units on every such pass.
            if (same is not null) same["units"] = units;
            else list.Add(new JsonObject { ["units"] = units, ["idempotency_key"] = key });
            buffered[eventType] = list;
        }

        WriteSpoolDocLocked(new JsonObject
        {
            ["usage_deltas"] = buffered.DeepClone(),
            ["in_flight"] = inFlight.DeepClone(),
        });
    }

    internal IReadOnlyDictionary<string, IReadOnlyList<BufferedDelta>> TakeUsageDeltas()
    {
        using FileStream? lockHandle = TryAcquireLock();
        if (lockHandle is null) return EmptyDeltas;
        var taken = new Dictionary<string, IReadOnlyList<BufferedDelta>>();

        void Collect(JsonObject deltas)
        {
            foreach (var kv in deltas)
            {
                var buckets = new List<BufferedDelta>();
                if (kv.Value is JsonArray list)
                    foreach (JsonNode? n in list)
                        if (n is JsonObject b && StringOrNull(b["idempotency_key"]) is string k)
                            buckets.Add(new BufferedDelta(UnitsOf(b["units"]), k));
                taken[kv.Key] = taken.TryGetValue(kv.Key, out var had)
                    ? new List<BufferedDelta>(had).Concat(buckets).ToList()
                    : buckets;
            }
        }

        JsonObject spooled = ReadSpoolLocked();
        if (spooled.Count > 0)
        {
            // Claim nothing that could not be cleared: returning these while
            // they stay on disk would replay them twice.
            if (!WriteSpoolLocked(new JsonObject())) return EmptyDeltas;
            Collect(spooled);
        }

        // An entry written before the spool existed still carries its deltas
        // inside it. Drain those too, or an upgrade strands whatever was
        // buffered at the moment it happened.
        JsonObject? inner = ReadInnerLocked();
        if (inner?["usage_deltas"] is JsonObject legacy && legacy.Count > 0)
        {
            Collect(legacy);
            inner["usage_deltas"] = new JsonObject();
            WriteInnerLocked(inner);
        }
        return taken.Count == 0 ? EmptyDeltas : taken;
    }

    private static readonly IReadOnlyDictionary<string, IReadOnlyList<BufferedDelta>> EmptyDeltas =
        new Dictionary<string, IReadOnlyList<BufferedDelta>>();

    /// <summary>
    /// Everything currently buffered, in the shape a loaded entry has.
    ///
    /// Returns <c>{"usage_deltas": {...}}</c> merging the spool with anything an
    /// older version left inside the entry, so a reader written against a loaded
    /// entry — <see cref="BufferedUnits"/>, or a test counting keys — works on it
    /// unchanged. That is the point: the buffer moved, and the readers should not
    /// each have to learn where.
    /// </summary>
    internal JsonObject AllBufferedDeltas()
    {
        var merged = new JsonObject();
        void Absorb(JsonObject? deltas)
        {
            if (deltas is null) return;
            foreach (var kv in deltas)
            {
                if (kv.Value is not JsonArray list) continue;
                if (merged[kv.Key] is not JsonArray into)
                {
                    into = new JsonArray();
                    merged[kv.Key] = into;
                }
                foreach (JsonNode? n in list)
                    if (n is not null) into.Add(n.DeepClone());
            }
        }

        // Deliberately NOT tolerant: this feeds a quota, and a count that
        // silently loses the buffered units fails OPEN. An unreachable cache
        // raises, and the quota check turns that into a refusal.
        using (var _ = AcquireLock())
        {
            Absorb(ReadSpoolLocked());
            // In flight counts: units the customer used and the server has not
            // yet acknowledged. A quota that stops seeing them during a replay
            // FAILS OPEN.
            Absorb(ReadInFlightLocked());
            Absorb(ReadInnerLocked()?["usage_deltas"] as JsonObject);
        }
        return new JsonObject { ["usage_deltas"] = merged };
    }

    /// <summary>
    /// Buffered units for an event, WHEREVER they are.
    ///
    /// The spool holds what is buffered now; an entry written before the spool
    /// existed may still carry some until the next take drains it. A quota that
    /// counted only one of the two would let usage through — which is precisely
    /// what moving the buffer out of the entry caused until this was added.
    /// </summary>
    internal long BufferedUnitsAll(JsonObject? inner, string eventType) =>
        BufferedUnitsAll(inner, new[] { eventType });

    // The units buffered under every one of <paramref name="eventTypes"/>, in
    // both files and both sections, read under one lock.
    internal long BufferedUnitsAll(JsonObject? inner, IReadOnlyList<string> eventTypes)
    {
        long total = 0;
        foreach (string eventType in eventTypes) total += BufferedUnits(inner, eventType);
        using var _ = AcquireLock();
        // Both sections: buffered, and claimed-but-not-yet-acknowledged.
        // Counting only one would let a replay open the quota.
        foreach (JsonObject section in new[] { ReadSpoolLocked(), ReadInFlightLocked() })
            foreach (string eventType in eventTypes)
                if (section[eventType] is JsonArray list)
                    foreach (JsonNode? n in list)
                        if (n is JsonObject b) total += UnitsOf(b["units"]);
        return total;
    }

    // Buffered units for `eventType` in a loaded entry, across every bucket.
    internal static long BufferedUnits(JsonObject? inner, string eventType)
    {
        long total = 0;
        if ((inner?["usage_deltas"] as JsonObject)?[eventType] is JsonArray list)
            foreach (JsonNode? n in list)
                if (n is JsonObject b) total += UnitsOf(b["units"]);
        return total;
    }

    // Bring `usage_deltas` to the bucket-list shape, in place:
    // {event_type: [{units, idempotency_key}, ...]}. Entries written by earlier
    // versions held ONE quantity per event type, with its key in a parallel
    // `usage_delta_keys` map. Each becomes a one-bucket list carrying that key; a
    // quantity that had no key gets a fresh one, as the old replay did. The
    // parallel map is dropped.
    internal static void NormalizeUsage(JsonObject inner)
    {
        JsonObject? legacyKeys = inner["usage_delta_keys"] as JsonObject;
        inner.Remove("usage_delta_keys");
        var normalized = new JsonObject();
        if (inner["usage_deltas"] is JsonObject deltas)
        {
            foreach (var kv in deltas)
            {
                var list = new JsonArray();
                if (kv.Value is JsonArray old)
                {
                    foreach (JsonNode? n in old)
                        if (n is JsonObject b && StringOrNull(b["idempotency_key"]) is { Length: > 0 } k)
                            list.Add(Bucket(UnitsOf(b["units"]), k));
                }
                else if (kv.Value is JsonValue && UnitsOf(kv.Value) is long units && units != 0)
                {
                    string? lk = StringOrNull(legacyKeys?[kv.Key]);
                    list.Add(Bucket(units, string.IsNullOrEmpty(lk) ? GenKey() : lk));
                }
                if (list.Count > 0) normalized[kv.Key] = list;
            }
        }
        inner["usage_deltas"] = normalized;
    }

    // `prior` plus `incoming`: same key sums, a different key is its own bucket.
    private static JsonObject MergeBuckets(JsonObject prior, JsonObject incoming)
    {
        var merged = (JsonObject)prior.DeepClone();
        foreach (var kv in incoming)
        {
            if (merged[kv.Key] is not JsonArray target)
            {
                target = new JsonArray();
                merged[kv.Key] = target;
            }
            if (kv.Value is not JsonArray buckets) continue;
            foreach (JsonNode? n in buckets)
            {
                if (n is not JsonObject b) continue;
                string? key = StringOrNull(b["idempotency_key"]);
                JsonObject? same = null;
                foreach (JsonNode? t in target)
                    if (t is JsonObject tb && StringOrNull(tb["idempotency_key"]) == key) { same = tb; break; }
                if (same is not null) same["units"] = UnitsOf(same["units"]) + UnitsOf(b["units"]);
                else target.Add(b.DeepClone());
            }
        }
        return merged;
    }

    private static JsonObject Bucket(long units, string key) =>
        new() { ["units"] = units, ["idempotency_key"] = key };

    private static long UnitsOf(JsonNode? n)
    {
        if (n is not JsonValue v) return 0;
        if (v.TryGetValue(out long l)) return l;
        if (v.TryGetValue(out double d)) return (long)d;
        return 0;
    }

    private static string? StringOrNull(JsonNode? n) =>
        n is JsonValue v && v.TryGetValue(out string? s) ? s : null;

    // Named default; env-overridable (SAWABONA_OFFLINE_USAGE_MAX_EVENTS), as in
    // the Python and TypeScript SDKs. Bounds both distinct event types and the
    // buckets one event type may hold.
    internal const int DefaultOfflineUsageMaxEvents = 256;

    internal static int MaxOfflineUsageEvents() =>
        int.TryParse(Environment.GetEnvironmentVariable("SAWABONA_OFFLINE_USAGE_MAX_EVENTS"), out int v) && v > 0
            ? v
            : DefaultOfflineUsageMaxEvents;

    /// <summary>Make this licence's cache unusable. Returns why cleanup did not
    /// finish, or null when it did.</summary>
    ///
    /// <remarks>
    /// <para><b>Two steps, and the order is the point.</b> First the generation
    /// is raised: that is what makes every entry and every buffered event on
    /// disk unusable, and what makes a save already in flight refuse to publish
    /// when it reaches the lock. It writes its own file, so it happens whether
    /// or not anyone else holds the entry lock.</para>
    ///
    /// <para>Only then are the token and the spool deleted, and ONLY while this
    /// call owns the lock. It used to delete them regardless: a writer holding
    /// the lock over a save that began before the denial finished afterwards
    /// and put the refused entitlement straight back. Deleting a file another
    /// process is replacing removes nothing — it loses a race it did not know
    /// it was in.</para>
    ///
    /// <para>Cleanup that does not finish is reported, not thrown: the licence
    /// is already refused by the generation, so leaving bytes on disk is untidy
    /// rather than dangerous — and the caller is in the middle of raising an
    /// authoritative denial that must not be replaced by a disk error.</para>
    /// </remarks>
    internal string? Invalidate()
    {
        // FIRST, and it cannot fail: this process will not serve or extend this
        // licence again. Everything below is about telling OTHER processes, and
        // every step of it can fail — an unwritable directory, a full disk, a
        // lock nobody releases. A denial that depended on any of them would be
        // a denial with conditions.
        // FIRST, and it cannot fail: this process will not serve or extend this
        // licence again until a validation answers THIS denial. Everything below
        // is about telling OTHER processes, and every step of it can fail — an
        // unwritable directory, a full disk, a lock nobody releases. A denial
        // that depended on any of them would be a denial with conditions.
        //
        // Under the gate a publication holds: one that already checked the
        // epoch finishes before this moves it, and one that has not yet
        // checked will see it moved.
        lock (Epoch.Gate) Epoch.Invalidate();

        string? markerFailure = BumpGeneration() is null
            ? $"the licence cache invalidation marker {GenerationPath()} could not be written, " +
              "so another process may still serve a cached entitlement until it expires; this " +
              "one will not"
            : null;

        // Attempted whether or not the marker landed. A marker that could not be
        // written is the case where removing the bytes matters MOST: it is the
        // only thing left that another process would refuse on. It is still done
        // only under the entry lock — deleting a file somebody else is atomically
        // replacing removes nothing and loses a race it did not know it was in.
        using FileStream? lockHandle = TryAcquireLock();
        if (lockHandle is null)
            return markerFailure ??
                   $"the licence cache entry {Path()} is held by another process and was " +
                   "left on disk; it is already refused on load";

        string? failure = null;
        foreach (string path in new[] { Path(), SpoolPath() })
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                failure ??= $"the licence cache file {path} could not be removed ({e.Message}); " +
                            "it is already refused on load";
            }
        }
        // The marker is the more serious of the two, so it is reported first.
        // Either way the local epoch stays unanswered: nothing here establishes
        // it, and only a later validation can.
        return markerFailure ?? failure;
    }
}
