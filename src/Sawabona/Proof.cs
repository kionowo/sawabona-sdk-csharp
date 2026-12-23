using System.Runtime.InteropServices;

namespace Sawabona;

// P/Invoke bindings to the shared proof kernel's C ABI (libsawabona_proof_ffi).
// The proof is byte-identical to every other SDK because it is the same kernel
// code. The native library must be discoverable at runtime (app dir or
// LD_LIBRARY_PATH on Linux / PATH on Windows).
internal static class Native
{
    private const string Lib = "sawabona_proof_ffi";

    // The declaration must match sawabona-proof-ffi/include/sawabona_proof.h
    // exactly. P/Invoke checks nothing at load time: a stale declaration binds
    // and then pushes arguments into the wrong slots. When `targetSet` — number
    // 7 of 11 — was removed from the ABI, this signature passed `requireGpv`
    // (an int) where the callee expected `outProof` (a char **) and the callee
    // wrote a pointer to address 0 or 1.
    //
    // The `_v2` suffix is the ABI generation and is why this is now a missing
    // entry point rather than a crash: a stale name simply does not resolve.
    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int sawabona_compute_proof_v2(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string licenseKey,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string deviceHash,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string challengeId,
        ulong seed,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string opsJson,
        byte proofVersion,
        int requireGpv,
        out IntPtr outProof, out IntPtr outGpv, out IntPtr outErr);

    /// <summary>ABI generation of the linked library; a diagnostic, not the guard.</summary>
    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint sawabona_abi_version();

    [DllImport(Lib, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void sawabona_string_free(IntPtr s);
}

internal static class Proof
{
    internal const byte Version = 1;

    /// <summary>Whether this build can answer a challenge advertising <paramref name="version"/>.</summary>
    internal static bool SupportsVersion(int version) => version == Version;

    // No targetSet. The figure family is derived from the bootstrap secret
    // inside the kernel, on both sides — nothing announces it.
    //
    // proofVersion is the version the CHALLENGE advertised, forwarded to the
    // kernel the way the C and Python SDKs forward it. It was pinned to Version
    // here and the advertised value ignored entirely, so the day the engine
    // advertises a second version this client would answer in the first one and
    // read the engine's refusal as "this licence is invalid" — turning a
    // protocol upgrade into a revocation. Callers check SupportsVersion first
    // and never reach the kernel with a version it cannot compute.
    internal static (string Proof, string? Gpv) Compute(
        string licenseKey, string deviceHash, string challengeId, ulong seed,
        string opsJson, int proofVersion, bool requireGpv)
    {
        if (!SupportsVersion(proofVersion))
            throw new SawabonaException(
                $"unsupported proof protocol version {proofVersion}; upgrade the Sawabona SDK");
        int rc = Native.sawabona_compute_proof_v2(
            licenseKey, deviceHash, challengeId, seed, opsJson, (byte)proofVersion,
            requireGpv ? 1 : 0, out var p, out var g, out var e);

        string? proof = Take(p);
        string? gpv = Take(g);
        string? err = Take(e);

        if (rc != 0)
            throw new SawabonaException(err ?? $"proof computation failed ({rc})");
        return (proof!, gpv);
    }

    // Copy a kernel-owned C string into managed memory and free it; null-safe.
    private static string? Take(IntPtr p)
    {
        if (p == IntPtr.Zero) return null;
        string? s = Marshal.PtrToStringUTF8(p);
        Native.sawabona_string_free(p);
        return s;
    }
}
