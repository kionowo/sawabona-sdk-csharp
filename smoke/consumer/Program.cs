// A consumer of the packed Sawabona.Sdk, built the way a customer builds one:
// a PackageReference to the .nupkg, no RuntimeIdentifier, nothing on
// LD_LIBRARY_PATH / DYLD_LIBRARY_PATH / PATH. If the kernel is reachable here,
// .NET found it in the package's runtimes/<rid>/native/ through deps.json,
// with the SDK's plain [DllImport("sawabona_proof_ffi")].
//
// The proof entry points are internal (the public surface computes a proof only
// inside Validate(), against an engine), so this reaches them by reflection.
// The P/Invoke that runs is the shipped assembly's own declaration, resolved
// by the runtime's own probing: what Validate() would do.
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Sawabona;

int failures = 0;
void Check(bool ok, string what)
{
    Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
    if (!ok) failures++;
}

Console.WriteLine($"runtime {RuntimeInformation.RuntimeIdentifier}, {RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSDescription}");

Assembly sdk = typeof(Client).Assembly;
Console.WriteLine($"Sawabona.dll {sdk.GetName().Version} from {sdk.Location}");

// 1. The ABI generation the package's kernel reports: 2 for sawabona-proof-ffi 0.1.x.
var native = sdk.GetType("Sawabona.Native", throwOnError: true)!;
var abi = (uint)native.GetMethod("sawabona_abi_version", BindingFlags.NonPublic | BindingFlags.Static)!
    .Invoke(null, null)!;
Check(abi == 2, $"kernel loaded, sawabona_abi_version() = {abi}");

// 2. The kernel's golden vector, the one every SDK and the release smoke test pin.
var proof = sdk.GetType("Sawabona.Proof", throwOnError: true)!;
var compute = proof.GetMethod("Compute", BindingFlags.NonPublic | BindingFlags.Static)!;
object result = compute.Invoke(null, new object[]
{
    "SAW-KAT-FIXED-KEY", "kat-device-hash", "chal_kat0000000001", 7654321UL,
    "[{\"op_type\":\"rotate\",\"params\":{\"angle\":180}}]", 1, true,
})!;
var (p, gpv) = ((string, string?))result;
string hex = gpv is null ? "" : Convert.ToHexString(Convert.FromBase64String(gpv)).ToLowerInvariant();
Check(p.Length > 0, "proof computed");
Check(hex == "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e",
      "GPV matches the golden KAT vector");

// 3. Where the library came from: the app's own runtimes/<rid>/native/.
string? loaded = null;
try
{
    foreach (ProcessModule m in Process.GetCurrentProcess().Modules)
        if (m.ModuleName.Contains("sawabona_proof_ffi", StringComparison.Ordinal)) { loaded = m.FileName; break; }
}
catch (Exception e) { Console.WriteLine($"  (module list unavailable: {e.GetType().Name})"); }
if (loaded is null)
{
    Console.WriteLine("  (the loaded module is not listed on this platform; path not checked)");
}
else
{
    // Compared by suffix, not by prefix: macOS reports /private/var for /var.
    Console.WriteLine($"  kernel loaded from {loaded}");
    string[] parts = loaded.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    int n = parts.Length;
    bool fromRuntimes = n >= 4 && parts[n - 4] == "runtimes" && parts[n - 2] == "native"
        && File.Exists(Path.Combine(AppContext.BaseDirectory, "runtimes", parts[n - 3], "native", parts[n - 1]));
    Check(fromRuntimes, "the kernel is the package's copy, runtimes/<rid>/native/ beside the app");
}

// 4. The public surface is there and behaves: a bad config is refused.
bool threw = false;
try { _ = new Client(new Config { ServerUrl = "", LicenseKey = "", ProductSlug = "" }); }
catch (SawabonaException) { threw = true; }
Check(threw, "Client refuses an empty config");

Console.WriteLine(failures == 0 ? "consumer smoke: all passed" : $"consumer smoke: {failures} failed");
return failures == 0 ? 0 : 1;
