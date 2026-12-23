using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Sawabona;

namespace Sawabona.Tests;

/// <summary>
/// A quota refusal (429, reason "quota_exhausted") retires a buffered event: it
/// can never be counted in its period, and after the reset it would be charged
/// to the wrong one. A 429 with no reason is the request throttle and keeps the
/// event under its key. No native kernel: TrackUsage never computes a proof.
/// </summary>
public static class QuotaRefusalTests
{
    static int _failures;
    const string ResetsAt = "2026-11-01T00:00:00Z";

    static void Check(bool ok, string what)
    {
        Console.WriteLine((ok ? "  ok: " : "  FAIL: ") + what);
        if (!ok) _failures++;
    }

    /// <summary>A usage endpoint with an allowance, a period reset and key dedup.</summary>
    sealed class Engine : IDisposable
    {
        public long Allowance, Used;
        public int ThrottleNext;
        public readonly HashSet<string> Seen = new();
        public readonly List<string> Received = new();
        public readonly string BaseUrl;
        readonly HttpListener _listener = new();
        readonly Task _pump;

        public Engine()
        {
            var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            BaseUrl = $"http://localhost:{port}/";
            _listener.Prefixes.Add(BaseUrl);
            _listener.Start();
            _pump = Task.Run(() =>
            {
                while (true)
                {
                    HttpListenerContext ctx;
                    try { ctx = _listener.GetContext(); } catch { break; }
                    string body;
                    using (var sr = new StreamReader(ctx.Request.InputStream)) body = sr.ReadToEnd();
                    var req = JsonNode.Parse(body)!.AsObject();
                    string key = req["idempotency_key"]!.GetValue<string>();
                    long units = req["units"]!.GetValue<long>();
                    int status = 200;
                    string resp = "{\"status\":\"ok\"}";
                    lock (this)
                    {
                        Received.Add(key);
                        if (ThrottleNext > 0)
                        {
                            ThrottleNext--;
                            status = 429;
                            resp = "{\"error\":\"rate_limited\",\"message\":\"slow down\",\"status\":429}";
                        }
                        else if (!Seen.Contains(key))
                        {
                            if (Used + units > Allowance)
                            {
                                status = 429;
                                resp = "{\"error\":\"rate_limited\",\"message\":\"quota\",\"status\":429," +
                                       "\"reason\":\"quota_exhausted\",\"resets_at\":\"" + ResetsAt + "\"}";
                            }
                            else { Seen.Add(key); Used += units; }
                        }
                    }
                    byte[] b = Encoding.UTF8.GetBytes(resp);
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = b.Length;
                    ctx.Response.OutputStream.Write(b, 0, b.Length);
                    ctx.Response.Close();
                }
            });
        }

        public void Dispose()
        {
            _listener.Stop();
            try { _pump.Wait(2000); } catch { }
            _listener.Close();
        }
    }

    const string Key = "QUOTA-LICENSE", Slug = "demoq";

    static (Client client, Cache cache, string dir) Setup(string url)
    {
        string dir = Path.Combine(Path.GetTempPath(), "sawabona-cs-quota-" + Guid.NewGuid().ToString("N"));
        string dh = Crypto.Sha256Hex($"{Slug}:{Environment.MachineName}");
        var cache = new Cache(dir, Key, dh, 72);
        cache.Save(new JsonObject
        {
            ["token"] = "seed.header.payload",
            ["features"] = new JsonArray(),
            ["expires_at"] = "",
            ["usage_deltas"] = new JsonObject(),
            ["cached_at"] = (double)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        });
        var client = new Client(new Config
        {
            ServerUrl = url, AllowInsecureHttp = true, LicenseKey = Key, ProductSlug = Slug, CacheDir = dir,
            AllowUnsignedFallback = true, RetryAttempts = 1, TimeoutSeconds = 5,
        });
        return (client, cache, dir);
    }

    // Every bucket left, buffered or in flight: claim them all, count, put them back.
    static int SpoolSize(Cache cache)
    {
        int n = 0;
        foreach (var kv in cache.ClaimUsageDeltas())
            foreach (var d in kv.Value) { n++; cache.ReleaseDelta(kv.Key, d.Units, d.IdempotencyKey); }
        return n;
    }

    public static int Run()
    {
        var expectedReset = DateTimeOffset.Parse(ResetsAt, System.Globalization.CultureInfo.InvariantCulture);

        Console.WriteLine("quota refusal retires buffered events; new ones pass after the reset:");
        using (var eng = new Engine())
        {
            var (client, cache, dir) = Setup(eng.BaseUrl);
            try
            {
                string[] buffered = { "k-1", "k-2", "k-3" };
                foreach (var k in buffered) Check(cache.BumpDelta("api_call", 1, k), $"buffered {k}");

                UsageQuotaExhaustedException? thrown = null;
                try { client.TrackUsage("api_call", 1); }
                catch (UsageQuotaExhaustedException e) { thrown = e; }
                Check(thrown is not null, "live event over the allowance throws UsageQuotaExhaustedException");
                Check(thrown?.Reason == "quota_exhausted" && thrown.ResetsAt == expectedReset,
                    "exception carries reason and resets_at");
                Check(SpoolSize(cache) == 0, "refused events left the buffer; the live one never entered it");

                var dropped = client.TakeDroppedUsage();
                Check(dropped.Count == 3 && dropped.Select(d => d.IdempotencyKey).OrderBy(x => x).SequenceEqual(buffered),
                    $"all three reported as dropped ({string.Join(",", dropped.Select(d => d.IdempotencyKey))})");
                Check(dropped.All(d => d.EventType == "api_call" && d.Units == 1 && d.Reason == "quota_exhausted"
                                       && d.ResetsAt == expectedReset),
                    "each dropped event carries event type, units, reason, resets_at");
                Check(client.TakeDroppedUsage().Count == 0, "each dropped event is handed over once");

                lock (eng) { eng.Used = 0; eng.Allowance = 10; eng.Received.Clear(); }
                var u = client.TrackUsage("api_call", 1);
                lock (eng)
                {
                    Check(!u.Offline && u.Status == "ok", "after the reset a new event is accepted");
                    Check(eng.Received.Count == 1 && !buffered.Contains(eng.Received[0]),
                        $"retired events are not resent ({string.Join(",", eng.Received)})");
                    Check(eng.Used == 1, "the engine counted exactly the new event");
                }
            }
            finally
            {
                client.Dispose();
                try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
            }
        }

        Console.WriteLine("a throttle without a reason keeps the event:");
        using (var eng = new Engine())
        {
            eng.Allowance = 10;
            eng.ThrottleNext = 1;
            var (client, cache, dir) = Setup(eng.BaseUrl);
            try
            {
                cache.BumpDelta("api_call", 1, "k-throttled");
                client.TrackUsage("live", 1); // replay throttled, live accepted
                Check(client.TakeDroppedUsage().Count == 0, "a throttle drops nothing");
                Check(SpoolSize(cache) == 1, "the throttled event stays buffered");
                client.TrackUsage("live", 1); // replay retried
                lock (eng)
                {
                    Check(eng.Received[0] == "k-throttled" && eng.Received[2] == "k-throttled",
                        $"the retry resends the same key ({string.Join(",", eng.Received)})");
                    Check(eng.Seen.Contains("k-throttled"), "the retried event is counted");
                }
                Check(SpoolSize(cache) == 0, "accepted event leaves the buffer");

                lock (eng) eng.ThrottleNext = 1;
                bool plain = false;
                try { client.TrackUsage("live", 1); }
                catch (UsageQuotaExhaustedException) { plain = false; }
                catch (SawabonaException) { plain = true; }
                Check(plain, "a live throttle is an ordinary SawabonaException, not a quota refusal");
            }
            finally
            {
                client.Dispose();
                try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
            }
        }

        if (_failures > 0) { Console.WriteLine($"FAILED ({_failures})"); return 1; }
        Console.WriteLine("all passed");
        return 0;
    }
}
