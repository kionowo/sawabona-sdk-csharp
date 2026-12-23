namespace Sawabona;

/// <summary>
/// Where this process runs, read from <c>SAWABONA_ENVIRONMENT</c> and nothing
/// else.
/// </summary>
/// <remarks>
/// <c>ENVIRONMENT</c> and <c>NODE_ENV</c> belong to the host application and
/// mean nothing here: a variable the SDK shares with the application can be set
/// for the application's reasons and silently change what the licence client
/// accepts. One reading for every client in this assembly, so the licence
/// client and the billing client cannot disagree about where they are running.
/// </remarks>
internal static class SawabonaEnvironment
{
    /// <summary>The one variable the SDK reads to learn where it runs.</summary>
    internal const string Variable = "SAWABONA_ENVIRONMENT";

    /// <summary><c>SAWABONA_ENVIRONMENT</c>, trimmed and lower-cased; empty when unset.</summary>
    internal static string Current() =>
        (Environment.GetEnvironmentVariable(Variable) ?? "").Trim().ToLowerInvariant();

    /// <summary>
    /// Whether <c>SAWABONA_ENVIRONMENT</c> is <c>production</c>, <c>prod</c> or
    /// <c>staging</c> (trimmed, any case). Unset or empty is not production.
    /// Every development opt-in is refused under any of them.
    /// </summary>
    internal static bool IsProduction() => Current() is "production" or "prod" or "staging";
}
