using System.Security.Cryptography;
using System.Text;

namespace Sawabona;

internal static class Crypto
{
    internal static string Sha256Hex(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    internal static string HmacSha256Hex(byte[] key, string data)
    {
        byte[] digest = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(data));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
