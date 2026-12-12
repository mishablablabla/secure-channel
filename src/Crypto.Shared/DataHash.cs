using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

/// <summary>Перевірка цілісності: SHA-256 відкритого тексту.</summary>
public static class DataHash
{
    public static string Compute(string data) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(data)));

    public static bool Verify(string data, string hash)
    {
        Span<byte> expected = stackalloc byte[SHA256.HashSizeInBytes];
        return Convert.TryFromBase64String(hash, expected, out var written)
               && written == expected.Length
               && CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(Encoding.UTF8.GetBytes(data)));
    }
}
