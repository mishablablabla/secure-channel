using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

public interface IAesService
{
    AesKey GenerateSecretKey();
    string Encrypt(AesKey aesKey, string plainText);
    string Decrypt(AesKey aesKey, string cipherText);
}

/// <summary>AES-256 у режимі CBC з доповненням PKCS7.</summary>
public sealed class AesService : IAesService
{
    public AesKey GenerateSecretKey()
    {
        using var aes = Aes.Create();
        aes.KeySize = 256;
        aes.GenerateKey();
        aes.GenerateIV();
        return new AesKey { Key = Convert.ToBase64String(aes.Key), IV = Convert.ToBase64String(aes.IV) };
    }

    public string Encrypt(AesKey aesKey, string plainText)
    {
        using var aes = Create(aesKey);
        var cipher = aes.EncryptCbc(Encoding.UTF8.GetBytes(plainText), aes.IV);
        return Convert.ToBase64String(cipher);
    }

    public string Decrypt(AesKey aesKey, string cipherText)
    {
        using var aes = Create(aesKey);
        var plain = aes.DecryptCbc(Convert.FromBase64String(cipherText), aes.IV);
        return Encoding.UTF8.GetString(plain);
    }

    private static Aes Create(AesKey key)
    {
        var aes = Aes.Create();
        aes.Key = Convert.FromBase64String(key.Key);
        aes.IV = Convert.FromBase64String(key.IV);
        return aes;
    }
}
