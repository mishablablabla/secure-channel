using System.Security.Cryptography;
using System.Text;

namespace Crypto.Shared;

public interface IRsaService
{
    RsaKeys GenerateCryptoKeys();
    string Encrypt(string publicKey, string plainText);
    string Decrypt(string privateKey, string cipherText);
}

/// <summary>RSA-2048 з доповненням OAEP (SHA-256) – ті самі параметри, що й у WebCrypto в браузері.</summary>
public sealed class RsaService : IRsaService
{
    private static readonly RSAEncryptionPadding Padding = RSAEncryptionPadding.OaepSHA256;

    public RsaKeys GenerateCryptoKeys()
    {
        using var rsa = RSA.Create(2048);
        return new RsaKeys
        {
            PublicKey = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()),
            PrivateKey = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()),
        };
    }

    public string Encrypt(string publicKey, string plainText)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKey), out _);
        return Convert.ToBase64String(rsa.Encrypt(Encoding.UTF8.GetBytes(plainText), Padding));
    }

    public string Decrypt(string privateKey, string cipherText)
    {
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(privateKey), out _);
        return Encoding.UTF8.GetString(rsa.Decrypt(Convert.FromBase64String(cipherText), Padding));
    }
}
