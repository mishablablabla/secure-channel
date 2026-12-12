using System.Security.Cryptography;
using Crypto.Shared;

namespace Crypto.Shared.Tests;

public class RsaServiceTests
{
    private readonly RsaService _rsa = new();

    [Theory]
    [InlineData("hello")]
    [InlineData("Привіт, світе! 🔐")]
    public void Decrypt_returns_original_text(string text)
    {
        var keys = _rsa.GenerateCryptoKeys();
        var cipher = _rsa.Encrypt(keys.PublicKey, text);

        Assert.NotEqual(text, cipher);
        Assert.Equal(text, _rsa.Decrypt(keys.PrivateKey, cipher));
    }

    [Fact]
    public void Decrypt_with_another_private_key_fails()
    {
        var cipher = _rsa.Encrypt(_rsa.GenerateCryptoKeys().PublicKey, "secret");
        Assert.ThrowsAny<CryptographicException>(() => _rsa.Decrypt(_rsa.GenerateCryptoKeys().PrivateKey, cipher));
    }
}

public class AesServiceTests
{
    private readonly AesService _aes = new();

    [Theory]
    [InlineData("")]
    [InlineData("Довге повідомлення, що займає більше одного блоку AES.")]
    public void Decrypt_returns_original_text(string text)
    {
        var key = _aes.GenerateSecretKey();
        Assert.Equal(text, _aes.Decrypt(key, _aes.Encrypt(key, text)));
    }

    [Fact]
    public void Generated_key_is_256_bit_with_128_bit_iv()
    {
        var key = _aes.GenerateSecretKey();
        Assert.Equal(32, Convert.FromBase64String(key.Key).Length);
        Assert.Equal(16, Convert.FromBase64String(key.IV).Length);
    }
}

public class DataHashTests
{
    [Fact]
    public void Compute_matches_known_sha256() =>
        Assert.Equal("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=", DataHash.Compute("abc"));

    [Fact]
    public void Verify_rejects_changed_data_and_garbage()
    {
        var hash = DataHash.Compute("original");
        Assert.True(DataHash.Verify("original", hash));
        Assert.False(DataHash.Verify("Original", hash));
        Assert.False(DataHash.Verify("original", "not-base64!"));
    }
}
