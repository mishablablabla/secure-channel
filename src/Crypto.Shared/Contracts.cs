namespace Crypto.Shared;

public sealed class RsaKeys
{
    public required string PublicKey { get; set; }   // base64 SubjectPublicKeyInfo (SPKI)
    public required string PrivateKey { get; set; }  // base64 PKCS#8
}

public sealed class AesKey
{
    public required string Key { get; set; }  // base64, 256 біт
    public required string IV { get; set; }   // base64, 128 біт
}

/// <summary>HTTP-заголовки протоколу.</summary>
public static class ProtocolHeaders
{
    public const string RsaId = "x-rsa-id";
    public const string SessionId = "x-session-id";
}

/// <summary>Нестандартний статус «сесія недійсна» (Login Time-out).</summary>
public static class ProtocolStatus
{
    public const int SessionExpired = 440;
}

/// <summary>Дані, що шифруються публічним RSA-ключем під час створення сесії.</summary>
public sealed record SessionKeyPayload(Guid SessionId, string Key, string IV);

/// <summary>Тіло POST /api/sessions: base64(RSA(JSON SessionKeyPayload)).</summary>
public sealed record CreateSessionRequest(string Data);

public sealed record SessionCreated(Guid SessionId, DateTime ExpiresAt);

/// <summary>Data – base64(AES(текст)); Hash – base64(SHA-256(текст)).</summary>
public sealed record SecureMessage(string Data, string Hash);

public sealed record SessionInfo(Guid SessionId, bool IsValid, DateTime ExpiresAt);
