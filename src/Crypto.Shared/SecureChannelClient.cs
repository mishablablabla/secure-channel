using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Crypto.Shared;

public sealed record Exchange(Guid SessionId, string Reply, bool SessionRenewed);

/// <summary>Клієнтська частина протоколу: RSA-обмін ключем, AES-повідомлення, повтор після 440.</summary>
public sealed class SecureChannelClient(HttpClient http, IRsaService rsa, IAesService aes)
{
    private (Guid Id, AesKey Key)? _session;

    public async Task<Exchange> SendAsync(string message, CancellationToken ct = default)
    {
        var renewed = false;
        var session = _session ??= await CreateSessionAsync(ct);
        var response = await PostMessageAsync(session, message, ct);

        if ((int)response.StatusCode == ProtocolStatus.SessionExpired)
        {
            response.Dispose();
            session = (_session = await CreateSessionAsync(ct)).Value;
            renewed = true;
            response = await PostMessageAsync(session, message, ct);
        }

        using (response)
        {
            await EnsureSuccessAsync(response, ct);
            var body = await response.Content.ReadFromJsonAsync<SecureMessage>(ct)
                       ?? throw new InvalidOperationException("Порожня відповідь сервера");
            var reply = aes.Decrypt(session.Key, body.Data);
            if (!DataHash.Verify(reply, body.Hash))
                throw new InvalidOperationException("Порушено цілісність відповіді сервера");
            return new Exchange(session.Id, reply, renewed);
        }
    }

    public async Task<IReadOnlyList<SessionInfo>> GetSessionsAsync(CancellationToken ct = default) =>
        await http.GetFromJsonAsync<List<SessionInfo>>("api/sessions", ct) ?? [];

    private async Task<(Guid, AesKey)> CreateSessionAsync(CancellationToken ct)
    {
        using var keyResponse = await http.GetAsync("api/crypto-keys/rsa-public-key", ct);
        await EnsureSuccessAsync(keyResponse, ct);
        var publicKey = await keyResponse.Content.ReadAsStringAsync(ct);
        var rsaId = keyResponse.Headers.GetValues(ProtocolHeaders.RsaId).Single();

        var key = aes.GenerateSecretKey();
        var id = Guid.NewGuid();
        var payload = JsonSerializer.Serialize(new SessionKeyPayload(id, key.Key, key.IV), new JsonSerializerOptions(JsonSerializerDefaults.Web));

        using var request = new HttpRequestMessage(HttpMethod.Post, "api/sessions")
        {
            Content = JsonContent.Create(new CreateSessionRequest(rsa.Encrypt(publicKey, payload))),
        };
        request.Headers.Add(ProtocolHeaders.RsaId, rsaId);
        using var response = await http.SendAsync(request, ct);
        await EnsureSuccessAsync(response, ct);
        return (id, key);
    }

    private Task<HttpResponseMessage> PostMessageAsync((Guid Id, AesKey Key) session, string message, CancellationToken ct)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "api/messages")
        {
            Content = JsonContent.Create(new SecureMessage(aes.Encrypt(session.Key, message), DataHash.Compute(message))),
        };
        request.Headers.Add(ProtocolHeaders.SessionId, session.Id.ToString());
        return http.SendAsync(request, ct);
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.IsSuccessStatusCode) return;
        var details = await response.Content.ReadAsStringAsync(ct);
        throw new HttpRequestException($"{(int)response.StatusCode} {response.StatusCode}: {details}", null,
            (HttpStatusCode)response.StatusCode);
    }
}
