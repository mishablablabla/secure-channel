using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Serialization;

namespace ConsoleClient;

/// <summary>OAuth 2.0 Client Credentials: отримує токен службового запису і додає його до кожного запиту.</summary>
public sealed class ClientCredentialsHandler(Uri tokenEndpoint, string clientId, string clientSecret)
    : DelegatingHandler(new HttpClientHandler())
{
    private readonly HttpClient _keycloak = new();
    private string? _token;
    private DateTimeOffset _refreshAt;

    private sealed record TokenResponse(
        [property: JsonPropertyName("access_token")] string AccessToken,
        [property: JsonPropertyName("expires_in")] int ExpiresIn);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (_token is null || DateTimeOffset.UtcNow >= _refreshAt) await RequestTokenAsync(ct);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        return await base.SendAsync(request, ct);
    }

    private async Task RequestTokenAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent([new("grant_type", "client_credentials")]),
        };
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", basic);

        using var response = await _keycloak.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Keycloak відхилив запит токена: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync(ct)}");

        var token = (await response.Content.ReadFromJsonAsync<TokenResponse>(ct))!;
        _token = token.AccessToken;
        _refreshAt = DateTimeOffset.UtcNow.AddSeconds(Math.Max(token.ExpiresIn - 15, 0));
    }
}
