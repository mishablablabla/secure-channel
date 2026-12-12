using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Crypto.Shared;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Server.Tests;

public class ApiTests : IClassFixture<ApiFactory>
{
    private readonly ApiFactory _api;
    public ApiTests(ApiFactory api) => _api = api;

    private SecureChannelClient Client() => new(_api.Authorized(), new RsaService(), new AesService());

    [Fact]
    public async Task Every_route_returns_401_without_token()
    {
        var anonymous = _api.CreateClient();
        var routes = _api.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>().ToList();
        Assert.Equal(6, routes.Count);

        foreach (var route in routes)
        {
            var method = new HttpMethod(route.Metadata.GetMetadata<HttpMethodMetadata>()!.HttpMethods[0]);
            var path = route.RoutePattern.RawText!.Replace("{id:int}", "1");
            var response = await anonymous.SendAsync(new HttpRequestMessage(method, path));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
    }

    [Fact]
    public async Task Rejects_id_token_expired_foreign_issuer_and_foreign_signature()
    {
        var otherKey = new RsaSecurityKey(RSA.Create(2048)) { KeyId = "test" };
        string[] bad =
        [
            _api.Token(audience: "lab-spa"),          // aud як в ID token
            _api.Token(lifetimeMinutes: -30),
            _api.Token(issuer: "http://evil/realms/x"),
            _api.Token(key: otherKey),
            "garbage",
        ];
        foreach (var token in bad)
        {
            var client = _api.CreateClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("api/sessions")).StatusCode);
        }
    }

    [Fact]
    public async Task Generated_public_key_can_be_read_and_unknown_id_is_404()
    {
        var client = _api.Authorized();
        var created = await client.PostAsync("api/crypto-keys/generate/rsa-keys", null);
        var id = await created.Content.ReadFromJsonAsync<int>();

        Assert.True(id > 10, "10 пар генеруються під час старту сервера");
        var publicKey = await client.GetStringAsync($"api/crypto-keys/rsa-public-key/{id}");
        Assert.NotEmpty(Convert.FromBase64String(publicKey));
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("api/crypto-keys/rsa-public-key/9999")).StatusCode);
    }

    [Fact]
    public async Task Message_is_echoed_with_receive_time_in_the_same_session()
    {
        var client = Client();
        var first = await client.SendAsync("Привіт");
        var second = await client.SendAsync("ще раз");

        Assert.StartsWith("Привіт. Received: ", first.Reply);
        Assert.Equal(first.SessionId, second.SessionId);
        Assert.False(second.SessionRenewed);
    }

    [Fact]
    public async Task Expired_session_gives_440_and_client_creates_a_new_one()
    {
        var client = Client();
        var first = await client.SendAsync("one");
        _api.Clock.Advance(TimeSpan.FromMinutes(2));
        var second = await client.SendAsync("two");

        Assert.True(second.SessionRenewed);
        Assert.NotEqual(first.SessionId, second.SessionId);

        var sessions = await client.GetSessionsAsync();
        Assert.False(sessions.Single(s => s.SessionId == first.SessionId).IsValid);
        var current = sessions.Single(s => s.SessionId == second.SessionId);
        Assert.True(current.IsValid);
        Assert.Equal(DateTimeKind.Utc, current.ExpiresAt.Kind);
    }

    [Fact]
    public async Task Changed_data_fails_integrity_check()
    {
        var http = _api.Authorized();
        var rsa = new RsaService();
        var aes = new AesService();

        var keyResponse = await http.GetAsync("api/crypto-keys/rsa-public-key");
        var key = aes.GenerateSecretKey();
        var sessionId = Guid.NewGuid();
        var payload = JsonSerializer.Serialize(new SessionKeyPayload(sessionId, key.Key, key.IV),
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var create = new HttpRequestMessage(HttpMethod.Post, "api/sessions")
        {
            Content = JsonContent.Create(new CreateSessionRequest(
                rsa.Encrypt(await keyResponse.Content.ReadAsStringAsync(), payload))),
        };
        create.Headers.Add(ProtocolHeaders.RsaId, keyResponse.Headers.GetValues(ProtocolHeaders.RsaId).Single());
        (await http.SendAsync(create)).EnsureSuccessStatusCode();

        var request = new HttpRequestMessage(HttpMethod.Post, "api/messages")
        {
            Content = JsonContent.Create(new SecureMessage(aes.Encrypt(key, "pay 100"), DataHash.Compute("pay 10"))),
        };
        request.Headers.Add(ProtocolHeaders.SessionId, sessionId.ToString());

        Assert.Equal(HttpStatusCode.BadRequest, (await http.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task OpenApi_document_is_published()
    {
        var doc = await _api.CreateClient().GetStringAsync("swagger/v1/swagger.json");
        Assert.Contains("/api/messages", doc);
    }
}
