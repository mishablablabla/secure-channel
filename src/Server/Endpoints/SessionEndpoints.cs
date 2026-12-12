using System.Security.Cryptography;
using System.Text.Json;
using Crypto.Shared;
using Server.Stores;

namespace Server.Endpoints;

public static class SessionEndpoints
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static void MapSessions(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/sessions", (SessionStore sessions) => sessions.All()).WithTags("Sessions");

        app.MapPost("/api/sessions", (CreateSessionRequest body, HttpRequest request,
                RsaKeyStore keys, SessionStore sessions, IRsaService rsa) =>
            {
                if (!int.TryParse(request.Headers[ProtocolHeaders.RsaId], out var rsaId))
                    return Results.Problem($"Потрібен заголовок {ProtocolHeaders.RsaId}", statusCode: 400);
                if (keys.Find(rsaId) is not { } pair)
                    return Results.Problem("Пару ключів не знайдено", statusCode: 404);

                SessionKeyPayload? payload;
                try
                {
                    payload = JsonSerializer.Deserialize<SessionKeyPayload>(rsa.Decrypt(pair.PrivateKey, body.Data), Json);
                    if (payload is null || payload.SessionId == Guid.Empty
                        || Convert.FromBase64String(payload.Key).Length != 32
                        || Convert.FromBase64String(payload.IV).Length != 16)
                        return Results.Problem("Некоректні параметри сесії", statusCode: 400);
                }
                catch (Exception e) when (e is CryptographicException or FormatException or JsonException or ArgumentNullException)
                {
                    return Results.Problem("Не вдалося розшифрувати дані сесії", statusCode: 400);
                }

                var session = sessions.TryCreate(payload.SessionId, new AesKey { Key = payload.Key, IV = payload.IV });
                return session is null
                    ? Results.Problem("Сесія з таким номером уже існує", statusCode: 409)
                    : Results.Ok(new SessionCreated(session.Id, session.ExpiredAt));
            })
            .WithTags("Sessions").Produces<SessionCreated>().ProducesProblem(400).ProducesProblem(404).ProducesProblem(409);

        app.MapPost("/api/messages", (SecureMessage body, HttpContext http, IAesService aes, TimeProvider clock) =>
            {
                var session = (Session)http.Items[ValidSessionFilter.SessionItem]!;
                string text;
                try { text = aes.Decrypt(session.Key, body.Data); }
                catch (Exception e) when (e is CryptographicException or FormatException or ArgumentNullException)
                {
                    return Results.Problem("Не вдалося розшифрувати повідомлення", statusCode: 400);
                }

                if (!DataHash.Verify(text, body.Hash))
                    return Results.Problem("Хеш не збігається: дані змінено під час передавання", statusCode: 400);

                var reply = $"{text}. Received: {clock.GetUtcNow().UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}";
                return Results.Ok(new SecureMessage(aes.Encrypt(session.Key, reply), DataHash.Compute(reply)));
            })
            .AddEndpointFilter<ValidSessionFilter>()
            .WithTags("Messages").Produces<SecureMessage>().ProducesProblem(400).ProducesProblem(440);
    }
}
