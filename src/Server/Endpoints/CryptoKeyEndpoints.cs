using System.Security.Cryptography;
using Crypto.Shared;
using Server.Stores;

namespace Server.Endpoints;

public static class CryptoKeyEndpoints
{
    public static void MapCryptoKeys(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/crypto-keys").WithTags("Crypto keys");

        group.MapPost("/generate/rsa-keys", (RsaKeyStore store) =>
            {
                try { return Results.Ok(store.Generate()); }
                catch (CryptographicException e) { return Results.Problem(e.Message, statusCode: 400); }
            })
            .Produces<int>().ProducesProblem(400);

        group.MapGet("/rsa-public-key/{id:int}", (int id, RsaKeyStore store) =>
                store.Find(id) is { } keys ? Results.Text(keys.PublicKey) : Results.NotFound())
            .Produces<string>(contentType: "text/plain").Produces(404);

        // Випадкова пара для нової сесії; її номер повертається в заголовку x-rsa-id.
        group.MapGet("/rsa-public-key", (HttpResponse response, RsaKeyStore store) =>
            {
                var (id, keys) = store.Random();
                response.Headers[ProtocolHeaders.RsaId] = id.ToString();
                return Results.Text(keys.PublicKey);
            })
            .Produces<string>(contentType: "text/plain");
    }
}
