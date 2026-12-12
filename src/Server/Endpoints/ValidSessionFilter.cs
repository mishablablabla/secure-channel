using Crypto.Shared;
using Server.Stores;

namespace Server.Endpoints;

/// <summary>Action filter: пропускає запит далі лише з дійсною сесією, інакше 440.</summary>
public sealed class ValidSessionFilter(SessionStore sessions) : IEndpointFilter
{
    public const string SessionItem = "session";

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        if (!Guid.TryParse(http.Request.Headers[ProtocolHeaders.SessionId], out var id))
            return Results.Problem($"Потрібен заголовок {ProtocolHeaders.SessionId}", statusCode: 400);

        var session = sessions.FindValid(id);
        if (session is null)
            return Results.Problem("Сесія недійсна або її термін дії минув", statusCode: ProtocolStatus.SessionExpired);

        http.Items[SessionItem] = session;
        return await next(context);
    }
}
