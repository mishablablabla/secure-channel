using System.Collections.Concurrent;
using Crypto.Shared;

namespace Server.Stores;

public sealed class Session
{
    public required Guid Id { get; init; }
    public required AesKey Key { get; init; }
    public required DateTime ExpiredAt { get; init; }  // завжди UTC
    public bool Invalidated { get; set; }
}

public sealed class SessionSettings
{
    /// <summary>Скільки хвилин дійсна сесія.</summary>
    public double ExpiresInMinutes { get; set; } = 1;
}

public sealed class SessionStore(TimeProvider clock, SessionSettings options)
{
    private readonly ConcurrentDictionary<Guid, Session> _sessions = new();

    public Session? TryCreate(Guid id, AesKey key)
    {
        var session = new Session
        {
            Id = id,
            Key = key,
            ExpiredAt = clock.GetUtcNow().UtcDateTime.AddMinutes(options.ExpiresInMinutes),
        };
        return _sessions.TryAdd(id, session) ? session : null;
    }

    /// <summary>Повертає сесію, лише якщо вона ще дійсна; прострочену позначає недійсною.</summary>
    public Session? FindValid(Guid id)
    {
        if (!_sessions.TryGetValue(id, out var session)) return null;
        if (!IsValid(session)) session.Invalidated = true;
        return session.Invalidated ? null : session;
    }

    public IReadOnlyList<SessionInfo> All() =>
        _sessions.Values.OrderBy(s => s.ExpiredAt)
            .Select(s => new SessionInfo(s.Id, IsValid(s), s.ExpiredAt))
            .ToList();

    private bool IsValid(Session s) => !s.Invalidated && s.ExpiredAt > clock.GetUtcNow().UtcDateTime;
}
