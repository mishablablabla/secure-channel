using System.Collections.Concurrent;
using Crypto.Shared;

namespace Server.Stores;

/// <summary>Сховище пар RSA-ключів у пам'яті.</summary>
public sealed class RsaKeyStore(IRsaService rsa)
{
    private readonly ConcurrentDictionary<int, RsaKeys> _keys = new();
    private int _lastId;

    public int Generate()
    {
        var keys = rsa.GenerateCryptoKeys();
        var id = Interlocked.Increment(ref _lastId);
        _keys[id] = keys;
        return id;
    }

    public RsaKeys? Find(int id) => _keys.GetValueOrDefault(id);

    public (int Id, RsaKeys Keys) Random()
    {
        var all = _keys.ToArray();
        var pick = all[System.Random.Shared.Next(all.Length)];
        return (pick.Key, pick.Value);
    }
}
