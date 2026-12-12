using ConsoleClient;
using Crypto.Shared;

static string Env(string name, string fallback) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } v ? v : fallback;

var api = new Uri(Env("LAB_API_URL", "http://localhost:5080/"));
var keycloak = Env("LAB_KEYCLOAK_REALM", "http://localhost:8080/realms/oidc-lab");
var secret = Env("LAB_CONSOLE_CLIENT_SECRET", "");
if (secret.Length == 0)
{
    Console.Error.WriteLine("Задайте змінну середовища LAB_CONSOLE_CLIENT_SECRET.");
    return 1;
}

var handler = new ClientCredentialsHandler(new Uri($"{keycloak}/protocol/openid-connect/token"),
    Env("LAB_CONSOLE_CLIENT_ID", "lab-console"), secret);
var client = new SecureChannelClient(new HttpClient(handler) { BaseAddress = api }, new RsaService(), new AesService());

Console.WriteLine("Введіть повідомлення (/sessions – список сесій, порожній рядок – вихід).");
while (true)
{
    Console.Write("> ");
    var line = Console.ReadLine();
    if (string.IsNullOrEmpty(line)) return 0;
    try
    {
        if (line == "/sessions")
        {
            foreach (var s in await client.GetSessionsAsync())
                Console.WriteLine($"{s.SessionId}  {(s.IsValid ? "валідна  " : "не валідна")}  до {s.ExpiresAt.ToLocalTime():T}");
            continue;
        }

        var result = await client.SendAsync(line);
        if (result.SessionRenewed) Console.WriteLine("Сесія прострочена (440) – створено нову.");
        Console.WriteLine($"Відповідь: {result.Reply}");
        Console.WriteLine($"Сесія: {result.SessionId}");
    }
    catch (HttpRequestException e)
    {
        Console.WriteLine($"Помилка: {e.Message}");
    }
}
