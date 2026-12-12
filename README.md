# Захищений канал (лабораторні №6–8, «Архітектура, адміністрування та безпека інформаційних мереж»)

Web API (ASP.NET Core 8), консольний клієнт і SPA (Angular 20). RSA-2048-OAEP передає ключ сесії,
повідомлення шифруються AES-256-CBC, цілісність перевіряється SHA-256, доступ – через OpenID Connect (Keycloak).

## Структура
```
src/Crypto.Shared   RsaService, AesService, DataHash, протокол і клієнт (спільний код)
src/Server          Web API, OpenAPI (/swagger)
src/ConsoleClient   консольний клієнт (client_credentials)
web                 SPA (Authorization Code + PKCE, keycloak-js)
tests               юніт- та інтеграційні тести
keycloak            налаштування realm, що імпортується під час старту
```

## Запуск
Потрібні Docker, .NET 8 SDK, Node 22+.
```bash
cp .env.example .env          # задайте обидва значення
docker compose up -d --build  # Keycloak :8080, API :5080
npm --prefix web ci && npm --prefix web start   # SPA http://localhost:4200
```
Консольний клієнт:
```bash
set -a; . ./.env; set +a
dotnet run --project src/ConsoleClient
```
Тести: `dotnet test`.

## Налаштування realm (імпортується автоматично з keycloak/oidc-lab-realm.json)
- realm `oidc-lab`, увімкнено User registration;
- `lab-spa`: публічний, Standard flow, PKCE S256, redirect `http://localhost:4200/`, web origin `http://localhost:4200`, audience mapper `lab-api`;
- `lab-console`: конфіденційний, service account, секрет із `LAB_CONSOLE_CLIENT_SECRET`, audience mapper `lab-api`.

Імпорт виконується лише для ще не створеного realm; щоб перестворити: `docker compose down -v`.

## API (усі маршрути вимагають `Authorization: Bearer <access_token>`)
| Метод | Маршрут | Опис |
|---|---|---|
| POST | /api/crypto-keys/generate/rsa-keys | створити пару ключів, повертає id |
| GET | /api/crypto-keys/rsa-public-key/{id} | публічний ключ (base64), 404 |
| GET | /api/crypto-keys/rsa-public-key | випадковий ключ, номер у `x-rsa-id` |
| POST | /api/sessions | `x-rsa-id`, `{data: RSA({sessionId,key,iv})}` |
| GET | /api/sessions | усі сесії: id, стан, термін дії (UTC) |
| POST | /api/messages | `x-session-id`, `{data: AES(текст), hash: SHA-256(текст)}`; 440 – сесія недійсна |

Термін дії сесії: `Session:ExpiresInMinutes` (1 хвилина).

## Обмеження навчального протоколу
IV фіксований у межах сесії (так визначено моделлю `AesKey`), а SHA-256 без ключа захищає лише від випадкових змін.
У реальній системі використали б AES-GCM або HMAC і TLS.
