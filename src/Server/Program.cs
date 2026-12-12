using Crypto.Shared;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.OpenApi.Models;
using Server.Endpoints;
using Server.Stores;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

builder.Services.AddSingleton<IRsaService, RsaService>();
builder.Services.AddSingleton<IAesService, AesService>();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(config.GetSection("Session").Get<SessionSettings>() ?? new SessionSettings());
builder.Services.AddSingleton<RsaKeyStore>();
builder.Services.AddSingleton<SessionStore>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(options =>
{
    var authority = config["Auth:Authority"]!;
    options.Authority = authority;
    // У Docker ключі Keycloak беруться за внутрішньою адресою, а issuer лишається «браузерним».
    if (config["Auth:MetadataAddress"] is { Length: > 0 } metadata) options.MetadataAddress = metadata;
    options.RequireHttpsMetadata = false;  // локальна розробка
    options.TokenValidationParameters.ValidIssuer = authority;
    options.TokenValidationParameters.ValidAudience = config["Auth:Audience"];
});
// Спільна політика: усі маршрути без винятку вимагають дійсний access token.
builder.Services.AddAuthorization(o =>
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());

var origins = config.GetSection("Cors:Origins").Get<string[]>() ?? [];
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(origins)
    .WithMethods("GET", "POST")
    .WithHeaders("Authorization", "Content-Type", ProtocolHeaders.RsaId, ProtocolHeaders.SessionId)
    .WithExposedHeaders(ProtocolHeaders.RsaId)));

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(o =>
{
    var scheme = new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http, Scheme = "bearer", BearerFormat = "JWT",
        Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "bearer" },
    };
    o.AddSecurityDefinition("bearer", scheme);
    o.AddSecurityRequirement(new OpenApiSecurityRequirement { [scheme] = [] });
});

var app = builder.Build();

// Під час старту генеруємо 10 пар RSA-ключів.
var keys = app.Services.GetRequiredService<RsaKeyStore>();
for (var i = 0; i < 10; i++) keys.Generate();

app.UseSwagger();
app.UseSwaggerUI();
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

app.MapCryptoKeys();
app.MapSessions();

app.Run();

public partial class Program;
