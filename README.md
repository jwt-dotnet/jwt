<!-- START doctoc generated TOC please keep comment here to allow auto update -->
<!-- DO NOT EDIT THIS SECTION, INSTEAD RE-RUN doctoc TO UPDATE -->

- [Jwt.Net, a JWT (JSON Web Token) implementation for .NET](#jwtnet-a-jwt-json-web-token-implementation-for-net)
- [Sponsor](#sponsor)
- [Avaliable NuGet packages](#avaliable-nuget-packages)
- [Supported .NET versions:](#supported-net-versions)
- [Jwt.NET](#jwtnet)
  - [Creating (encoding) token](#creating-encoding-token)
    - [Or using the fluent builder API](#or-using-the-fluent-builder-api)
  - [Parsing (decoding) and verifying token](#parsing-decoding-and-verifying-token)
    - [Or using the fluent builder API](#or-using-the-fluent-builder-api-1)
    - [Or using the fluent builder API](#or-using-the-fluent-builder-api-2)
  - [Validate token expiration](#validate-token-expiration)
  - [Parsing (decoding) token header](#parsing-decoding-token-header)
    - [Or using the fluent builder API](#or-using-the-fluent-builder-api-3)
  - [Turning off parts of token validation](#turning-off-parts-of-token-validation)
    - [Or using the fluent builder API](#or-using-the-fluent-builder-api-4)
  - [Custom JSON serializer](#custom-json-serializer)
  - [Custom JSON serialization settings with the default JsonNetSerializer](#custom-json-serialization-settings-with-the-default-jsonnetserializer)
  - [Native AOT support](#native-aot-support)
- [Jwt.Net ASP.NET Core](#jwtnet-aspnet-core)
  - [Register authentication handler to validate JWT](#register-authentication-handler-to-validate-jwt)
  - [Custom factories to produce Identity or AuthenticationTicket](#custom-factories-to-produce-identity-or-authenticationticket)
- [Releasing](#releasing)
- [License](#license)

<!-- END doctoc generated TOC please keep comment here to allow auto update -->

[![Main build](https://github.com/jwt-dotnet/jwt/actions/workflows/main.yml/badge.svg)](https://github.com/jwt-dotnet/jwt/actions/workflows/main.yml)
[![Release](https://github.com/jwt-dotnet/jwt/actions/workflows/release.yml/badge.svg)](https://github.com/jwt-dotnet/jwt/actions/workflows/release.yml)

## Jwt.Net, a JWT (JSON Web Token) implementation for .NET

This library supports generating and decoding [JSON Web Tokens](https://tools.ietf.org/html/rfc7519).

## Sponsor

| | |
|-|-|
| [<img alt="Auth0 logo" src="https://cdn.auth0.com/blog/github-sponsorships/brand-evolution-logo-Auth0-horizontal-Indigo.png" height="91">](https://a0.to/try-auth0) | If you want to quickly implement a secure authentication to your JWT project, [create an Auth0 account](https://a0.to/try-auth0); it's Free! |

## Avaliable NuGet packages

1.  Jwt.Net

[![NuGet](https://img.shields.io/nuget/v/JWT.svg)](https://www.nuget.org/packages/JWT)
[![NuGet Pre](https://img.shields.io/nuget/vpre/JWT.svg)](https://www.nuget.org/packages/JWT)

2. Jwt.Net for Microsoft Dependency Injection container

[![NuGet](https://img.shields.io/nuget/v/JWT.Extensions.DependencyInjection.svg)](https://www.nuget.org/packages/JWT.Extensions.DependencyInjection)
[![NuGet Pre](https://img.shields.io/nuget/vpre/JWT.Extensions.DependencyInjection.svg)](https://www.nuget.org/packages/JWT.Extensions.DependencyInjection)

3. Jwt.Net for ASP.NET Core

[![NuGet](https://img.shields.io/nuget/v/JWT.Extensions.AspNetCore.svg)](https://www.nuget.org/packages/JWT.Extensions.AspNetCore)
[![NuGet Pre](https://img.shields.io/nuget/vpre/JWT.Extensions.AspNetCore.svg)](https://www.nuget.org/packages/JWT.Extensions.AspNetCore)

## Supported .NET versions:

- .NET Framework 3.5 - 4.8
- .NET Standard 1.3, 2.0
- .NET 6.0, 8.0, 10.0

## Jwt.NET

### Creating (encoding) token

```c#
var payload = new Dictionary<string, object>
{
    { "claim1", 0 },
    { "claim2", "claim2-value" }
};

IJwtAlgorithm algorithm = new RS256Algorithm(certificate);
IJsonSerializer serializer = new JsonNetSerializer();
IBase64UrlEncoder urlEncoder = new JwtBase64UrlEncoder();
IJwtEncoder encoder = new JwtEncoder(algorithm, serializer, urlEncoder);
const string key = null; // not needed if algorithm is asymmetric

var token = encoder.Encode(payload, key);
Console.WriteLine(token);
```

#### Or using the fluent builder API

```c#
var token = JwtBuilder.Create()
                      .WithAlgorithm(new RS256Algorithm(certificate))
                      .AddClaim("exp", DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds())
                      .AddClaim("claim1", 0)
                      .AddClaim("claim2", "claim2-value")
                      .Encode();
Console.WriteLine(token);
```

#### Ed25519 (EdDSA)

On .NET Standard 2.0, .NET Framework 4.6.2+, and .NET 6+, Ed25519 is available through the managed Bouncy Castle provider. Supply the raw 32-byte public key and, for signing, the matching 32-byte private key seed (the `x` and `d` values of an Ed25519 JWK after base64url decoding):

```c#
var token = JwtBuilder.Create()
                      .WithAlgorithm(new Ed25519Algorithm(publicKey, privateKey))
                      .AddClaim("sub", "alice")
                      .Encode();

var json = JwtBuilder.Create()
                     .WithAlgorithmFactory(new EdDSAAlgorithmFactory(publicKey))
                     .MustVerifySignature()
                     .Decode(token);
```

The factory accepts only the `EdDSA` header and uses Ed25519; Ed448 is not supported.
### Parsing (decoding) and verifying token

```c#
try
{
    IJsonSerializer serializer = new JsonNetSerializer();
    IDateTimeProvider provider = new UtcDateTimeProvider();
    IJwtValidator validator = new JwtValidator(serializer, provider);
    IBase64UrlEncoder urlEncoder = new JwtBase64UrlEncoder();
    IJwtAlgorithm algorithm = new RS256Algorithm(certificate);
    IJwtDecoder decoder = new JwtDecoder(serializer, validator, urlEncoder, algorithm);
    
    var json = decoder.Decode(token);
    Console.WriteLine(json);
}
catch (TokenNotYetValidException)
{
    Console.WriteLine("Token is not valid yet");
}
catch (TokenExpiredException)
{
    Console.WriteLine("Token has expired");
}
catch (SignatureVerificationException)
{
    Console.WriteLine("Token has invalid signature");
}
```

#### Or using the fluent builder API

```c#
var json = JwtBuilder.Create()
                     .WithAlgorithm(new RS256Algorithm(certificate))
                     .MustVerifySignature()
                     .Decode(token);                    
Console.WriteLine(json);
```

The output would be:

>{ "claim1": 0, "claim2": "claim2-value" }

You can also deserialize the JSON payload directly to a .NET type:

```c#
var payload = decoder.DecodeToObject<IDictionary<string, object>>(token, secret);
```

#### Or using the fluent builder API

```c#
var payload = JwtBuilder.Create()
                        .WithAlgorithm(new RS256Algorithm(certificate))
                        .WithSecret(secret)
                        .MustVerifySignature()
                        .Decode<IDictionary<string, object>>(token);     
```

### Validate token expiration

As described in the [RFC 7519 section 4.1.4](https://tools.ietf.org/html/rfc7519#section-4.1.4):

>The `exp` claim identifies the expiration time on or after which the JWT MUST NOT be accepted for processing.

If it is present in the payload and is past the current time, the token will fail verification. The value must be specified as the number of seconds since the [Unix epoch](https://en.wikipedia.org/wiki/Unix_time), 1/1/1970 00:00:00 UTC.

The `exp` and `nbf` claims must be finite JSON numbers. String values and non-finite numbers such as `NaN` or `Infinity` are rejected during validation.

```c#
IDateTimeProvider provider = new UtcDateTimeProvider();
var now = provider.GetNow().AddMinutes(-5); // token has expired 5 minutes ago

double secondsSinceEpoch = UnixEpoch.GetSecondsSince(now);

var payload = new Dictionary<string, object>
{
    { "exp", secondsSinceEpoch }
};
var token = encoder.Encode(payload);

decoder.Decode(token); // throws TokenExpiredException
```

Then, as described in the [RFC 7519 section 4.1.5](https://tools.ietf.org/html/rfc7519#section-4.1.5):

>The "nbf" (not before) claim identifies the time before which the JWT MUST NOT be accepted for processing

If it is present in the payload and is later than the current time, the token will fail verification.

### Parsing (decoding) token header

```c#
IJsonSerializer serializer = new JsonNetSerializer();
IBase64UrlEncoder urlEncoder = new JwtBase64UrlEncoder();
IJwtDecoder decoder = new JwtDecoder(serializer, urlEncoder);

JwtHeader header = decoder.DecodeHeader<JwtHeader>(token);

var typ = header.Type; // JWT
var alg = header.Algorithm; // RS256
var kid = header.KeyId; // CFAEAE2D650A6CA9862575DE54371EA980643849
```

#### Or using the fluent builder API

```c#
JwtHeader header = JwtBuilder.Create()
                             .DecodeHeader<JwtHeader>(token);

var typ = header.Type; // JWT
var alg = header.Algorithm; // RS256
var kid = header.KeyId; // CFAEAE2D650A6CA9862575DE54371EA980643849
```

### Turning off parts of token validation

If you'd like to validate a token but ignore certain parts of the validation (such as whether to the token has expired or not valid yet), you can pass a `ValidateParameters` object to the constructor of the `JwtValidator` class.

The registered time claims are defined in [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519). Validation is enabled by default and can be disabled independently by setting the corresponding property to `false`.

#### Issued-at (`iat`)

The issued-at time identifies when the JWT was issued ([RFC 7519, Section 4.1.6, “Issued At”](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.6)). This library rejects a JWT whose `iat` is in the future. Control its validation with `ValidateIssuedTime`.

#### Expiration (`exp`)

The expiration time is the time on or after which the JWT must not be accepted ([RFC 7519, Section 4.1.4, “Expiration Time”](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4)). Control its validation with `ValidateExpirationTime`.

#### Not-before (`nbf`)

The not-before time identifies the time before which the JWT must not be accepted ([RFC 7519, Section 4.1.5, “Not Before”](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5)). Control its validation with `ValidateNotBeforeTime`.

```c#
var validationParameters = new ValidationParameters
{
    ValidateSignature = true,
    ValidateIssuedTime = false,
    ValidateExpirationTime = false,
    ValidateNotBeforeTime = false,
    TimeMargin = 100
};
IJwtValidator validator = new JwtValidator(serializer, provider, validationParameters);
IJwtDecoder decoder = new JwtDecoder(serializer, validator, urlEncoder, algorithm);
var json = decoder.Decode(expiredToken); // will not throw because of expired token
```

#### Or using the fluent builder API

```c#
var json = JwtBuilder.Create()
                     .WithAlgorithm(new RS256Algorirhm(certificate))
                     .WithSecret(secret)
                     .WithValidationParameters(
                         new ValidationParameters
                         {
                             ValidateSignature = true,
                             ValidateIssuedTime = false,
                             ValidateExpirationTime = false,
                             ValidateNotBeforeTime = false,
                             TimeMargin = 100
                         })
                     .Decode(expiredToken);
```

### Custom JSON serializer

By default JSON serialization is performed by `SystemTextSerializer` implemented using System.Text.Json on .NET Framework 4.6.2+, .NET Standard 2.0+ and .NET 6+, and by `JsonNetSerializer` implemented using [Json.Net](https://www.json.net) on older targets. To use a different one, implement the `IJsonSerializer` interface:

```c#
public sealed class CustomJsonSerializer : IJsonSerializer
{
    public string Serialize(object obj)
    {
        // Implement using favorite JSON serializer
    }

    public T Deserialize<T>(string json)
    {
        // Implement using favorite JSON serializer
    }
}
```

And then pass this serializer to JwtEncoder constructor:

```c#
IJwtAlgorithm algorithm = new RS256Algorirhm(certificate);
IJsonSerializer serializer = new CustomJsonSerializer();
IBase64UrlEncoder urlEncoder = new JwtBase64UrlEncoder();
IJwtEncoder encoder = new JwtEncoder(algorithm, serializer, urlEncoder);
```

### Custom JSON serialization settings with the default JsonNetSerializer

You can define your own custom serialization settings for `JsonNetSerializer` as follows:

```c#
JsonSerializer customJsonSerializer = new JsonSerializer
{
    // All keys start with lowercase characters instead of the exact casing of the model/property, e.g. fullName
    ContractResolver = new CamelCasePropertyNamesContractResolver(), 
    
    // Nice and easy to read, but you can also use Formatting.None to reduce the payload size
    Formatting = Formatting.Indented,
    
    // The most appropriate datetime format.
    DateFormatHandling = DateFormatHandling.IsoDateFormat,
    
    // Don't add keys/values when the value is null.
    NullValueHandling = NullValueHandling.Ignore,
    
    // Use the enum string value, not the implicit int value, e.g. "red" for enum Color { Red }
    Converters.Add(new StringEnumConverter())
};
IJsonSerializer serializer = new JsonNetSerializer(customJsonSerializer);
```

### Native AOT support

On .NET 8 and later, JWT, JWT.Extensions.DependencyInjection and JWT.Extensions.AspNetCore are Native AOT-compatible.

When reflection-based System.Text.Json serialization is disabled, as it is by default in Native AOT apps, the default `SystemTextSerializer` uses built-in source-generated metadata, with no configuration needed, for the header and for dictionary claims (`Dictionary<string, object>` or `IDictionary<string, object>`) whose values are strings, built-in integer types (`byte` through `ulong`), `float`, `double`, `decimal`, booleans, `DateTime`, `DateTimeOffset`, `Guid`, `object[]`, `List<object>`, nested `Dictionary<string, object>` or `Dictionary<string, string>`, or arrays and lists of `string`, `int`, `long`, `double` or `bool`. Other claim value types, e.g. `Dictionary<string, int>`, `HashSet<string>` or `List<Guid>`, need your own metadata as shown below.

To use your own payload types, opt in explicitly: create a `SystemTextSerializer` from your source-generated `JsonSerializerContext` and pass it to the builder, encoder, decoder and validator:

```c#
[JsonSerializable(typeof(MyPayload))]
internal partial class MyJsonSerializerContext : JsonSerializerContext
{
}

IJsonSerializer serializer = new SystemTextSerializer(MyJsonSerializerContext.Default.Options);

var token = JwtBuilder.Create()
                      .WithAlgorithm(new HMACSHA256Algorithm())
                      .WithSecret(secret)
                      .WithJsonSerializer(serializer)
                      .Encode(payload);

var decoded = JwtBuilder.Create()
                        .WithAlgorithm(new HMACSHA256Algorithm())
                        .WithSecret(secret)
                        .WithJsonSerializer(serializer)
                        .MustVerifySignature()
                        .Decode<MyPayload>(token);
```

With dependency injection, register it before calling `AddJwtEncoder`, `AddJwtDecoder` or `AddJwt`: `services.AddSingleton<IJsonSerializer>(serializer);`.

Notes:
- A type without metadata fails at runtime with `NotSupportedException`.
- Register every concrete payload type: as in System.Text.Json itself, a derived type without its own metadata is serialized with the metadata of a registered base type, so only the base type's properties are written.
- A serializer created with a `TypeInfoResolver` uses only that resolver plus the built-in metadata, even when reflection-based serialization is enabled.
- Apps with reflection-based serialization enabled keep using it with the default `SystemTextSerializer`, as before.
- `JsonNetSerializer` isn't Native AOT-compatible; its constructors produce warnings when publishing with Native AOT.

## Jwt.Net ASP.NET Core

### Register authentication handler to validate JWT

```c#
public void ConfigureServices(IServiceCollection services)
{
    services.AddAuthentication(options =>
                 {
                     options.DefaultAuthenticateScheme = JwtAuthenticationDefaults.AuthenticationScheme;
                     options.DefaultChallengeScheme = JwtAuthenticationDefaults.AuthenticationScheme;
                 })
            .AddJwt(options =>
                 {
                     // secrets, required only for symmetric algorithms, such as HMACSHA256Algorithm
                     // options.Keys = new[] { "mySecret" };
                     
                     // optionally; disable throwing an exception if JWT signature is invalid
                     // options.VerifySignature = false;
                 });
  // the non-generic version AddJwt() requires registering an instance of IAlgorithmFactory manually
  services.AddSingleton<IAlgorithmFactory>(new RSAlgorithmFactory(certificate));
  // or
  services.AddSingleton<IAlgorithmFactory>(new DelegateAlgorithmFactory(algorithm));

  // or use the generic version AddJwt<TFactory() to use a custom implementation of IAlgorithmFactory
  .AddJwt<MyCustomAlgorithmFactory>(options => ...);
}

public void Configure(IApplicationBuilder app)
{
    app.UseAuthentication();
}
```

On .NET 8 and later, `AddJwt` uses the `TimeProvider` registered in dependency injection for token time validation, defaulting to `TimeProvider.System`.
Register a custom `TimeProvider` before calling `AddJwt` to control the clock.
Earlier targets use `ISystemClock`.
An existing `IDateTimeProvider` registration takes precedence.
When constructing `JwtAuthenticationHandler` directly on .NET 8 or later, omit the `ISystemClock` constructor argument.

### Custom factories to produce Identity or AuthenticationTicket

```c#
services.AddSingleton<IIdentityFactory, CustomIdentityFctory>();
services.AddSingleton<ITicketFactory, CustomTicketFactory>();
```

## Releasing

- Bump `<Version>` in the package's csproj in a PR.
- After it merges, the Release workflow waits for approval, and a newer merge cancels the older waiting run. Approve it in Actions to push the new versions to nuget.org.
- The tag, GitHub release and release notes are created automatically.

## License

The following projects and their resulting packages are licensed under Public Domain, see the [LICENSE#Public-Domain](LICENSE.md#Public-Domain) file.

- JWT 

The following projects and their resulting packages are licensed under the MIT License, see the [LICENSE#MIT](LICENSE.md#MIT) file.

- JWT.Extensions.AspNetCore
- JWT.Extensions.DependencyInjection
