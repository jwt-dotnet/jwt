# JWT 13.1.0

- Added support for Ed25519 (`EdDSA`) signing and verification
- **Breaking:** `JwtAlgorithmName` members have explicit numeric values (`None = 0` through `EdDSA = 13`); `None` is now the first element

# JWT 13.0.0

- **Breaking:** `ValidationParameters.ValidateIssuedTime` now controls the `iat` claim instead of `nbf`. Use `ValidateIssuedTime`, `ValidateExpirationTime`, and `ValidateNotBeforeTime` to control validation of `iat`, `exp`, and `nbf`, respectively; all are enabled by default and can be disabled independently.

# JWT.Extensions.AspNetCore 13.0.0

- **Breaking:** Direct construction of `JwtAuthenticationHandler` on .NET 8+ no longer accepts `ISystemClock`
- Use the registered `TimeProvider` for token time validation on .NET 8+

# JWT 12.2.0

- Reject non-numeric and non-finite `exp` and `nbf` claims during validation

# JWT 12.1.0

- Reduced allocations when encoding and decoding tokens on .NET 8+
- Added `JwtAlgorithm` as the common base class of the built-in algorithms

# JWT.Extensions.DependencyInjection 5.0.0

- Fixed `AddJwtEncoder(...)` and `AddJwtDecoder<TFactory>()` using each other's algorithm factory, depending on registration order
- `AddJwtDecoder<TFactory>()` now ignores an `IAlgorithmFactory` registration that is not a `TFactory`

# JWT 12.0.0, JWT.Extensions.AspNetCore 12.0.0, JWT.Extensions.DependencyInjection 4.0.0

- Added support for AOT on .NET 8+
- Added `SystemTextSerializer(JsonSerializerOptions)` constructor to supply source-generated metadata for custom payload types

# JWT.Extensions.AspNetCore 11.3.0

- Fixed `ClaimsIdentityFactory` failing on `null` claims, which now map to an empty claim of type `JSON_NULL`
- Fixed `ClaimsIdentityFactory` ignoring the options and name of the authenticated scheme, via new `IIdentityFactory.CreateIdentity(Type, object, AuthenticationScheme)`

# JWT 11.2.0, JWT.Extensions.AspNetCore 11.2.0, JWT.Extensions.DependencyInjection 3.2.0

- Added .NET 10 target
- Use Base64Url in JwtBase64UrlEncoder on .NET 8+
- ES256, ES384 and ES512 algorithms now reject keys whose size does not match the curve required by RFC 7518 (P-256, P-384, and P-521 respectively)

# JWT 11.1.0, JWT.Extensions.AspNetCore 11.1.0, JWT.Extensions.DependencyInjection 3.1.0

- Updated Newtonsoft.Json to version 13.0.4
- Updated System.Text.Json to version 10.0.8
- Updated Microsoft.Extensions.DependencyInjection.Abstractions to version 10.0.8

# JWT 11.0.0

- Updated System.Text.Json to version 9.0.0

# JWT 11.0.0-beta3

- Updated System.Text.Json to version 8.0.4

# JWT.Extensions.AspNetCore 11.0.0-beta4

- Make the event model support async-await

# JWT.Extensions.AspNetCore 11.0.0-beta3

- Converted to use the event model to allow dependency injection with custom event classes.

# JWT 11.0.0-beta2, JWT.Extensions.AspNetCore 11.0.0-beta2, JWT.Extensions.DependencyInjection 3.0.0-beta2

- Replaced .NET 7 with .NET 8 whenever applicable
- Updated System.Text.Json to version 8.0.3

# JWT 11.0.0-beta1, JWT.Extensions.AspNetCore 11.0.0-beta1, JWT.Extensions.DependencyInjection 3.0.0-beta1

- Remove System.Text.Json when referring .NET 6 and higher as it's provided by the framework
- Updated Newtonsoft.Json to version to 13.0.3
- Updated System.Text.Json to version 6.0.9

# JWT 10.1.1

- Made ctor of ValidationParameters public, set default values for boolean properties to true

# JWT 10.1.0

- Unmarked HMAC SHA based algorithms as insecure and obsolete (was done in 9.0.0-beta4)

# JWT 10.0.3

- Added default ctor to JwtHeader and decorated it with `[JsonConstructor]`

# JWT 10.0.2

- Disallowed Encode(payload) with AddClaim(s)

# JWT 10.0.1

- Fixed deserializing JWT header
- Updated Newtonsoft.Json to version to 13.0.2
- Updated System.Text.Json to version 6.0.7

# JWT 10.0.0

- **Breaking:** Made System.Text.Json the default serializer on the platforms where it's available
- **Breaking:** Made verify=true by default in IJwtDecoder methods

- Made NoneAlgorithm not requiring any keys as it is not signed
- Added option to select default serializer, Newtonsoft.Json or System.Text.Json (#433)
- Renamed default IdentityFactory in Jwt.Extensions.AspNetCore, opened up for inheritance, extension (#428)
- Added Encode(T) and Encode(Type, object) to JwtBuilder (#415)
- Updated Newtonsoft.Json to version 13.0.1
- Fixed typos in exception messages
