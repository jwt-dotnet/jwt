using System;
using System.Collections.Generic;
using JWT.Algorithms;
using JWT.Exceptions;

using static JWT.Internal.EncodingHelper;

#if NET35 || NET40
using IReadOnlyPayloadDictionary = System.Collections.Generic.IDictionary<string, object>;
#else
using IReadOnlyPayloadDictionary = System.Collections.Generic.IReadOnlyDictionary<string, object>;
#endif

#if NET35
using static JWT.Compatibility.String;
#else
using static System.String;
#endif

#if NET8_0_OR_GREATER
using System.Security.Cryptography;
#endif

namespace JWT
{
    /// <summary>
    /// Jwt validator.
    /// </summary>
    public sealed class JwtValidator : IJwtValidator
    {
        private readonly IJsonSerializer _jsonSerializer;
        private readonly IDateTimeProvider _dateTimeProvider;
        private readonly IBase64UrlEncoder _urlEncoder;
        private readonly ValidationParameters _valParams;

        /// <summary>
        /// Creates an instance of <see cref="JwtValidator" />
        /// </summary>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="dateTimeProvider">The DateTime provider</param>
        public JwtValidator(IJsonSerializer jsonSerializer, IDateTimeProvider dateTimeProvider)
            : this(jsonSerializer, dateTimeProvider, ValidationParameters.Default)
        {
        }

        /// <summary>
        /// Creates an instance of <see cref="JwtValidator" /> with time margin
        /// </summary>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="dateTimeProvider">The DateTime provider</param>
        /// <param name="valParams">Validation parameters that are passed on to <see cref="JwtValidator"/></param>
        public JwtValidator(IJsonSerializer jsonSerializer, IDateTimeProvider dateTimeProvider, ValidationParameters valParams)
            : this(jsonSerializer, dateTimeProvider, valParams, null)
        {
        }

        /// <summary>
        /// Creates an instance of <see cref="JwtValidator" /> with time margin
        /// </summary>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="dateTimeProvider">The DateTime provider</param>
        /// <param name="valParams">Validation parameters that are passed on to <see cref="JwtValidator"/></param>
        /// <param name="urlEncoder">The base64 URL Encoder</param>
        public JwtValidator(IJsonSerializer jsonSerializer, IDateTimeProvider dateTimeProvider, ValidationParameters valParams, IBase64UrlEncoder urlEncoder)
        {
            _jsonSerializer = jsonSerializer ?? throw new ArgumentNullException(nameof(jsonSerializer));
            _dateTimeProvider = dateTimeProvider ?? throw new ArgumentNullException(nameof(dateTimeProvider));
            _valParams = valParams ?? throw new ArgumentNullException(nameof(valParams));

            // can be null
            _urlEncoder = urlEncoder;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="SignatureVerificationException" />
        public void Validate(string decodedPayload, string signature, params string[] decodedSignatures)
        {
            var ex = GetValidationException(decodedPayload, signature, decodedSignatures);
            if (ex is not null)
                throw ex;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="SignatureVerificationException" />
        public void Validate(string decodedPayload, IAsymmetricAlgorithm alg, byte[] bytesToSign, byte[] decodedSignature)
        {
            var ex = GetValidationException(alg, decodedPayload, bytesToSign, decodedSignature);
            if (ex is not null)
                throw ex;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        public bool TryValidate(string payloadJson, string signature, string decodedSignature, out Exception ex)
        {
            ex = GetValidationException(payloadJson, signature, decodedSignature);
            return ex is null;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        public bool TryValidate(string payloadJson, string signature, string[] decodedSignature, out Exception ex)
        {
            ex = GetValidationException(payloadJson, signature, decodedSignature);
            return ex is null;
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        public bool TryValidate(string payloadJson, IAsymmetricAlgorithm alg, byte[] bytesToSign, byte[] decodedSignature, out Exception ex)
        {
            ex = GetValidationException(alg, payloadJson, bytesToSign, decodedSignature);
            return ex is null;
        }

        public Exception GetValidationException(JwtParts parts)
        {
            if (_urlEncoder is null)
                throw new InvalidOperationException("This instance was constructed without URl encoder so cannot be used for shallow validation");

            byte[] bytes = _urlEncoder.Decode(parts.Payload);
            return GetValidationException(bytes);
        }

        public Exception GetValidationException(byte[] bytes)
        {
            var decodedPayload = GetString(bytes);
            return GetValidationException(decodedPayload);
        }

#if NET8_0_OR_GREATER
        internal void Validate(string decodedPayload, IAsymmetricAlgorithm alg, ReadOnlySpan<byte> bytesToSign, ReadOnlySpan<byte> decodedSignature)
        {
            if (_valParams.ValidateSignature && !alg.Verify(bytesToSign, decodedSignature))
                throw new SignatureVerificationException("The signature is invalid according to the validation procedure.");

            var ex = GetValidationException(decodedPayload);
            if (ex is not null)
                throw ex;
        }

        internal void Validate(string decodedPayload, IJwtAlgorithm alg, byte[][] keys, ReadOnlySpan<byte> bytesToSign, ReadOnlySpan<byte> decodedSignature)
        {
            if (_valParams.ValidateSignature && !IsAnySignatureValid(alg, keys, bytesToSign, decodedSignature, out var signatures))
                throw new SignatureVerificationException(Convert.ToBase64String(decodedSignature), signatures);

            var ex = GetValidationException(decodedPayload);
            if (ex is not null)
                throw ex;
        }

        private static bool IsAnySignatureValid(IJwtAlgorithm alg, byte[][] keys, ReadOnlySpan<byte> bytesToSign, ReadOnlySpan<byte> decodedSignature, out string[] signatures)
        {
            signatures = null;
            Span<byte> buffer = stackalloc byte[SpanAlgorithmExtensions.MaxStackSignatureSize];
            for (var i = 0; i < keys.Length; i++)
            {
                var signature = alg.Sign(keys[i], bytesToSign, buffer);
                if (CryptographicOperations.FixedTimeEquals(signature, decodedSignature))
                    return true;

                signatures ??= new string[keys.Length];
                signatures[i] = Convert.ToBase64String(signature);
            }

            signatures ??= Array.Empty<string>();
            return false;
        }
#endif

        private Exception GetValidationException(string payloadJson, string decodedCrypto, params string[] decodedSignatures)
        {
            if (AreAllDecodedSignaturesNullOrWhiteSpace(decodedSignatures))
                return new ArgumentException(nameof(decodedSignatures));

            if (_valParams.ValidateSignature && !IsAnySignatureValid(decodedCrypto, decodedSignatures))
                return new SignatureVerificationException(decodedCrypto, decodedSignatures);

            return GetValidationException(payloadJson);
        }

        private Exception GetValidationException(IAsymmetricAlgorithm alg, string payloadJson, byte[] bytesToSign, byte[] decodedSignature)
        {
            if (_valParams.ValidateSignature && !alg.Verify(bytesToSign, decodedSignature))
                return new SignatureVerificationException("The signature is invalid according to the validation procedure.");

            return GetValidationException(payloadJson);
        }

        private Exception GetValidationException(string payloadJson)
        {
            if (String.IsNullOrEmpty(payloadJson))
                throw new ArgumentException(nameof(payloadJson));

            var payloadData = _jsonSerializer.Deserialize<Dictionary<string, object>>(payloadJson);

            var now = _dateTimeProvider.GetNow();
            var secondsSinceEpoch = UnixEpoch.GetSecondsSince(now);

            Exception exception = null;

            if (_valParams.ValidateExpirationTime)
                exception = ValidateExpClaim(payloadData, secondsSinceEpoch);

            if (_valParams.ValidateNotBeforeTime)
                exception ??= ValidateNbfClaim(payloadData, secondsSinceEpoch);

            if (_valParams.ValidateIssuedTime)
                exception ??= ValidateIatClaim(payloadData, secondsSinceEpoch);

            return exception;
        }

        private static bool AreAllDecodedSignaturesNullOrWhiteSpace(string[] decodedSignatures) =>
            Array.TrueForAll(decodedSignatures, sgn => IsNullOrWhiteSpace(sgn));

        private static bool IsAnySignatureValid(string decodedCrypto, string[] decodedSignatures) =>
            Array.Exists(decodedSignatures, decodedSignature => CompareCryptoWithSignature(decodedCrypto, decodedSignature));

        /// <remarks>In the future this method can be opened for extension hence made protected virtual</remarks>
        private static bool CompareCryptoWithSignature(string decodedCrypto, string decodedSignature)
        {
            if (decodedCrypto.Length != decodedSignature.Length)
                return false;

            var decodedCryptoBytes = GetBytes(decodedCrypto);
            var decodedSignatureBytes = GetBytes(decodedSignature);

            byte result = 0;
            for (var i = 0; i < decodedCrypto.Length; i++)
            {
                result |= (byte)(decodedCryptoBytes[i] ^ decodedSignatureBytes[i]);
            }

            return result == 0;
        }

        /// <summary>
        /// Verifies the 'exp' claim.
        /// </summary>
        /// <remarks>See https://tools.ietf.org/html/rfc7519#section-4.1.4</remarks>
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenExpiredException" />
        private Exception ValidateExpClaim(IReadOnlyPayloadDictionary payloadData, double secondsSinceEpoch)
        {
            if (!payloadData.TryGetValue("exp", out var expObj))
                return null;

            if (!TryGetNumericDate(expObj, out var expValue))
                return new SignatureVerificationException("Claim 'exp' must be a number.");

            if (secondsSinceEpoch - _valParams.TimeMargin >= expValue)
            {
                return new TokenExpiredException("Token has expired.")
                {
                    Expiration = UnixEpoch.Value.AddSeconds(expValue),
                    PayloadData = payloadData
                };
            }

            return null;
        }

        /// <summary>
        /// Verifies the 'nbf' claim.
        /// </summary>
        /// <remarks>See https://tools.ietf.org/html/rfc7519#section-4.1.5</remarks>
        /// <exception cref="SignatureVerificationException" />
        private Exception ValidateNbfClaim(IReadOnlyPayloadDictionary payloadData, double secondsSinceEpoch)
        {
            if (!payloadData.TryGetValue("nbf", out var nbfObj))
                return null;

            if (!TryGetNumericDate(nbfObj, out var nbfValue))
                return new SignatureVerificationException("Claim 'nbf' must be a number.");

            if (secondsSinceEpoch + _valParams.TimeMargin < nbfValue)
            {
                return new TokenNotYetValidException("Token is not yet valid.")
                {
                    NotBefore = UnixEpoch.Value.AddSeconds(nbfValue),
                    PayloadData = payloadData
                };                
            }

            return null;
        }

        /// <summary>
        /// Verifies the 'iat' claim.
        /// </summary>
        /// <remarks>See https://tools.ietf.org/html/rfc7519#section-4.1.6</remarks>
        private Exception ValidateIatClaim(IReadOnlyPayloadDictionary payloadData, double secondsSinceEpoch)
        {
            if (!payloadData.TryGetValue("iat", out var iatObj))
                return null;

            if (!TryGetNumericDate(iatObj, out var iatValue))
                return new SignatureVerificationException("Claim 'iat' must be a number.");

            if (secondsSinceEpoch + _valParams.TimeMargin < iatValue)
                return new SignatureVerificationException("Token was issued in the future.");

            return null;
        }

        private static bool TryGetNumericDate(object value, out double result)
        {
            if (IsNumber(value))
            {
                result = Convert.ToDouble(value);
                return !Double.IsNaN(result) && !Double.IsInfinity(result);
            }
            else
            {
                result = 0;
                return false;
            }
        }

        private static bool IsNumber(object value) =>
            value is byte || value is sbyte || value is short || value is ushort || value is int || value is uint || value is long || value is ulong || value is float || value is double || value is decimal;
    }
}
