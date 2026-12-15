using System;
using System.Linq;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Exceptions;
using static JWT.Internal.EncodingHelper;
#if NET35
using static JWT.Compatibility.String;
#endif
#if NET8_0_OR_GREATER
using System.Buffers;
#endif

namespace JWT
{
    /// <summary>
    /// Decodes JWT.
    /// </summary>
    public sealed class JwtDecoder : IJwtDecoder
    {
#if NET8_0_OR_GREATER
        private const int StackallocThreshold = 256;
#endif

        private readonly IJsonSerializer _jsonSerializer;
        private readonly IJwtValidator _jwtValidator;
        private readonly IBase64UrlEncoder _urlEncoder;
        private readonly IAlgorithmFactory _algFactory;

        /// <summary>
        /// Creates an instance of <see cref="JwtDecoder" />
        /// </summary>
        /// <remarks>
        /// This overload supplies no <see cref="IJwtValidator" /> and no <see cref="IAlgorithmFactory" /> so the resulting decoder cannot be used for signature validation.
        /// </remarks>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="urlEncoder">The base64 URL encoder</param>
        /// <exception cref="ArgumentNullException" />
        public JwtDecoder(IJsonSerializer jsonSerializer, IBase64UrlEncoder urlEncoder)
        {
            _jsonSerializer = jsonSerializer ?? throw new ArgumentNullException(nameof(jsonSerializer));
            _urlEncoder = urlEncoder ?? throw new ArgumentNullException(nameof(urlEncoder));
        }

        /// <summary>
        /// Creates an instance of <see cref="JwtDecoder" />
        /// </summary>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="jwtValidator">The JWT validator</param>
        /// <param name="urlEncoder">The base64 URL encoder</param>
        /// <param name="algFactory">The JWT algorithm Factory</param>
        /// <exception cref="ArgumentNullException" />
        public JwtDecoder(IJsonSerializer jsonSerializer, IJwtValidator jwtValidator, IBase64UrlEncoder urlEncoder, IAlgorithmFactory algFactory)
            : this(jsonSerializer, urlEncoder)
        {
            _jwtValidator = jwtValidator ?? throw new ArgumentNullException(nameof(jwtValidator));
            _algFactory = algFactory ?? throw new ArgumentNullException(nameof(algFactory));
        }

        /// <summary>
        /// Creates an instance of <see cref="JwtDecoder" />
        /// </summary>
        /// <param name="jsonSerializer">The JSON serializer</param>
        /// <param name="jwtValidator">The JWT validator</param>
        /// <param name="urlEncoder">The base64 URL encoder</param>
        /// <param name="algorithm">The JWT algorithm</param>
        /// <exception cref="ArgumentNullException" />
        public JwtDecoder(IJsonSerializer jsonSerializer, IJwtValidator jwtValidator, IBase64UrlEncoder urlEncoder, IJwtAlgorithm algorithm)
            : this(jsonSerializer, jwtValidator, urlEncoder, new DelegateAlgorithmFactory(algorithm))
        {
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="InvalidTokenPartsException" />
        /// <exception cref="FormatException" />
        public string DecodeHeader(string token)
        {
            if (String.IsNullOrEmpty(token))
                throw new ArgumentException(nameof(token));

            var header = new JwtParts(token).Header;
            return DecodeToString(header);
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="FormatException" />
        public T DecodeHeader<T>(JwtParts jwt)
        {
            if (jwt is null)
                throw new ArgumentNullException(nameof(jwt));

            var stringHeader = DecodeToString(jwt.Header);
            return _jsonSerializer.Deserialize<T>(stringHeader);
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="InvalidTokenPartsException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public string Decode(JwtParts jwt, bool verify) =>
            Decode(jwt, (byte[])null, verify);

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="InvalidTokenPartsException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public string Decode(JwtParts jwt, byte[] key, bool verify) =>
            Decode(jwt, [key], verify);

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public string Decode(JwtParts jwt, byte[][] keys, bool verify)
        {
            if (jwt is null)
                throw new ArgumentNullException(nameof(jwt));

            if (verify)
            {
                if (_jwtValidator is null)
                    throw new InvalidOperationException("This instance was constructed without validator so cannot be used for signature validation");
                if (_algFactory is null)
                    throw new InvalidOperationException("This instance was constructed without algorithm factory so cannot be used for signature validation");

                return ValidateAndDecode(jwt, keys);
            }
            else
            {
                ValidateNoneAlgorithm(jwt);
            }
            return Decode(jwt);
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public object DecodeToObject(Type type, JwtParts jwt, bool verify)
        {
            var payload = Decode(jwt, verify);
            return _jsonSerializer.Deserialize(type, payload);
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public object DecodeToObject(Type type, JwtParts jwt, byte[] key, bool verify)
        {
            var payload = Decode(jwt, key, verify);
            return _jsonSerializer.Deserialize(type, payload);
        }

        /// <inheritdoc />
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public object DecodeToObject(Type type, JwtParts jwt, byte[][] keys, bool verify)
        {
            var payload = Decode(jwt, keys, verify);
            return _jsonSerializer.Deserialize(type, payload);
        }

        /// <summary>
        /// Prepares data before calling <see cref="IJwtValidator" />
        /// </summary>
        /// <param name="parts">The array representation of a JWT</param>
        /// <param name="key">The key that was used to sign the JWT</param>
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public void Validate(string[] parts, byte[] key) =>
            Validate(new JwtParts(parts), key);

        /// <summary>
        /// Prepares data before calling <see cref="IJwtValidator" />
        /// </summary>
        /// <param name="parts">The array representation of a JWT</param>
        /// <param name="keys">The keys provided which one of them was used to sign the JWT</param>
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public void Validate(string[] parts, params byte[][] keys) =>
            Validate(new JwtParts(parts), keys);

        /// <summary>
        /// Prepares data before calling <see cref="IJwtValidator" />
        /// </summary>
        /// <param name="jwt">The JWT parts</param>
        /// <param name="keys">The keys provided which one of them was used to sign the JWT</param>
        /// <exception cref="ArgumentException" />
        /// <exception cref="ArgumentNullException" />
        /// <exception cref="ArgumentOutOfRangeException" />
        /// <exception cref="FormatException" />
        /// <exception cref="SignatureVerificationException" />
        /// <exception cref="TokenNotYetValidException" />
        /// <exception cref="TokenExpiredException" />
        public void Validate(JwtParts jwt, params byte[][] keys) =>
            ValidateAndDecode(jwt, keys);

        private string ValidateAndDecode(JwtParts jwt, byte[][] keys)
        {
            if (jwt is null)
                throw new ArgumentNullException(nameof(jwt));
            if (jwt.Payload is null)
                throw new ArgumentNullException(nameof(JwtParts.Payload));
            if (jwt.Signature is null)
                throw new ArgumentNullException(nameof(JwtParts.Signature));

            // Read the segments once, so the token the algorithm factory sees and the bytes that are
            // verified are the ones that were decoded, even if custom code changes jwt.Parts.
            var headerSegment = jwt.Header;
            var payloadSegment = jwt.Payload;
            var signatureSegment = jwt.Signature;
            var decodedPayload = DecodeToString(payloadSegment);
#if NET8_0_OR_GREATER
            if (_urlEncoder is JwtBase64UrlEncoder && _jwtValidator is JwtValidator jwtValidator)
            {
                ValidateWithSpans(jwt, headerSegment, payloadSegment, signatureSegment, keys, decodedPayload, jwtValidator);
                return decodedPayload;
            }
#endif
            var decodedSignature = _urlEncoder.Decode(signatureSegment);

            var algorithm = CreateAlgorithm(jwt, headerSegment, payloadSegment, signatureSegment, decodedPayload);

            var bytesToSign = GetBytes(headerSegment, '.', payloadSegment);

            ValidateSignature(keys, decodedPayload, algorithm, bytesToSign, decodedSignature);
            return decodedPayload;
        }

#if NET8_0_OR_GREATER
        private void ValidateWithSpans(JwtParts jwt, string headerSegment, string payloadSegment, string signatureSegment, byte[][] keys, string decodedPayload, JwtValidator jwtValidator)
        {
            var signatureLength = JwtBase64UrlEncoder.GetMaxDecodedLength(signatureSegment);
            byte[] rentedSignature = null;
            Span<byte> signatureBuffer = signatureLength <= StackallocThreshold ?
                stackalloc byte[StackallocThreshold] :
                (rentedSignature = ArrayPool<byte>.Shared.Rent(signatureLength));
            byte[] rentedBytesToSign = null;
            try
            {
                var decodedSignature = signatureBuffer.Slice(0, JwtBase64UrlEncoder.Decode(signatureSegment, signatureBuffer));

                var algorithm = CreateAlgorithm(jwt, headerSegment, payloadSegment, signatureSegment, decodedPayload);

                if (!algorithm.CanUseSpans())
                {
                    ValidateSignature(keys, decodedPayload, algorithm, GetBytes(headerSegment, '.', payloadSegment), decodedSignature.ToArray());
                    return;
                }

                var bytesToSignLength = GetByteCount(headerSegment) + 1 + GetByteCount(payloadSegment);
                rentedBytesToSign = ArrayPool<byte>.Shared.Rent(bytesToSignLength);
                var bytesToSign = rentedBytesToSign.AsSpan(0, GetBytes(headerSegment, '.', payloadSegment, rentedBytesToSign));

                if (algorithm is IAsymmetricAlgorithm asymmAlg)
                {
                    jwtValidator.Validate(decodedPayload, asymmAlg, bytesToSign, decodedSignature);
                }
                else
                {
                    EnsureKeys(keys);
                    jwtValidator.Validate(decodedPayload, algorithm, keys, bytesToSign, decodedSignature);
                }
            }
            finally
            {
                if (rentedSignature is not null)
                    ArrayPool<byte>.Shared.Return(rentedSignature, clearArray: true);
                if (rentedBytesToSign is not null)
                    ArrayPool<byte>.Shared.Return(rentedBytesToSign, clearArray: true);
            }
        }
#endif

        private IJwtAlgorithm CreateAlgorithm(JwtParts jwt, string headerSegment, string payloadSegment, string signatureSegment, string decodedPayload)
        {
            var header = _jsonSerializer.Deserialize<JwtHeader>(DecodeToString(headerSegment));
            // Custom code changed jwt.Parts while decoding: give the factory the token that is verified.
            var token = ReferenceEquals(jwt.Header, headerSegment) && ReferenceEquals(jwt.Payload, payloadSegment) && ReferenceEquals(jwt.Signature, signatureSegment) ?
                jwt :
                new JwtParts(new[] { headerSegment, payloadSegment, signatureSegment });
            var algorithm = _algFactory.Create(JwtDecoderContext.Create(header, decodedPayload, token));
            if (algorithm is null)
                throw new ArgumentNullException(nameof(algorithm));
            return algorithm;
        }

        private void ValidateSignature(byte[][] keys, string decodedPayload, IJwtAlgorithm algorithm, byte[] bytesToSign, byte[] decodedSignature)
        {
            if (algorithm is IAsymmetricAlgorithm asymmAlg)
            {
                _jwtValidator.Validate(decodedPayload, asymmAlg, bytesToSign, decodedSignature);
            }
            else
            {
                ValidSymmetricAlgorithm(keys, decodedPayload, algorithm, bytesToSign, decodedSignature);
            }
        }

        private string Decode(JwtParts jwt)
        {
            if (jwt is null)
                throw new ArgumentNullException(nameof(jwt));

            return DecodeToString(jwt.Payload);
        }

        private string DecodeToString(string segment)
        {
#if NET8_0_OR_GREATER
            if (_urlEncoder is JwtBase64UrlEncoder)
            {
                var length = JwtBase64UrlEncoder.GetMaxDecodedLength(segment);
                byte[] rented = null;
                Span<byte> buffer = length <= StackallocThreshold ?
                    stackalloc byte[StackallocThreshold] :
                    (rented = ArrayPool<byte>.Shared.Rent(length));
                try
                {
                    return GetString(buffer.Slice(0, JwtBase64UrlEncoder.Decode(segment, buffer)));
                }
                finally
                {
                    if (rented is not null)
                        ArrayPool<byte>.Shared.Return(rented, clearArray: true);
                }
            }
#endif
            return GetString(_urlEncoder.Decode(segment));
        }

        private void ValidSymmetricAlgorithm(byte[][] keys, string decodedPayload, IJwtAlgorithm algorithm, byte[] bytesToSign, byte[] decodedSignature)
        {
            EnsureKeys(keys);

            // the signature on the token, with the leading =
            var rawSignature = Convert.ToBase64String(decodedSignature);

            // the signatures re-created by the algorithm, with the leading =
            var recreatedSignatures = keys.Select(key => Convert.ToBase64String(algorithm.Sign(key, bytesToSign))).ToArray();

            _jwtValidator.Validate(decodedPayload, rawSignature, recreatedSignatures);
        }

        private static void EnsureKeys(byte[][] keys)
        {
            if (keys is null)
                throw new ArgumentNullException(nameof(keys));
            if (!AllKeysHaveValues(keys))
                throw new ArgumentOutOfRangeException(nameof(keys));
        }

        private static bool AllKeysHaveValues(byte[][] keys)
        {
            if (keys is null)
                return false;

            if (keys.Length == 0)
                return false;

            return Array.TrueForAll(keys, key => KeyHasValue(key));
        }

        private static bool KeyHasValue(byte[] key)
        {
            if (key is null)
                return false;

            if (key.Length == 0)
                return false;

            return true;
        }

        private void ValidateNoneAlgorithm(JwtParts jwt)
        {
            var header = DecodeHeader<JwtHeader>(jwt);

            if (String.IsNullOrEmpty(header.Type) &&
                String.IsNullOrEmpty(header.Algorithm))
            {
                throw new InvalidOperationException("Error deserializing JWT header, all mandatory properties are null or empty");
            }

            if (String.Equals(header.Algorithm, nameof(JwtAlgorithmName.None), StringComparison.OrdinalIgnoreCase) &&
                !String.IsNullOrEmpty(jwt.Signature))
            {
                throw new InvalidOperationException("Signature is not acceptable for algorithm None");
            }
        }
    }
}
