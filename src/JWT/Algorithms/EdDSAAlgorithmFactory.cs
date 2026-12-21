#if NETSTANDARD2_0 || NET462 || NET6_0_OR_GREATER
using System;

namespace JWT.Algorithms
{
    /// <summary>
    /// Creates an Ed25519 algorithm for the EdDSA JWT header.
    /// </summary>
    public sealed class EdDSAAlgorithmFactory : IAlgorithmFactory
    {
        private readonly Ed25519Algorithm _algorithm;

        /// <summary>
        /// Creates a factory using a 32-byte Ed25519 public key.
        /// </summary>
        public EdDSAAlgorithmFactory(byte[] publicKey) =>
            _algorithm = new Ed25519Algorithm(publicKey);

        /// <summary>
        /// Creates a factory using a 32-byte Ed25519 public key and 32-byte private key seed.
        /// </summary>
        public EdDSAAlgorithmFactory(byte[] publicKey, byte[] privateKey) =>
            _algorithm = new Ed25519Algorithm(publicKey, privateKey);

        /// <inheritdoc />
        public IJwtAlgorithm Create(JwtDecoderContext context)
        {
            var algorithm = context?.Header?.Algorithm;
            if (context is not null && algorithm is null)
                throw new ArgumentNullException(nameof(context));
            if (algorithm is not null && !String.Equals(algorithm, nameof(JwtAlgorithmName.EdDSA), StringComparison.Ordinal))
                throw new NotSupportedException($"Algorithm {algorithm} is not supported by {nameof(EdDSAAlgorithmFactory)}.");

            return _algorithm;
        }
    }
}
#endif
