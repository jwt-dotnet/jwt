#if NETSTANDARD2_0 || NET462 || NET6_0_OR_GREATER
using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Utilities;

namespace JWT.Algorithms
{
    /// <summary>
    /// Ed25519 signatures using the JOSE algorithm name EdDSA.
    /// </summary>
    public sealed class Ed25519Algorithm : JwtAlgorithm, IAsymmetricAlgorithm
    {
        private readonly Ed25519PublicKeyParameters _publicKey;
        private readonly Ed25519PrivateKeyParameters _privateKey;

        /// <summary>
        /// Creates a verification-only algorithm from a 32-byte Ed25519 public key.
        /// </summary>
        public Ed25519Algorithm(byte[] publicKey)
        {
            if (publicKey is null)
                throw new ArgumentNullException(nameof(publicKey));

            _publicKey = new Ed25519PublicKeyParameters(publicKey);
        }

        /// <summary>
        /// Creates an algorithm from a 32-byte Ed25519 public key and 32-byte private key seed.
        /// </summary>
        public Ed25519Algorithm(byte[] publicKey, byte[] privateKey)
            : this(publicKey)
        {
            if (privateKey is null)
                throw new ArgumentNullException(nameof(privateKey));

            _privateKey = new Ed25519PrivateKeyParameters(privateKey);
            if (!Arrays.AreEqual(_publicKey.GetEncoded(), _privateKey.GeneratePublicKey().GetEncoded()))
                throw new ArgumentException("The private key does not match the public key.", nameof(privateKey));
        }

        /// <inheritdoc />
        public string Name => nameof(JwtAlgorithmName.EdDSA);

        /// <inheritdoc />
        public HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA512;

        /// <inheritdoc />
        public byte[] Sign(byte[] key, byte[] bytesToSign) => Sign(bytesToSign);

        /// <summary>
        /// Signs the provided data using the private key.
        /// </summary>
        public byte[] Sign(byte[] bytesToSign)
        {
            if (bytesToSign is null)
                throw new ArgumentNullException(nameof(bytesToSign));
            if (_privateKey is null)
                throw new InvalidOperationException("Can't sign data without private key");

            var signer = new Ed25519Signer();
            signer.Init(true, _privateKey);
            signer.BlockUpdate(bytesToSign, 0, bytesToSign.Length);
            return signer.GenerateSignature();
        }

        /// <inheritdoc />
        public bool Verify(byte[] bytesToSign, byte[] signature)
        {
            if (bytesToSign is null)
                throw new ArgumentNullException(nameof(bytesToSign));
            if (signature is null)
                throw new ArgumentNullException(nameof(signature));

            var signer = new Ed25519Signer();
            signer.Init(false, _publicKey);
            signer.BlockUpdate(bytesToSign, 0, bytesToSign.Length);
            return signer.VerifySignature(signature);
        }
    }
}
#endif
