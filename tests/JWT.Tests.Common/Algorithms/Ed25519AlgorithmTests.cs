#if NETSTANDARD2_0 || NET462 || NET6_0_OR_GREATER
using System;
using System.Linq;
using System.Text;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Exceptions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Tests.Algorithms
{
    [TestClass]
    public class Ed25519AlgorithmTests
    {
        private const string PrivateKey = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        private const string PublicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        private const string Signature = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

        [TestMethod]
        public void Sign_And_Verify_Should_Match_Rfc8032_Vector()
        {
            var algorithm = new Ed25519Algorithm(FromHex(PublicKey), FromHex(PrivateKey));
            var signature = algorithm.Sign(null, Array.Empty<byte>());

            signature.Should().Equal(FromHex(Signature));
            new Ed25519Algorithm(FromHex(PublicKey)).Verify(Array.Empty<byte>(), signature).Should().BeTrue();
            algorithm.Name.Should().Be("EdDSA");
        }

        [TestMethod]
        public void Verify_Should_Reject_Tampered_Data_And_Signature()
        {
            var algorithm = new Ed25519Algorithm(FromHex(PublicKey));
            var signature = FromHex(Signature);

            algorithm.Verify(Encoding.UTF8.GetBytes("tampered"), signature).Should().BeFalse();
            new Ed25519Algorithm(FromHex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"))
                .Verify(Array.Empty<byte>(), signature).Should().BeFalse();
            signature[0] ^= 1;
            algorithm.Verify(Array.Empty<byte>(), signature).Should().BeFalse();
            algorithm.Verify(Array.Empty<byte>(), new byte[63]).Should().BeFalse();
            algorithm.Verify(Array.Empty<byte>(), new byte[65]).Should().BeFalse();
        }

        [TestMethod]
        public void Sign_Should_Throw_When_Private_Key_Is_Missing()
        {
            var algorithm = new Ed25519Algorithm(FromHex(PublicKey));

            Action action = () => algorithm.Sign(null, Array.Empty<byte>());

            action.Should().Throw<InvalidOperationException>();
        }

        [TestMethod]
        public void Ctor_Should_Reject_Null_And_Invalid_Keys()
        {
            Action nullPublicKey = static () => new Ed25519Algorithm(null);
            Action nullPrivateKey = static () => new Ed25519Algorithm(FromHex(PublicKey), null);
            Action shortPublicKey = static () => new Ed25519Algorithm(new byte[31]);
            Action longPublicKey = static () => new Ed25519Algorithm(new byte[33]);
            Action shortPrivateKey = static () => new Ed25519Algorithm(FromHex(PublicKey), new byte[31]);
            Action longPrivateKey = static () => new Ed25519Algorithm(FromHex(PublicKey), new byte[33]);
            Action mismatchedKeys = static () => new Ed25519Algorithm(FromHex(PublicKey), new byte[32]);

            nullPublicKey.Should().Throw<ArgumentNullException>();
            nullPrivateKey.Should().Throw<ArgumentNullException>();
            shortPublicKey.Should().Throw<ArgumentException>();
            longPublicKey.Should().Throw<ArgumentException>();
            shortPrivateKey.Should().Throw<ArgumentException>();
            longPrivateKey.Should().Throw<ArgumentException>();
            mismatchedKeys.Should().Throw<ArgumentException>();
        }

        [TestMethod]
        public void Algorithm_Should_Copy_Input_Keys()
        {
            var publicKey = FromHex(PublicKey);
            var privateKey = FromHex(PrivateKey);
            var algorithm = new Ed25519Algorithm(publicKey, privateKey);
            Array.Clear(publicKey, 0, publicKey.Length);
            Array.Clear(privateKey, 0, privateKey.Length);

            var signature = algorithm.Sign(null, Array.Empty<byte>());

            signature.Should().Equal(FromHex(Signature));
            algorithm.Verify(Array.Empty<byte>(), signature).Should().BeTrue();
        }

        [DataRow("HS256")]
        [DataRow("eddsa")]
        [DataRow("13")]
        [TestMethod]
        public void Factory_Should_Reject_Other_Algorithms(string algorithm)
        {
            var factory = new EdDSAAlgorithmFactory(FromHex(PublicKey));
            var context = new JwtDecoderContext
            {
                Header = new JwtHeader
                {
                    Algorithm = algorithm
                }
            };

            Action action = () => factory.Create(context);

            action.Should().Throw<NotSupportedException>();
        }

        [TestMethod]
        public void Jwt_Should_Roundtrip_And_Reject_Tampering()
        {
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new Ed25519Algorithm(FromHex(PublicKey), FromHex(PrivateKey)))
                                  .AddClaim("sub", "alice")
                                  .Encode();
            var decoder = JwtBuilder.Create()
                                    .WithAlgorithmFactory(new EdDSAAlgorithmFactory(FromHex(PublicKey)))
                                    .MustVerifySignature();

            decoder.Decode(token).Should().Contain("alice");
            decoder.DecodeHeader<JwtHeader>(token).Algorithm.Should().Be("EdDSA");

            var parts = token.Split('.');
            parts[1] = new JwtBase64UrlEncoder().Encode(Encoding.UTF8.GetBytes("{\"sub\":\"mallory\"}"));
            Action action = () => decoder.Decode(String.Join(".", parts));

            action.Should().Throw<SignatureVerificationException>();
        }

        private static byte[] FromHex(string value) =>
            Enumerable.Range(0, value.Length / 2)
                      .Select(i => Convert.ToByte(value.Substring(i * 2, 2), 16))
                      .ToArray();
    }
}
#endif
