#if NETSTANDARD2_0 || NET462 || NET6_0_OR_GREATER
using System;
using System.Linq;
using System.Text;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Exceptions;
using JWT.Tests.Models;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Tests.Algorithms
{
    [TestClass]
    public class Ed25519AlgorithmTests
    {
        [TestMethod]
        public void Sign_And_Verify_Should_Match_Rfc8032_Vector()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1));
            var signature = algorithm.Sign(null, []);

            signature.Should().Equal(FromHex(TestData.Rfc8032Ed25519SignatureVector1));
            new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1)).Verify([], signature).Should().BeTrue();
            algorithm.Name.Should().Be("EdDSA");
        }

        [TestMethod]
        public void Verify_Should_Reject_Tampered_Data_And_Signature()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));
            var signature = FromHex(TestData.Rfc8032Ed25519SignatureVector1);

            algorithm.Verify(Encoding.UTF8.GetBytes("tampered"), signature).Should().BeFalse();
            new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector2))
                .Verify([], signature).Should().BeFalse();
            signature[0] ^= 1;
            algorithm.Verify([], signature).Should().BeFalse();
            algorithm.Verify([], new byte[63]).Should().BeFalse();
            algorithm.Verify([], new byte[65]).Should().BeFalse();
        }

        [TestMethod]
        public void Sign_Should_Throw_When_Private_Key_Is_Missing()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            Action action = () => algorithm.Sign(null, []);

            action.Should().Throw<InvalidOperationException>();
        }

        [TestMethod]
        public void Ctor_Should_Reject_Null_And_Invalid_Keys()
        {
            Action nullPublicKey = static () => new Ed25519Algorithm(null);
            Action nullPrivateKey = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), null);
            Action shortPublicKey = static () => new Ed25519Algorithm(new byte[31]);
            Action longPublicKey = static () => new Ed25519Algorithm(new byte[33]);
            Action shortPrivateKey = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), new byte[31]);
            Action longPrivateKey = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), new byte[33]);
            Action mismatchedKeys = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), new byte[32]);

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
            var publicKey = FromHex(TestData.Rfc8032Ed25519PublicKeyVector1);
            var privateKey = FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1);
            var algorithm = new Ed25519Algorithm(publicKey, privateKey);
            Array.Clear(publicKey, 0, publicKey.Length);
            Array.Clear(privateKey, 0, privateKey.Length);

            var signature = algorithm.Sign(null, []);

            signature.Should().Equal(FromHex(TestData.Rfc8032Ed25519SignatureVector1));
            algorithm.Verify([], signature).Should().BeTrue();
        }

        [DataRow("HS256")]
        [DataRow("eddsa")]
        [DataRow("13")]
        [TestMethod]
        public void Factory_Should_Reject_Other_Algorithms(string algorithm)
        {
            var factory = new EdDSAAlgorithmFactory(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));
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
                                  .WithAlgorithmFactory(new EdDSAAlgorithmFactory(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1)))
                                  .AddClaim("sub", "alice")
                                  .Encode();
            var decoder = JwtBuilder.Create()
                                    .WithAlgorithmFactory(new EdDSAAlgorithmFactory(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1)))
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
