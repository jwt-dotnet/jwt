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
        public void Sign_Should_Match_Rfc8032_Vector()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1));
            var signature = algorithm.Sign(null, []);

            signature.Should().Equal(FromHex(TestData.Rfc8032Ed25519SignatureVector1));
        }

        [TestMethod]
        public void Verify_Should_Accept_Rfc8032_Vector()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            algorithm.Verify([], FromHex(TestData.Rfc8032Ed25519SignatureVector1)).Should().BeTrue();
        }

        [TestMethod]
        public void Name_Should_Be_EdDSA()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            algorithm.Name.Should().Be("EdDSA");
        }

        [TestMethod]
        public void Verify_Should_Reject_Tampered_Data()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            algorithm.Verify(Encoding.UTF8.GetBytes("tampered"), FromHex(TestData.Rfc8032Ed25519SignatureVector1)).Should().BeFalse();
        }

        [TestMethod]
        public void Verify_Should_Reject_Signature_From_Mismatched_Public_Key()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector2));

            algorithm.Verify([], FromHex(TestData.Rfc8032Ed25519SignatureVector1)).Should().BeFalse();
        }

        [TestMethod]
        public void Verify_Should_Reject_Tampered_Signature()
        {
            var signature = FromHex(TestData.Rfc8032Ed25519SignatureVector1);
            signature[0] ^= 1;

            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            algorithm.Verify([], signature).Should().BeFalse();
        }

        [DataRow(63)]
        [DataRow(65)]
        [TestMethod]
        public void Verify_Should_Reject_Signature_With_Invalid_Length(int signatureLength)
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            algorithm.Verify([], new byte[signatureLength]).Should().BeFalse();
        }

        [TestMethod]
        public void Ctor_Should_Throw_When_Public_Key_Is_Null()
        {
            Action action = static () => new Ed25519Algorithm(null);

            action.Should().Throw<ArgumentNullException>();
        }

        [TestMethod]
        public void Ctor_Should_Throw_When_Private_Key_Is_Null()
        {
            Action action = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), null);

            action.Should().Throw<ArgumentNullException>();
        }

        [DataRow(31)]
        [DataRow(33)]
        [TestMethod]
        public void Ctor_Should_Throw_When_Public_Key_Has_Invalid_Length(int keyLength)
        {
            Action action = () => new Ed25519Algorithm(new byte[keyLength]);

            action.Should().Throw<ArgumentException>();
        }

        [DataRow(31)]
        [DataRow(33)]
        [TestMethod]
        public void Ctor_Should_Throw_When_Private_Key_Has_Invalid_Length(int keyLength)
        {
            Action action = () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), new byte[keyLength]);

            action.Should().Throw<ArgumentException>();
        }

        [TestMethod]
        public void Ctor_Should_Throw_When_Keys_Do_Not_Match()
        {
            Action action = static () => new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), new byte[32]);

            action.Should().Throw<ArgumentException>();
        }

        [TestMethod]
        public void Sign_Should_Throw_When_Private_Key_Is_Missing()
        {
            var algorithm = new Ed25519Algorithm(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1));

            Action action = () => algorithm.Sign(null, []);

            action.Should().Throw<InvalidOperationException>();
        }

        [TestMethod]
        public void Algorithm_Should_Copy_Private_Key()
        {
            var publicKey = FromHex(TestData.Rfc8032Ed25519PublicKeyVector1);
            var privateKey = FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1);
            var algorithm = new Ed25519Algorithm(publicKey, privateKey);
            Array.Clear(privateKey, 0, privateKey.Length);

            var signature = algorithm.Sign(null, []);

            signature.Should().Equal(FromHex(TestData.Rfc8032Ed25519SignatureVector1));
        }

        [TestMethod]
        public void Algorithm_Should_Copy_Public_Key()
        {
            var publicKey = FromHex(TestData.Rfc8032Ed25519PublicKeyVector1);
            var algorithm = new Ed25519Algorithm(publicKey);
            Array.Clear(publicKey, 0, publicKey.Length);

            algorithm.Verify([], FromHex(TestData.Rfc8032Ed25519SignatureVector1)).Should().BeTrue();
        }

        [DataRow("HS256")]
        [DataRow("eddsa")]
        [DataRow("13")]
        [TestMethod]
        public void Factory_Should_Throw_When_Algorithm_Is_Not_EdDSA(string algorithm)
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
        public void Jwt_Should_Roundtrip()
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
        }

        [TestMethod]
        public void Jwt_Should_Reject_Tampering()
        {
            var token = JwtBuilder.Create()
                                  .WithAlgorithmFactory(new EdDSAAlgorithmFactory(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1), FromHex(TestData.Rfc8032Ed25519PrivateKeyVector1)))
                                  .AddClaim("sub", "alice")
                                  .Encode();
            var decoder = JwtBuilder.Create()
                                    .WithAlgorithmFactory(new EdDSAAlgorithmFactory(FromHex(TestData.Rfc8032Ed25519PublicKeyVector1)))
                                    .MustVerifySignature();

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
