using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Exceptions;
using JWT.Serializers;
using JWT.Tests.Models;
using JWT.Tests.Stubs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;

using static JWT.Internal.EncodingHelper;

namespace JWT.Tests
{
    [TestClass]
    public class JwtValidatorTests
    {
        [DataRow("exp", "\"NaN\"")]
        [DataRow("exp", "\"Infinity\"")]
        [DataRow("exp", "\"9999999999\"")]
        [DataRow("exp", "null")]
        [DataRow("exp", "true")]
        [DataRow("exp", "[]")]
        [DataRow("exp", "{}")]
        [DataRow("nbf", "\"NaN\"")]
        [DataRow("nbf", "\"Infinity\"")]
        [DataRow("nbf", "\"9999999999\"")]
        [DataRow("nbf", "null")]
        [DataRow("nbf", "true")]
        [DataRow("nbf", "[]")]
        [DataRow("nbf", "{}")]
        [DataRow("iat", "\"NaN\"")]
        [DataRow("iat", "\"Infinity\"")]
        [DataRow("iat", "\"9999999999\"")]
        [DataRow("iat", "null")]
        [DataRow("iat", "true")]
        [DataRow("iat", "[]")]
        [DataRow("iat", "{}")]
        [TestMethod]
        public void TryValidate_Should_Reject_NonNumeric_Date_Claim_With_JsonNetSerializer(string claim, string value)
        {
            // Arrange
            var serializer = new JsonNetSerializer();
            var payload = $$"""{"{{claim}}":{{value}}}""";

            // Act & Assert
            AssertRejectsNonNumericDateClaim(serializer, claim, payload);
        }

#if NET462_OR_GREATER || NET6_0_OR_GREATER || NETSTANDARD2_0_OR_GREATER
        [DataRow("exp", "\"NaN\"")]
        [DataRow("exp", "\"Infinity\"")]
        [DataRow("exp", "\"9999999999\"")]
        [DataRow("exp", "null")]
        [DataRow("exp", "true")]
        [DataRow("exp", "[]")]
        [DataRow("exp", "{}")]
        [DataRow("nbf", "\"NaN\"")]
        [DataRow("nbf", "\"Infinity\"")]
        [DataRow("nbf", "\"9999999999\"")]
        [DataRow("nbf", "null")]
        [DataRow("nbf", "true")]
        [DataRow("nbf", "[]")]
        [DataRow("nbf", "{}")]
        [DataRow("iat", "\"NaN\"")]
        [DataRow("iat", "\"Infinity\"")]
        [DataRow("iat", "\"9999999999\"")]
        [DataRow("iat", "null")]
        [DataRow("iat", "true")]
        [DataRow("iat", "[]")]
        [DataRow("iat", "{}")]
        [TestMethod]
        public void TryValidate_Should_Reject_NonNumeric_Date_Claim_With_SystemTextSerializer(string claim, string value)
        {
            // Arrange
            var serializer = new SystemTextSerializer();
            var payload = $$"""{"{{claim}}":{{value}}}""";

            // Act & Assert
            AssertRejectsNonNumericDateClaim(serializer, claim, payload);
        }
#endif

        [DataRow("exp", 9999999999D)]
        [DataRow("exp", 9999999999.5D)]
        [DataRow("nbf", 0D)]
        [DataRow("nbf", 0.5D)]
        [DataRow("iat", 0D)]
        [DataRow("iat", 0.5D)]
        [TestMethod]
        public void TryValidate_Should_Accept_Numeric_Date_Claim_With_JsonNetSerializer(string claim, double value)
        {
            // Arrange
            var serializer = new JsonNetSerializer();
            var payload = $$"""{"{{claim}}":{{value.ToString(CultureInfo.InvariantCulture)}}}""";

            // Act & Assert
            AssertAcceptsNumericDateClaim(serializer, payload);
        }

#if NET462_OR_GREATER || NET6_0_OR_GREATER || NETSTANDARD2_0_OR_GREATER
        [DataRow("exp", 9999999999D)]
        [DataRow("exp", 9999999999.5D)]
        [DataRow("nbf", 0D)]
        [DataRow("nbf", 0.5D)]
        [DataRow("iat", 0D)]
        [DataRow("iat", 0.5D)]
        [TestMethod]
        public void TryValidate_Should_Accept_Numeric_Date_Claim_With_SystemTextSerializer(string claim, double value)
        {
            // Arrange
            var serializer = new SystemTextSerializer();
            var payload = $$"""{"{{claim}}":{{value.ToString(CultureInfo.InvariantCulture)}}}""";

            // Act & Assert
            AssertAcceptsNumericDateClaim(serializer, payload);
        }
#endif

        private static void AssertRejectsNonNumericDateClaim(IJsonSerializer serializer, string claim, string payload)
        {
            // Arrange
            var validator = new JwtValidator(serializer, new UtcDateTimeProvider());

            // Act
            var valid = validator.TryValidate(payload, "signature", "signature", out var ex);

            // Assert
            valid.Should().BeFalse();
            ex.Should().BeOfType<SignatureVerificationException>()
              .Which.Message.Should().Be($"Claim '{claim}' must be a number.");
        }

        private static void AssertAcceptsNumericDateClaim(IJsonSerializer serializer, string payload)
        {
            // Arrange
            var validator = new JwtValidator(serializer, new UtcDateTimeProvider());

            // Act
            var valid = validator.TryValidate(payload, "signature", "signature", out var ex);

            // Assert
            valid.Should().BeTrue();
            ex.Should().BeNull();
        }

        [DataRow("exp", Double.NaN)]
        [DataRow("exp", Double.PositiveInfinity)]
        [DataRow("exp", Double.NegativeInfinity)]
        [DataRow("nbf", Double.NaN)]
        [DataRow("nbf", Double.PositiveInfinity)]
        [DataRow("nbf", Double.NegativeInfinity)]
        [TestMethod]
        public void TryValidate_Should_Reject_NonFinite_Date_Claim(string claim, double value)
        {
            // Arrange
            var serializer = new Mock<IJsonSerializer>();
            serializer.Setup(s => s.Deserialize(typeof(Dictionary<string, object>), It.IsAny<string>()))
                      .Returns(new Dictionary<string, object> { { claim, value } });
            var validator = new JwtValidator(serializer.Object, new UtcDateTimeProvider());

            // Act
            var valid = validator.TryValidate("{}", "signature", "signature", out var ex);

            // Assert
            valid.Should().BeFalse();
            ex.Should().BeOfType<SignatureVerificationException>();
        }

        [TestMethod]
        public void TryValidate_Should_Reject_Enum_Date_Claim()
        {
            // Arrange
            var serializer = new Mock<IJsonSerializer>();
            serializer.Setup(s => s.Deserialize(typeof(Dictionary<string, object>), It.IsAny<string>()))
                      .Returns(new Dictionary<string, object> { { "exp", DayOfWeek.Monday } });
            var validator = new JwtValidator(serializer.Object, new UtcDateTimeProvider());

            // Act
            var valid = validator.TryValidate("{}", "signature", "signature", out var ex);

            // Assert
            valid.Should().BeFalse();
            ex.Should().BeOfType<SignatureVerificationException>()
              .Which.Message.Should().Be("Claim 'exp' must be a number.");
        }

        [DataRow((byte)0)]
        [DataRow((sbyte)0)]
        [DataRow((short)0)]
        [DataRow((ushort)0)]
        [DataRow(0)]
        [DataRow(0U)]
        [DataRow(0L)]
        [DataRow(0UL)]
        [DataRow(0F)]
        [DataRow(0D)]
        [DynamicData(nameof(GetDecimalNumericType))]
        [TestMethod]
        public void TryValidate_Should_Accept_Numeric_Date_Claim_Types(object value)
        {
            // Arrange
            var serializer = new Mock<IJsonSerializer>();
            serializer.Setup(s => s.Deserialize(typeof(Dictionary<string, object>), It.IsAny<string>()))
                      .Returns(new Dictionary<string, object> { { "nbf", value } });
            var validator = new JwtValidator(serializer.Object, new UtcDateTimeProvider());

            // Act
            var valid = validator.TryValidate("{}", "signature", "signature", out var ex);

            // Assert
            valid.Should().BeTrue();
            ex.Should().BeNull();
        }

        private static IEnumerable<object[]> GetDecimalNumericType()
        {
            yield return new object[] { 0M };
        }

        [TestMethod]
        public void Ctor_Should_Throw_Exception_When_Serializer_Is_Null()
        {
            var dateTimeProvider = new UtcDateTimeProvider();

            Action action = () => new JwtValidator(null, dateTimeProvider);

            action.Should()
                  .Throw<ArgumentNullException>("because the serializer must not be null");
        }

        [TestMethod]
        public void Ctor_Should_Throw_Exception_When_DateTimeProvider_Is_Null()
        {
            var serializer = CreateSerializer();

            Action action = () => new JwtValidator(serializer, null);

            action.Should()
                  .Throw<ArgumentException>("because the DateTime provider must not be null");
        }

        [TestMethod]
        public void Ctor_Should_Throw_Exception_When_ValidationParameters_Are_Null()
        {
            var serializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();

            Action action = () => new JwtValidator(serializer, dateTimeProvider, null);

            action.Should()
                  .Throw<ArgumentException>("because the validation parameters must not be null");
        }


        [DataRow(null, null, null)]
        [DataRow("", null, null)]
        [DataRow("{}", null, null)]
        [DataRow("{}", TestData.Token, null)]
        [DataRow("{}", TestData.Token, "")]
        [TestMethod]
        public void Validate_Should_Throw_Exception_When_Argument_Is_Null_Or_Empty(string payloadJson, string decodedCrypto, string decodedSignature)
        {
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();
            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);

            Action action = () => jwtValidator.Validate(payloadJson, decodedCrypto, decodedSignature);

            action.Should()
                  .Throw<ArgumentException>("because the JWT argument must not be null or empty");
        }

        [TestMethod]
        public void Validate_Should_Throw_Exception_When_Signature_Is_Invalid()
        {
            const string token = TestData.Token;
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();

            var jwt = new JwtParts(token);
            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            ++signatureData[0]; // malformed signature
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);

            Action action = () => jwtValidator.Validate(payloadJson, decodedCrypto, decodedSignature);

            action.Should()
                  .Throw<SignatureVerificationException>("because signature is invalid");
        }

#if NET8_0_OR_GREATER
        [TestMethod]
        public void Validate_Should_Sign_With_Each_Key_Once_When_Signature_Is_Invalid()
        {
            var alg = new CountingHMACSHA256Algorithm();
            var keys = new[] { GetBytes(TestData.Secret), GetBytes(TestData.Secret2) };
            var bytesToSign = GetBytes("header.payload");
            var signature = new byte[32];
            var expectedSignatures = Array.ConvertAll(keys, key => Convert.ToBase64String(new HMACSHA256Algorithm().Sign(key, bytesToSign)));
            var jwtValidator = new JwtValidator(CreateSerializer(), new UtcDateTimeProvider());

            Action action = () => jwtValidator.Validate("{}", alg, keys, bytesToSign, signature);

            action.Should()
                  .Throw<SignatureVerificationException>("because signature is invalid")
                  .Which.Received.Should()
                  .Be(String.Join(",", expectedSignatures), "because the exception must list the signature of every key");
            alg.SignCount.Should()
               .Be(keys.Length, "because each key must be signed only once");
        }
#endif

        [TestMethod]
        public void Validate_Should_Not_Throw_Exception_When_Crypto_Matches_Signature()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();

            var jwt = new JwtParts(TestData.Token);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            jwtValidator.Validate(payloadJson, decodedCrypto, decodedSignature);
        }

        [DataRow(null, null, null)]
        [DataRow("", null, null)]
        [DataRow("{}", null, null)]
        [DataRow("{}", TestData.Token, null)]
        [DataRow("{}", TestData.Token, "")]
        [TestMethod]
        public void TryValidate_Should_Return_False_And_Exception_Not_Null_When_Argument_Is_Null_Or_Empty(string payloadJson, string decodedCrypto, string decodedSignature)
        {
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();
            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);

            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeFalse("because token should be invalid");

            ex.Should()
              .NotBeNull("because invalid token should thrown exception");
        }

        [TestMethod]
        public void TryValidate_Should_Return_False_And_Exception_Not_Null_When_Signature_Is_Not_Valid()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();

            var jwt = new JwtParts(TestData.Token);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            ++signatureData[0]; // malformed signature
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeFalse("because token should be invalid");

            ex.Should()
              .NotBeNull("because invalid token should thrown exception");
        }

        [TestMethod]
        public void TryValidate_Should_Return_True_And_Exception_Null_When_Crypto_Signature_Is_Valid()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();

            var jwt = new JwtParts(TestData.Token);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeTrue("because token should be valid");

            ex.Should()
              .BeNull("because valid token should not throw exception: {0}", ex?.Message);
        }

        [TestMethod]
        public void TryValidate_Should_Return_False_And_Exception_Not_Null_When_Token_Is_Expired()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp));

            var jwt = new JwtParts(TestData.TokenWithExp);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeFalse("because token should be invalid");

            ex.Should()
              .NotBeNull("because invalid token should thrown exception");

            ex.Should()
              .BeOfType(typeof(TokenExpiredException), "because expired token should thrown TokenExpiredException");
        }

        [TestMethod]
        public void TryValidate_Should_Return_True_And_Exception_Null_When_Token_Is_Not_Expired()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp - 1));

            var jwt = new JwtParts(TestData.TokenWithExp);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeTrue("because token should be valid");

            ex.Should()
              .BeNull("because valid token should not throw exception");
        }

        [TestMethod]
        public void TryValidate_Should_Return_True_And_Exception_Null_When_Token_Is_Expired_But_Validator_Has_Time_Margin()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp));
            var valParams = ValidationParameters.Default.With(p => p.TimeMargin = 1);

            var jwt = new JwtParts(TestData.TokenWithExp);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider, valParams);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            ex.Should()
              .BeNull("because valid token should not throw exception: {0}", ex?.Message);

            isValid.Should()
                   .BeTrue("because token should be valid");
        }

        [TestMethod]
        public void TryValidate_Should_Return_False_And_Exception_Not_Null_When_Token_Is_Not_Yet_Usable()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp - 1));

            var jwt = new JwtParts(TestData.TokenWithNbf);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeFalse("because token should be invalid");

            ex.Should()
              .NotBeNull("because invalid token should thrown exception")
              .And.BeOfType(typeof(TokenNotYetValidException), "because not yet usable token should thrown TokenNotYetValidException");
        }

        [TestMethod]
        public void TryValidate_Should_Return_True_And_Exception_Null_When_Token_Is_Usable()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp));

            var jwt = new JwtParts(TestData.TokenWithNbf);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            isValid.Should()
                   .BeTrue("because token should be valid");

            ex.Should()
              .BeNull("because valid token should not throw exception");
        }

        [TestMethod]
        public void TryValidate_Should_Return_True_And_Exception_Null_When_Token_Is_Not_Yet_Valid_But_Validator_Has_Time_Margin()
        {
            var urlEncoder = new JwtBase64UrlEncoder();
            var jsonSerializer = CreateSerializer();
            var dateTimeProvider = new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(TestData.TokenTimestamp - 1));
            var valParams = ValidationParameters.Default.With(p => p.TimeMargin = 1);

            var jwt = new JwtParts(TestData.TokenWithNbf);

            var payloadJson = GetString(urlEncoder.Decode(jwt.Payload));

            var crypto = urlEncoder.Decode(jwt.Signature);
            var decodedCrypto = Convert.ToBase64String(crypto);

            var alg = new HMACSHA256Algorithm();
            var bytesToSign = GetBytes(String.Concat(jwt.Header, ".", jwt.Payload));
            var signatureData = alg.Sign(GetBytes(TestData.Secret), bytesToSign);
            var decodedSignature = Convert.ToBase64String(signatureData);

            var jwtValidator = new JwtValidator(jsonSerializer, dateTimeProvider, valParams);
            var isValid = jwtValidator.TryValidate(payloadJson, decodedCrypto, decodedSignature, out var ex);

            ex.Should()
              .BeNull("because valid token should not throw exception: {0}", ex?.Message);

            isValid.Should()
                   .BeTrue("because token should be valid");

        }

        [TestMethod]
        public void TryValidate_Should_Not_Validate_NotBefore_When_Validation_Is_Disabled()
        {
            var validator = new JwtValidator(
                CreateSerializer(),
                new UtcDateTimeProvider(),
                new ValidationParameters { ValidateNotBeforeTime = false });

            var isValid = validator.TryValidate("{\"nbf\":9999999999}", "signature", "signature", out var ex);

            isValid.Should().BeTrue();
            ex.Should().BeNull();
        }

        [TestMethod]
        public void TryValidate_Should_Not_Validate_IssuedAt_When_Validation_Is_Disabled()
        {
            var validator = new JwtValidator(
                CreateSerializer(),
                new UtcDateTimeProvider(),
                new ValidationParameters { ValidateIssuedTime = false });

            var isValid = validator.TryValidate("{\"iat\":9999999999}", "signature", "signature", out var ex);

            isValid.Should().BeTrue();
            ex.Should().BeNull();
        }

        [TestMethod]
        public void TryValidate_Should_Reject_IssuedAt_In_The_Future()
        {
            var validator = new JwtValidator(
                CreateSerializer(),
                new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(100)),
                new ValidationParameters { ValidateExpirationTime = false, ValidateNotBeforeTime = false });

            var isValid = validator.TryValidate("{\"iat\":101}", "signature", "signature", out var ex);

            isValid.Should().BeFalse();
            ex.Should().BeOfType<SignatureVerificationException>()
              .Which.Message.Should().Be("Token was issued in the future.");
        }

        [TestMethod]
        public void TryValidate_Should_Accept_IssuedAt_Within_Time_Margin()
        {
            var validator = new JwtValidator(
                CreateSerializer(),
                new StaticDateTimeProvider(DateTimeOffset.FromUnixTimeSeconds(100)),
                new ValidationParameters
                {
                    ValidateExpirationTime = false,
                    ValidateNotBeforeTime = false,
                    TimeMargin = 1
                });

            var isValid = validator.TryValidate("{\"iat\":101}", "signature", "signature", out var ex);

            isValid.Should().BeTrue();
            ex.Should().BeNull();
        }

        [TestMethod]
        public void ValidationParameters_Ctor_Should_Set_All_Validation_To_True()
        {
            var valParams = new ValidationParameters();

            valParams.ValidateSignature.Should()
                     .BeTrue("because ValidationParameters constructor should set ValidateSignature to true");
            valParams.ValidateExpirationTime.Should()
                     .BeTrue("because ValidationParameters constructor should set ValidateExpirationTime to true");
            valParams.ValidateIssuedTime.Should()
                     .BeTrue("because ValidationParameters constructor should set ValidateIssuedTime to true");
            valParams.ValidateNotBeforeTime.Should()
                     .BeTrue("because ValidationParameters constructor should set ValidateNotBeforeTime to true");
            valParams.TimeMargin.Should()
                     .Be(0, "because ValidationParameters constructor should set TimeMargin to 0");
        }

        [TestMethod]
        public void ValidationParameters_Ctor_Should_Allow_Default_Values_To_Be_Overriden()
        {
            var valParams = new ValidationParameters
            {
                ValidateSignature = false,
                ValidateExpirationTime = false,
                ValidateIssuedTime = false,
                ValidateNotBeforeTime = false,
                TimeMargin = 300
            };

            valParams.ValidateSignature.Should()
                     .BeFalse("because ValidationParameters constructor should allow ValidateSignature to be overridden");
            valParams.ValidateExpirationTime.Should()
                     .BeFalse("because ValidationParameters constructor should allow ValidateExpirationTime to be overridden");
            valParams.ValidateIssuedTime.Should()
                     .BeFalse("because ValidationParameters constructor should allow ValidateIssuedTime to be overridden");
            valParams.ValidateNotBeforeTime.Should()
                     .BeFalse("because ValidationParameters constructor should allow ValidateNotBeforeTime to be overridden");
            valParams.TimeMargin.Should()
                     .Be(300, "because ValidationParameters constructor should allow TimeMargin to be overridden");
        }

        [TestMethod]
        public void ValidationParameters_Default_Should_Set_All_Validation_To_True()
        {
            var valParams = ValidationParameters.Default;

            valParams.ValidateSignature.Should()
                     .BeTrue("because ValidationParameters.Default should set ValidateSignature to true");
            valParams.ValidateExpirationTime.Should()
                     .BeTrue("because ValidationParameters.Default should set ValidateExpirationTime to true");
            valParams.ValidateIssuedTime.Should()
                     .BeTrue("because ValidationParameters.Default should set ValidateIssuedTime to true");
            valParams.ValidateNotBeforeTime.Should()
                     .BeTrue("because ValidationParameters.Default should set ValidateNotBeforeTime to true");
            valParams.TimeMargin.Should()
                     .Be(0, "because ValidationParameters.Default should set TimeMargin to 0");
        }

        [TestMethod]
        public void ValidationParameters_None_Should_Set_All_Validation_To_False()
        {
            var valParams = ValidationParameters.None;

            valParams.ValidateSignature.Should()
                     .BeFalse("because ValidationParameters.None should set ValidateSignature to false");
            valParams.ValidateExpirationTime.Should()
                     .BeFalse("because ValidationParameters.DefaNoneult should set ValidateExpirationTime to false");
            valParams.ValidateIssuedTime.Should()
                     .BeFalse("because ValidationParameters.None should set ValidateIssuedTime to false");
            valParams.ValidateNotBeforeTime.Should()
                     .BeFalse("because ValidationParameters.None should set ValidateNotBeforeTime to false");
            valParams.TimeMargin.Should()
                     .Be(0, "because ValidationParameters.Default should set TimeMargin to 0");
        }

        private static IJsonSerializer CreateSerializer() =>
            new DefaultJsonSerializerFactory().Create();

#if NET8_0_OR_GREATER
        // Counts signing through both the span and the array overloads
        private sealed class CountingHMACSHA256Algorithm : HMACSHAAlgorithm
        {
            private readonly HMACSHA256Algorithm _algorithm = new HMACSHA256Algorithm();

            public int SignCount { get; private set; }

            public override string Name => _algorithm.Name;

            public override HashAlgorithmName HashAlgorithmName => _algorithm.HashAlgorithmName;

            internal override bool TrySign(ReadOnlySpan<byte> key, ReadOnlySpan<byte> bytesToSign, Span<byte> destination, out int bytesWritten)
            {
                this.SignCount++;
                return _algorithm.TrySign(key, bytesToSign, destination, out bytesWritten);
            }

            protected override HMAC CreateAlgorithm(byte[] key)
            {
                this.SignCount++;
                return new HMACSHA256(key);
            }
        }
#endif
    }
}
