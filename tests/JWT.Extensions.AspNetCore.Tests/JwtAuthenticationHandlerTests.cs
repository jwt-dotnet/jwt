using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using FluentAssertions;
using JWT.Extensions.AspNetCore.Factories;
using JWT.Serializers;
using JWT.Tests.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;

namespace JWT.Extensions.AspNetCore.Tests
{
    [TestClass]
    public class JwtAuthenticationHandlerTests
    {
        [TestMethod]
        public async Task HandleAuthenticateAsync_Should_Return_Success_When_Token_Is_Valid()
        {
            // Arrange
            const string scheme= JwtAuthenticationDefaults.AuthenticationScheme;
            const string header = TestData.TokenByAsymmetricAlgorithm;
            
            var handler = await CreateHandler($"{scheme} {header}");

            // Act
            var result = await handler.AuthenticateAsync();

            // Assert
            result.Succeeded.Should().BeTrue();
            result.Ticket.Should().NotBeNull();
            result.Failure.Should().BeNull();

            result.Principal.Should().NotBeNull().And.BeOfType<ClaimsPrincipal>();
            result.Principal.Identity.Should().NotBeNull().And.BeOfType<ClaimsIdentity>();
        }

        [DynamicData(nameof(GetUnhappyPathCases))]
        [TestMethod]
        public async Task HandleAuthenticateAsync_Should_Return_Expected_Result_For_Unhappy_Path(
            string header,
            bool expectedNone,
            bool expectedFailure)
        {
            // Arrange
            var handler = await CreateHandler(header);

            // Act
            var result = await handler.AuthenticateAsync();

            // Assert
            result.None.Should().Be(expectedNone);
            result.Succeeded.Should().BeFalse();
            if (expectedFailure)
                result.Failure.Should().NotBeNull();
            else
                result.Failure.Should().BeNull();

            result.Ticket.Should().BeNull();
            result.Principal.Should().BeNull();
        }

        private static IEnumerable<object[]> GetUnhappyPathCases()
        {
            const string scheme = JwtAuthenticationDefaults.AuthenticationScheme;
            return new[]
            {
                new object[] { $"{scheme} ", true, false },
                new object[] { $"{scheme} {TestData.TokenWithIncorrectSignature}", false, true },
                new object[] { "invalid-scheme token", true, false }
            };
        }

        private static async Task<JwtAuthenticationHandler> CreateHandler(string header)
        {
            var serializer = CreateSerializer();
            var dateTimeProvider = new UtcDateTimeProvider();
            var urlEncoder = new JwtBase64UrlEncoder();
            var jwtValidator = new JwtValidator(serializer, dateTimeProvider);
            var decoder = new JwtDecoder(serializer, jwtValidator, urlEncoder, TestData.RS256Algorithm);

            var options = new JwtAuthenticationOptions
            {
                Keys = null,
                VerifySignature = true
            };
            var optionsMonitor = new Mock<IOptionsMonitor<JwtAuthenticationOptions>>(MockBehavior.Strict);
            optionsMonitor.Setup(m => m.Get(It.IsAny<string>())).Returns(options);
            optionsMonitor.Setup(m => m.CurrentValue).Returns(options);

            var loggerFactory = NullLoggerFactory.Instance;
            var encoder = UrlEncoder.Default;
            var handler = CreateAuthenticationHandler(
                decoder,
                new ClaimsIdentityFactory(optionsMonitor.Object),
                new DefaultTicketFactory(),
                optionsMonitor.Object,
                loggerFactory,
                encoder);

            var scheme = new AuthenticationScheme(JwtAuthenticationDefaults.AuthenticationScheme, JwtAuthenticationDefaults.AuthenticationScheme, typeof(JwtAuthenticationHandler));
            var context = new DefaultHttpContext
            {
                Request =
                {
                    Headers =
                    {
                        [HeaderNames.Authorization] = header
                    }
                }
            };

            await handler.InitializeAsync(scheme, context);
            return handler;
        }

        private static JwtAuthenticationHandler CreateAuthenticationHandler(
            IJwtDecoder decoder,
            IIdentityFactory identityFactory,
            ITicketFactory ticketFactory,
            IOptionsMonitor<JwtAuthenticationOptions> optionsMonitor,
            ILoggerFactory loggerFactory,
            UrlEncoder encoder)
        {
#if NET8_0_OR_GREATER
            return new JwtAuthenticationHandler(decoder, identityFactory, ticketFactory, optionsMonitor, loggerFactory, encoder);
#else
            return new JwtAuthenticationHandler(decoder, identityFactory, ticketFactory, optionsMonitor, loggerFactory, encoder, new SystemClock());
#endif
        }

        private static IJsonSerializer CreateSerializer() =>
            new DefaultJsonSerializerFactory().Create();
    }
}
