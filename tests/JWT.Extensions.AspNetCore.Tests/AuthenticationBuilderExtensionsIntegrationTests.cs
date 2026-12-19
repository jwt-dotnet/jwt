using System;
using System.Threading.Tasks;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Exceptions;
using JWT.Tests.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;
#if NET8_0_OR_GREATER
using Microsoft.Extensions.Time.Testing;
#endif

namespace JWT.Extensions.AspNetCore.Tests
{
    [TestClass]
    public class AuthenticationBuilderExtensionsIntegrationTests : AuthenticationIntegrationTestsBase
    {
        [TestMethod]
        public async Task AuthenticateAsync_Should_Keep_RequestServices_Alive_Until_Event_Completes()
        {
            // Arrange
            var resume = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new HMACSHA256Algorithm())
                                  .WithSecret(TestData.Secret)
                                  .Encode();
            using var host = CreateHost(builder =>
                builder.AddJwt<HMACSHAAlgorithmFactory>(options =>
                {
                    options.Keys = TestData.Secrets;
                    options.Events.OnSuccessfulTicket = async context =>
                    {
                        await resume.Task;
                        context.Context.RequestServices.GetRequiredService<IDateTimeProvider>().Should().NotBeNull();
                        return AuthenticateResult.Success(context.Ticket);
                    };
                }));

            // Act
            var authentication = AuthenticateAsync(host, JwtAuthenticationDefaults.AuthenticationScheme, token);
            resume.SetResult(true);
            var result = await authentication;

            // Assert
            result.Succeeded.Should().BeTrue();
        }

#if NET8_0_OR_GREATER
        [TestMethod]
        public async Task AddJwt_Should_Validate_Expiration_Using_Registered_TimeProvider()
        {
            // Arrange
            // Act
            var expired = await ValidateExpirationAsync(static builder =>
            {
                builder.Services.AddSingleton<IAlgorithmFactory, HMACSHAAlgorithmFactory>();
                builder.AddJwt(static options => options.Keys = TestData.Secrets);
            });

            // Assert
            expired.Succeeded.Should().BeFalse();
            expired.Failure.Should().BeOfType<TokenExpiredException>();
        }

        [TestMethod]
        public async Task AddJwtT_Should_Validate_Expiration_Using_Registered_TimeProvider()
        {
            // Arrange
            // Act
            var expired = await ValidateExpirationAsync(static builder =>
                builder.AddJwt<HMACSHAAlgorithmFactory>(static options => options.Keys = TestData.Secrets));

            // Assert
            expired.Succeeded.Should().BeFalse();
            expired.Failure.Should().BeOfType<TokenExpiredException>();
        }
#else
        [TestMethod]
        public async Task AddJwt_Should_Validate_Expiration_Using_Registered_Clock()
        {
            // Arrange
            // Act
            var expired = await ValidateExpirationAsync(static builder =>
            {
                builder.Services.AddSingleton<IAlgorithmFactory, HMACSHAAlgorithmFactory>();
                builder.AddJwt(static options => options.Keys = TestData.Secrets);
            });

            // Assert
            expired.Succeeded.Should().BeFalse();
            expired.Failure.Should().BeOfType<TokenExpiredException>();
        }

        [TestMethod]
        public async Task AddJwtT_Should_Validate_Expiration_Using_Registered_Clock()
        {
            // Arrange
            // Act
            var expired = await ValidateExpirationAsync(static builder =>
                builder.AddJwt<HMACSHAAlgorithmFactory>(static options => options.Keys = TestData.Secrets));

            // Assert
            expired.Succeeded.Should().BeFalse();
            expired.Failure.Should().BeOfType<TokenExpiredException>();
        }
#endif

        private static async Task<AuthenticateResult> ValidateExpirationAsync(Action<AuthenticationBuilder> configure)
        {
            // Arrange
            var now = DateTimeOffset.FromUnixTimeSeconds(1700000000);
#if NET8_0_OR_GREATER
            var clock = new FakeTimeProvider(now);
#else
            var clock = new Mock<ISystemClock>();
            clock.Setup(x => x.UtcNow).Returns(() => now);
#endif
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new HMACSHA256Algorithm())
                                  .WithSecret(TestData.Secret)
                                  .AddClaim("exp", now.AddMinutes(1).ToUnixTimeSeconds())
                                  .Encode();

            using var host = CreateHost(builder =>
            {
#if NET8_0_OR_GREATER
                builder.Services.AddSingleton<TimeProvider>(clock);
#else
                builder.Services.AddSingleton<ISystemClock>(clock.Object);
#endif
                configure(builder);
            });

            // Act
            var valid = await AuthenticateAsync(host, JwtAuthenticationDefaults.AuthenticationScheme, token);
            valid.Succeeded.Should().BeTrue();

            // Act
#if NET8_0_OR_GREATER
            clock.Advance(TimeSpan.FromMinutes(2));
#else
            now = now.AddMinutes(2);
#endif
            var expired = await AuthenticateAsync(host, JwtAuthenticationDefaults.AuthenticationScheme, token);

            return expired;
        }

        [TestMethod]
        public void AddJwt_Should_Preserve_Registered_DateTimeProvider()
        {
            // Arrange
            var provider = Mock.Of<IDateTimeProvider>();

            // Act
            using var host = CreateHost(builder =>
            {
                builder.Services.AddSingleton(provider);
                builder.AddJwt();
            });

            // Assert
            host.Services.GetRequiredService<IDateTimeProvider>().Should().BeSameAs(provider);
        }

        [TestMethod]
        public void AddJwtOfT_Should_Preserve_Registered_DateTimeProvider()
        {
            // Arrange
            var provider = Mock.Of<IDateTimeProvider>();

            // Act
            using var host = CreateHost(builder =>
            {
                builder.Services.AddSingleton(provider);
                builder.AddJwt<HMACSHAAlgorithmFactory>();
            });

            // Assert
            host.Services.GetRequiredService<IDateTimeProvider>().Should().BeSameAs(provider);
        }

#if NET8_0_OR_GREATER
        [TestMethod]
        public void AddJwt_Should_Use_System_TimeProvider_By_Default()
        {
            // Arrange
            using var host = CreateHost(static builder => builder.AddJwt());
            var registeredTimeProvider = host.Services.GetRequiredService<TimeProvider>();
            var dateTimeProvider = host.Services.GetRequiredService<IDateTimeProvider>();

            // Act
            var now = dateTimeProvider.GetNow();

            // Assert
            registeredTimeProvider.Should().BeSameAs(TimeProvider.System);
            now.Should().BeCloseTo(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5));
        }
#endif

        [TestMethod]
        public async Task AddJwt_With_AlgorithmFactory_After_AddJwtEncoder_Should_Authenticate_With_Its_Own_AlgorithmFactory()
        {
            // Arrange
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new HMACSHA512Algorithm())
                                  .WithSecret(TestData.Secret)
                                  .AddClaim("sub", "alice")
                                  .Encode();

            using var host = CreateHost(static builder =>
            {
                builder.Services.AddJwtEncoder<HMACSHA256Algorithm>();
                builder.AddJwt<HMACSHAAlgorithmFactory>(static options => options.Keys = TestData.Secrets);
            });

            // Act
            var result = await AuthenticateAsync(host, JwtAuthenticationDefaults.AuthenticationScheme, token);

            // Assert
            result.Succeeded.Should().BeTrue();
            result.Failure.Should().BeNull();
        }
    }
}
