using System;
using System.Threading.Tasks;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Tests.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Net.Http.Headers;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Extensions.AspNetCore.Tests
{
    [TestClass]
    public class AuthenticationBuilderExtensionsIntegrationTests
    {
        [TestMethod]
        public async Task AddJwt_With_AlgorithmFactory_After_AddJwtEncoder_Should_Authenticate_With_Its_Own_AlgorithmFactory()
        {
            // Arrange
            var token = JwtBuilder.Create()
                .WithAlgorithm(new HMACSHA512Algorithm())
                .WithSecret(TestData.Secret)
                .AddClaim("sub", "alice")
                .Encode();

            using var host = CreateHost(static services =>
            {
                services.AddJwtEncoder<HMACSHA256Algorithm>();
                services.AddAuthentication()
                    .AddJwt<HMACSHAAlgorithmFactory>(static options => options.Keys = TestData.Secrets);
            });

            // Act
            var result = await AuthenticateAsync(host, token);

            // Assert
            result.Succeeded.Should().BeTrue();
            result.Failure.Should().BeNull();
        }

        private static IHost CreateHost(Action<IServiceCollection> configureServices) =>
            new HostBuilder()
                .ConfigureServices(configureServices)
                .Build();

        private static Task<AuthenticateResult> AuthenticateAsync(IHost host, string token)
        {
            var context = new DefaultHttpContext
            {
                RequestServices = host.Services
            };
            context.Request.Headers[HeaderNames.Authorization] = $"{JwtAuthenticationDefaults.AuthenticationScheme} {token}";

            return context.AuthenticateAsync(JwtAuthenticationDefaults.AuthenticationScheme);
        }
    }
}