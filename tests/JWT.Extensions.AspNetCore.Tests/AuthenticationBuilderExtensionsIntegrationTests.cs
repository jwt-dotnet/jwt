using System.Threading.Tasks;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Tests.Models;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Extensions.AspNetCore.Tests
{
    [TestClass]
    public class AuthenticationBuilderExtensionsIntegrationTests : AuthenticationIntegrationTestsBase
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