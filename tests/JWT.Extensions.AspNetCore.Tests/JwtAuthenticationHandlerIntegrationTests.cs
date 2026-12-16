using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Mime;
using System.Threading;
using System.Threading.Tasks;
using AutoFixture;
using FluentAssertions;
using JWT.Algorithms;
using JWT.Serializers;
using JWT.Tests.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace JWT.Extensions.AspNetCore.Tests
{
    [TestClass]
    public class JwtAuthenticationHandlerIntegrationTests
    {
        private static CancellationToken _cancellationToken;
        private static readonly Fixture _fixture = new Fixture();
        private static IHost _host;

        private HttpClient _client;

        [ClassInitialize]
        public static void ClassInitialize(TestContext context)
        {
            _cancellationToken = context.CancellationTokenSource.Token;
            var options = new JwtAuthenticationOptions
            {
                Keys = TestData.Secrets,
                VerifySignature = true
            };
            _host = CreateHost(options);
        }

        [ClassCleanup]
        public static void ClassCleanup()
        {
            _host.Dispose();
        }

        [TestInitialize]
        public void TestInitialize()
        {
            _client = _host.GetTestClient();
        }

        [TestCleanup]
        public void TestCleanup()
        {
            _client.Dispose();
        }

        [TestMethod]
        public async Task Request_Should_Return_Ok_When_Token_Is_Valid()
        {
            // Arrange
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                JwtAuthenticationDefaults.AuthenticationScheme,
                TestData.TokenByAsymmetricAlgorithm);

            // Act
            var response = await _client.GetAsync("https://example.com/", _cancellationToken);

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.OK);
        }

        [TestMethod]
        public async Task Request_Should_Return_Unauthorized_When_Token_Is_Empty()
        {
            // Arrange
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                JwtAuthenticationDefaults.AuthenticationScheme,
                String.Empty);

            // Act
            var response = await _client.GetAsync("https://example.com/", _cancellationToken);

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        [TestMethod]
        public async Task Request_Should_Return_Unauthorized_When_Token_Is_Invalid()
        {
            // Arrange
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                JwtAuthenticationDefaults.AuthenticationScheme,
                TestData.TokenWithIncorrectSignature);

            // Act
            var response = await _client.GetAsync("https://example.com/", _cancellationToken);

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        [DynamicData(nameof(GetNumericDateClaimCases))]
        [TestMethod]
        public async Task Request_Should_Validate_Numeric_Date_Claim(string claim, object value, HttpStatusCode expected)
        {
            var algorithm = new HMACSHA256Algorithm();
            var encoder = new JwtEncoder(algorithm, new JsonNetSerializer(), new JwtBase64UrlEncoder());
            var payload = new Dictionary<string, object>
            {
                { claim, value }
            };
            var token = encoder.Encode(payload, TestData.Secret);
            var options = new JwtAuthenticationOptions { Keys = TestData.Secrets, VerifySignature = true };
            using var host = CreateHost(options, algorithm);
            using var client = host.GetTestClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(JwtAuthenticationDefaults.AuthenticationScheme, token);

            var response = await client.GetAsync("https://example.com/", _cancellationToken);

            response.StatusCode.Should().Be(expected);
        }

        private static IEnumerable<object[]> GetNumericDateClaimCases()
        {
            yield return new object[] { "exp", "NaN", HttpStatusCode.Unauthorized };
            yield return new object[] { "exp", "Infinity", HttpStatusCode.Unauthorized };
            yield return new object[] { "exp", "9999999999", HttpStatusCode.Unauthorized };
            yield return new object[] { "exp", null, HttpStatusCode.Unauthorized };
            yield return new object[] { "exp", 9999999999L, HttpStatusCode.OK };
            yield return new object[] { "nbf", "NaN", HttpStatusCode.Unauthorized };
            yield return new object[] { "nbf", "Infinity", HttpStatusCode.Unauthorized };
            yield return new object[] { "nbf", "9999999999", HttpStatusCode.Unauthorized };
            yield return new object[] { "nbf", null, HttpStatusCode.Unauthorized };
            yield return new object[] { "nbf", 0L, HttpStatusCode.OK };
        }

        [TestMethod]
        public async Task Request_Should_Return_Unauthorized_When_AuthenticationScheme_Is_Invalid()
        {
            // Arrange
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                _fixture.Create<string>(),
                _fixture.Create<string>());

            // Act
            var response = await _client.GetAsync("https://example.com/", _cancellationToken);

            // Assert
            response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        }

        private static IHost CreateHost(JwtAuthenticationOptions configureOptions, IJwtAlgorithm algorithm = null)
        {
            return new HostBuilder()
                .ConfigureWebHost(webHost => webHost
                    .UseTestServer()
                    .Configure(static app =>
                        {
                            app.UseAuthentication();

                            app.Use(static async (HttpContext context, Func<Task> _) =>
                            {
                                var authenticationResult = await context.AuthenticateAsync();
                                if (authenticationResult.Succeeded)
                                {
                                    context.Response.StatusCode = StatusCodes.Status200OK;
                                    context.Response.ContentType = new ContentType("text/json").MediaType;

                                    await context.Response.WriteAsync("Hello", _cancellationToken);
                                }
                                else
                                {
                                    await context.ChallengeAsync();
                                }
                            });
                        })
                    .ConfigureServices(services =>
                        {
                            services.AddAuthentication(static options =>
                            {
                                // Prevents from System.InvalidOperationException: No authenticationScheme was specified, and there was no DefaultAuthenticateScheme found.
                                options.DefaultAuthenticateScheme = JwtAuthenticationDefaults.AuthenticationScheme;

                                // Prevents from System.InvalidOperationException: No authenticationScheme was specified, and there was no DefaultChallengeScheme found.
                                options.DefaultChallengeScheme = JwtAuthenticationDefaults.AuthenticationScheme;
                            })
                            .AddJwt(options =>
                            {
                                options.Keys = configureOptions.Keys;
                                options.VerifySignature = configureOptions.VerifySignature;
                            });
                            services.AddSingleton<IAlgorithmFactory>(new DelegateAlgorithmFactory(algorithm ?? TestData.RS256Algorithm));
                        }))
                .Start();
        }
    }
}