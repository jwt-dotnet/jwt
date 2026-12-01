using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using JWT.Algorithms;
using JWT.Builder;
using JWT.Extensions.AspNetCore;
using JWT.Serializers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;

namespace JWT.Tests.NativeAot
{
    /// <summary>
    /// Runs the documented JWT scenarios in a Native AOT app. Returns 0 when every check passes, 1 otherwise.
    /// </summary>
    public static class Program
    {
        private const string Secret = "native-aot-secret-0123456789abcdef";

        public static async Task<int> Main()
        {
            try
            {
                var token = DefaultSerializerRoundTrip();
                CustomContextRoundTrip();
                await AspNetCoreAuthentication(token);

                Console.WriteLine("Native AOT checks passed");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Native AOT check failed: {ex}");
                return 1;
            }
        }

        private static string DefaultSerializerRoundTrip()
        {
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new HMACSHA256Algorithm())
                                  .WithSecret(Secret)
                                  .AddClaim("exp", DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds())
                                  .AddClaim("sub", "alice")
                                  .AddClaim("roles", new[] { "reader", "writer" })
                                  .Encode();

            var json = CreateDecoder().Decode(token);
            Check(json.Contains("\"sub\":\"alice\""), $"Decode returned {json}");

            var claims = CreateDecoder().Decode<IDictionary<string, object>>(token);
            Check(claims["sub"].ToString() == "alice", $"Decode<IDictionary<string, object>> returned sub {claims["sub"]}");

            Console.WriteLine("Default serializer round trip passed");
            return token;
        }

        private static void CustomContextRoundTrip()
        {
            var serializer = new SystemTextSerializer(NativeAotJsonSerializerContext.Default.Options);
            var token = JwtBuilder.Create()
                                  .WithAlgorithm(new HMACSHA256Algorithm())
                                  .WithSecret(Secret)
                                  .WithJsonSerializer(serializer)
                                  .Encode(new Payload { Name = "bob", Age = 3 });

            var payload = CreateDecoder().WithJsonSerializer(serializer).Decode<Payload>(token);
            Check(payload.Name == "bob" && payload.Age == 3, $"Decode<Payload> returned {payload.Name} {payload.Age}");

            Console.WriteLine("Custom JsonSerializerContext round trip passed");
        }

        private static async Task AspNetCoreAuthentication(string token)
        {
            var builder = WebApplication.CreateSlimBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Services.AddAuthentication(options =>
                   {
                       options.DefaultAuthenticateScheme = JwtAuthenticationDefaults.AuthenticationScheme;
                       options.DefaultChallengeScheme = JwtAuthenticationDefaults.AuthenticationScheme;
                   })
                   .AddJwt<HMACSHA256AlgorithmFactory>(options => options.Keys = new[] { Secret });
            builder.Services.AddAuthorization();

            await using var app = builder.Build();
            app.UseAuthentication();
            app.UseAuthorization();
            app.MapGet("/", () => "ok").RequireAuthorization();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            Check(await GetStatus(client, token) == HttpStatusCode.OK, "valid token was not accepted");
            Check(await GetStatus(client, token + "x") == HttpStatusCode.Unauthorized, "tampered token was not rejected");

            await app.StopAsync();
            Console.WriteLine("ASP.NET Core authentication passed");
        }

        private static async Task<HttpStatusCode> GetStatus(HttpClient client, string token)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "/");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await client.SendAsync(request);
            return response.StatusCode;
        }

        private static JwtBuilder CreateDecoder() =>
            JwtBuilder.Create()
                      .WithAlgorithm(new HMACSHA256Algorithm())
                      .WithSecret(Secret)
                      .MustVerifySignature();

        private static void Check(bool condition, string message)
        {
            if (!condition)
                throw new InvalidOperationException(message);
        }
    }

    public sealed class HMACSHA256AlgorithmFactory : IAlgorithmFactory
    {
        public IJwtAlgorithm Create(JwtDecoderContext context) => new HMACSHA256Algorithm();
    }

    public sealed class Payload
    {
        public string Name { get; set; }

        public int Age { get; set; }
    }

    [JsonSerializable(typeof(Payload))]
    internal partial class NativeAotJsonSerializerContext : JsonSerializerContext
    {
    }
}
