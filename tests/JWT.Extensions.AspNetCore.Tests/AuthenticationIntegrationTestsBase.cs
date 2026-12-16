using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Net.Http.Headers;

namespace JWT.Extensions.AspNetCore.Tests
{
    public abstract class AuthenticationIntegrationTestsBase
    {
        protected static IHost CreateHost(Action<AuthenticationBuilder> configure) =>
            new HostBuilder()
                .ConfigureServices(services => configure(services.AddAuthentication()))
                .Build();

        protected static async Task<AuthenticateResult> AuthenticateAsync(IHost host, string scheme, string token)
        {
            using var scope = host.Services.CreateScope();
            var context = new DefaultHttpContext
            {
                RequestServices = scope.ServiceProvider
            };
            context.Request.Headers[HeaderNames.Authorization] = $"{scheme} {token}";

            return await context.AuthenticateAsync(scheme);
        }
    }
}