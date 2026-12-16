using System;
#if NET8_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
#endif
using JWT.Algorithms;
using JWT.Extensions.AspNetCore.Factories;
using JWT.Extensions.AspNetCore.Internal;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace JWT.Extensions.AspNetCore
{
    public static class AuthenticationBuilderExtensions
    {
        public static AuthenticationBuilder AddJwt(this AuthenticationBuilder builder) =>
            builder.AddJwt(JwtAuthenticationDefaults.AuthenticationScheme);

        public static AuthenticationBuilder AddJwt(this AuthenticationBuilder builder, string authenticationScheme) =>
            builder.AddJwt(authenticationScheme, null);

        public static AuthenticationBuilder AddJwt(this AuthenticationBuilder builder, Action<JwtAuthenticationOptions> configureOptions) =>
            builder.AddJwt(JwtAuthenticationDefaults.AuthenticationScheme, configureOptions);

        public static AuthenticationBuilder AddJwt(this AuthenticationBuilder builder, string authenticationScheme, Action<JwtAuthenticationOptions> configureOptions)
        {
            AddDateTimeProvider(builder.Services);
            builder.Services.AddJwtDecoder();

            builder.Services.TryAddSingleton<IIdentityFactory, ClaimsIdentityFactory>();
            builder.Services.TryAddSingleton<ITicketFactory, DefaultTicketFactory>();

            return builder.AddScheme<JwtAuthenticationOptions, JwtAuthenticationHandler>(authenticationScheme, configureOptions);
        }

        public static AuthenticationBuilder AddJwt<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(this AuthenticationBuilder builder) where TFactory : class, IAlgorithmFactory =>
                builder.AddJwt<TFactory>(JwtAuthenticationDefaults.AuthenticationScheme);

        public static AuthenticationBuilder AddJwt<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(this AuthenticationBuilder builder, string authenticationScheme) where TFactory : class, IAlgorithmFactory =>
                builder.AddJwt<TFactory>(authenticationScheme, null);

        public static AuthenticationBuilder AddJwt<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(this AuthenticationBuilder builder, Action<JwtAuthenticationOptions> configureOptions) where TFactory : class, IAlgorithmFactory =>
                builder.AddJwt<TFactory>(JwtAuthenticationDefaults.AuthenticationScheme, configureOptions);

        public static AuthenticationBuilder AddJwt<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(this AuthenticationBuilder builder, string authenticationScheme, Action<JwtAuthenticationOptions> configureOptions) where TFactory : class, IAlgorithmFactory
        {
            AddDateTimeProvider(builder.Services);
            builder.Services.AddJwtDecoder<TFactory>();

            return builder.AddJwt(authenticationScheme, configureOptions);
        }

        private static void AddDateTimeProvider(IServiceCollection services)
        {
#if NET8_0_OR_GREATER
            services.TryAddSingleton(TimeProvider.System);
            services.TryAddSingleton<IDateTimeProvider, TimeProviderDatetimeProvider>();
#else
            services.TryAddSingleton<IDateTimeProvider, SystemClockDatetimeProvider>();
#endif
        }
    }
}
