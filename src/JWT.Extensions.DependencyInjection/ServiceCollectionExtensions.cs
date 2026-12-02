using System;
#if NET8_0_OR_GREATER
using System.Diagnostics.CodeAnalysis;
#endif
using JWT.Algorithms;
using JWT.Internal;
using JWT.Serializers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace JWT
{
    public static class ServiceCollectionExtensions
    {
        public static IServiceCollection AddJwtEncoder(this IServiceCollection services)
        {
            services.TryAddSingleton<IJwtEncoder, JwtEncoder>();
            services.TryAddSingleton<IJsonSerializerFactory, DefaultJsonSerializerFactory>();
            services.TryAddSingleton<IJsonSerializer>(p => p.GetRequiredService<IJsonSerializerFactory>().Create());
            services.TryAddSingleton<IBase64UrlEncoder, JwtBase64UrlEncoder>();

            return services;
        }

        public static IServiceCollection AddJwtEncoder<TAlgo>(this IServiceCollection services)
            where TAlgo : IJwtAlgorithm, new() =>
            services.AddJwtEncoder(new GenericAlgorithmFactory<TAlgo>());

        public static IServiceCollection AddJwtEncoder(this IServiceCollection services, Func<IJwtAlgorithm> algFactory) =>
            services.AddJwtEncoder(new DelegateAlgorithmFactory(algFactory));

        public static IServiceCollection AddJwtEncoder(this IServiceCollection services, IJwtAlgorithm algorithm) =>
            services.AddJwtEncoder(() => algorithm);

        private static IServiceCollection AddJwtEncoder<TFactory>(this IServiceCollection services, TFactory algFactory)
            where TFactory : class, IAlgorithmFactory
        {
            services.TryAddSingleton<IAlgorithmFactory>(_ => algFactory);
            // Don't fall back to another factory registered as IAlgorithmFactory, e.g. by AddJwtDecoder
            services.TryAddSingleton<IJwtEncoder>(p => new JwtEncoder(
                algFactory,
                p.GetRequiredService<IJsonSerializer>(),
                p.GetRequiredService<IBase64UrlEncoder>()));

            return services.AddJwtEncoder();
        }

        public static IServiceCollection AddJwtDecoder(this IServiceCollection services)
        {
            services.TryAddSingleton<IJwtDecoder, JwtDecoder>();
            services.TryAddSingleton<IJsonSerializerFactory, DefaultJsonSerializerFactory>();
            services.TryAddSingleton<IJsonSerializer>(p => p.GetRequiredService<IJsonSerializerFactory>().Create());
            services.TryAddSingleton<IJwtValidator, JwtValidator>();
            services.TryAddSingleton<IBase64UrlEncoder, JwtBase64UrlEncoder>();
            services.TryAddSingleton<IDateTimeProvider, UtcDatetimeProvider>();

            return services;
        }

        public static IServiceCollection AddJwtDecoder<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(this IServiceCollection services) where TFactory : class, IAlgorithmFactory
        {
            services.TryAddSingleton<IAlgorithmFactory, TFactory>();
            // Don't fall back to another factory registered as IAlgorithmFactory, e.g. by AddJwtEncoder
            services.TryAddSingleton<IJwtDecoder>(static p => new JwtDecoder(
                p.GetRequiredService<IJsonSerializer>(),
                p.GetRequiredService<IJwtValidator>(),
                p.GetRequiredService<IBase64UrlEncoder>(),
                GetAlgorithmFactory<TFactory>(p)));

            return services.AddJwtDecoder();
        }

        private static TFactory GetAlgorithmFactory<
#if NET8_0_OR_GREATER
            [DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicConstructors)]
#endif
            TFactory>(IServiceProvider provider) where TFactory : class, IAlgorithmFactory =>
            provider.GetRequiredService<IAlgorithmFactory>() as TFactory ??
            ActivatorUtilities.GetServiceOrCreateInstance<TFactory>(provider);
    }
}
