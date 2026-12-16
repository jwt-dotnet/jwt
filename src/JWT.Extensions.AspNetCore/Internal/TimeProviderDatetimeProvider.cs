#if NET8_0_OR_GREATER
using System;

namespace JWT.Extensions.AspNetCore.Internal
{
    internal sealed class TimeProviderDatetimeProvider : IDateTimeProvider
    {
        private readonly TimeProvider _timeProvider;

        public TimeProviderDatetimeProvider(TimeProvider timeProvider) =>
            _timeProvider = timeProvider;

        public DateTimeOffset GetNow() =>
            _timeProvider.GetUtcNow();
    }
}
#endif
