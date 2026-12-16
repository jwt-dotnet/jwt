using System;

namespace JWT.Algorithms
{
    /// <summary>
    /// Base class of the built-in algorithms.
    /// </summary>
    public abstract class JwtAlgorithm
    {
        private protected JwtAlgorithm()
        {
        }

#if NET8_0_OR_GREATER
        // Classes deriving from RSAlgorithm or ECDSAAlgorithm in other assemblies can override how data is signed or verified,
        // so they keep using arrays.
        internal bool CanUseSpans =>
            this.SupportsSpans &&
            GetType().Assembly == typeof(JwtAlgorithm).Assembly;

        private protected virtual bool SupportsSpans => false;

        internal virtual bool TrySign(ReadOnlySpan<byte> key, ReadOnlySpan<byte> bytesToSign, Span<byte> destination, out int bytesWritten) =>
            throw new NotSupportedException($"{GetType().Name} doesn't sign spans.");

        internal virtual bool Verify(ReadOnlySpan<byte> bytesToSign, ReadOnlySpan<byte> signature) =>
            throw new NotSupportedException($"{GetType().Name} doesn't verify spans.");
#endif
    }
}