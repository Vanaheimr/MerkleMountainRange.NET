namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Append-only storage for MMR node hashes, indexed by 1-based position.
    /// No gaps are allowed; the MMR is dense in position space.
    /// </summary>
    public interface IMmrStore : IDisposable
    {
        int HashSize { get; }
        long Size { get; }

        void Append(ReadOnlySpan<byte> hash);
        byte[] Get(long position);
        void Get(long position, Span<byte> destination);
        void Flush();

        /// <summary>
        /// Truncates the store to a smaller valid size (<paramref name="newSize"/> &lt;= <see cref="Size"/>) for crash recovery.
        /// </summary>
        void Truncate(long newSize)
            => throw new NotSupportedException($"{GetType().Name} does not support Truncate.");
    }

}
