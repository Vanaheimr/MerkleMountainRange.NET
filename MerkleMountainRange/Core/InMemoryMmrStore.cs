namespace Vanaheimr.Mmr
{

    /// <summary>In-memory store for tests and embedded scenarios.</summary>
    public sealed class InMemoryMmrStore : IMmrStore
    {
        private readonly List<byte[]> _hashes = new();

        public InMemoryMmrStore(int hashSize)
        {
            if (hashSize <= 0)
                throw new ArgumentOutOfRangeException(nameof(hashSize));
            HashSize = hashSize;
        }

        public int HashSize { get; }
        public long Size => _hashes.Count;

        public void Append(ReadOnlySpan<byte> hash)
        {
            if (hash.Length != HashSize)
                throw new ArgumentException($"Expected {HashSize} bytes, got {hash.Length}.", nameof(hash));
            _hashes.Add(hash.ToArray());
        }

        public byte[] Get(long position)
        {
            EnsureValid(position);
            return (byte[])_hashes[(int)(position - 1)].Clone();
        }

        public void Get(long position, Span<byte> destination)
        {
            EnsureValid(position);
            if (destination.Length < HashSize)
                throw new ArgumentException("Destination too small.", nameof(destination));
            _hashes[(int)(position - 1)].AsSpan().CopyTo(destination);
        }

        public void Flush() { /* no-op */ }

        public void Truncate(long newSize)
        {
            if (newSize < 0 || newSize > _hashes.Count)
                throw new ArgumentOutOfRangeException(nameof(newSize));
            int target = (int)newSize;
            if (target < _hashes.Count)
                _hashes.RemoveRange(target, _hashes.Count - target);
        }

        public void Dispose() => _hashes.Clear();

        private void EnsureValid(long position)
        {
            if (position < 1 || position > _hashes.Count)
                throw new ArgumentOutOfRangeException(nameof(position),
                    $"Position {position} not in range [1..{_hashes.Count}].");
        }
    }

}
