using System.Buffers.Binary;
using Microsoft.Win32.SafeHandles;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Persistent, append-only file-backed store built on <see cref="RandomAccess"/>.
    /// Layout: [magic 8B][version 4B BE][hashSize 4B BE] followed by a flat array of
    /// fixed-size hashes. The MMR size is derived from the file length on open; any
    /// truncated trailing hash or incomplete peak rollup is truncated on open.
    /// </summary>
    public sealed class FileMmrStore : IMmrStore
    {
        private const int HeaderSize = 16;
        private static ReadOnlySpan<byte> Magic => "VHRMMR01"u8;
        private const int Version = 1;

        private readonly SafeFileHandle _handle;
        private readonly Lock           _writeLock = new();
        private readonly bool           _readOnly;
        private long                    _size;
        private int                     _disposed;

        public int    HashSize   { get; }
        public long   Size       => Volatile.Read(ref _size);
        public string Path       { get; }
        public bool   IsReadOnly => _readOnly;

        public static FileMmrStore Open(string path, int hashSize)
        {
            if (hashSize <= 0)
                throw new ArgumentOutOfRangeException(nameof(hashSize), "Hash size must be positive.");

            var handle = File.OpenHandle(
                path,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.Read,
                FileOptions.None);
            try
            {
                return new FileMmrStore(handle, hashSize, path, readOnly: false);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Opens an existing MMR store file in strictly read-only mode without creating,
        /// initializing, or truncating the file on disk. Throws <see cref="FileNotFoundException"/>
        /// or <see cref="DirectoryNotFoundException"/> if the file does not exist.
        /// </summary>
        public static FileMmrStore OpenReadOnly(string path, int expectedHashSize)
        {
            if (expectedHashSize <= 0)
                throw new ArgumentOutOfRangeException(nameof(expectedHashSize), "Hash size must be positive.");

            var handle = File.OpenHandle(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite,
                FileOptions.None);
            try
            {
                return new FileMmrStore(handle, expectedHashSize, path, readOnly: true);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }

        private FileMmrStore(SafeFileHandle handle, int hashSize, string path, bool readOnly)
        {
            _handle   = handle;
            _readOnly = readOnly;
            HashSize  = hashSize;
            Path      = path;

            long fileLen = RandomAccess.GetLength(handle);
            if (fileLen == 0)
            {
                if (readOnly)
                    throw new InvalidDataException($"File '{path}' too small for MMR header.");

                Span<byte> header = stackalloc byte[HeaderSize];
                Magic.CopyTo(header[..8]);
                BinaryPrimitives.WriteInt32BigEndian(header[8..12], Version);
                BinaryPrimitives.WriteInt32BigEndian(header[12..16], hashSize);
                RandomAccess.Write(handle, header, 0);
                RandomAccess.FlushToDisk(handle);
                _size = 0;
                return;
            }

            if (fileLen < HeaderSize)
                throw new InvalidDataException($"File '{path}' too small for MMR header.");

            Span<byte> headerBuf = stackalloc byte[HeaderSize];
            ReadExact(handle, headerBuf, 0);
            if (!headerBuf[..8].SequenceEqual(Magic))
                throw new InvalidDataException($"File '{path}' has bad magic.");

            int version        = BinaryPrimitives.ReadInt32BigEndian(headerBuf[8..12]);
            int storedHashSize = BinaryPrimitives.ReadInt32BigEndian(headerBuf[12..16]);
            if (version != Version)
                throw new InvalidDataException($"Unsupported MMR file version {version}.");
            if (storedHashSize != hashSize)
                throw new InvalidDataException(
                    $"Hash size mismatch: stored {storedHashSize}, requested {hashSize}.");

            long bodyLen    = fileLen - HeaderSize;
            long count      = bodyLen / hashSize;
            long extra      = bodyLen % hashSize;
            long validCount = MmrPosition.LargestValidSizeAtOrBelow(count);

            if (extra != 0 || validCount != count)
            {
                if (!readOnly)
                {
                    // Crash recovery: truncate any trailing partial hash and/or incomplete peak rollup
                    RandomAccess.SetLength(handle, HeaderSize + validCount * hashSize);
                    RandomAccess.FlushToDisk(handle);
                }
                // In read-only mode, expose the consistent in-memory view without mutating disk.
                count = validCount;
            }

            _size = count;
        }

        public void Append(ReadOnlySpan<byte> hash)
        {
            if (_readOnly)
                throw new InvalidOperationException("Cannot append to a read-only FileMmrStore.");
            if (hash.Length != HashSize)
                throw new ArgumentException($"Expected {HashSize} bytes, got {hash.Length}.", nameof(hash));

            lock (_writeLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);
                long offset = HeaderSize + _size * HashSize;
                RandomAccess.Write(_handle, hash, offset);
                Volatile.Write(ref _size, _size + 1);
            }
        }

        public byte[] Get(long position)
        {
            var buf = new byte[HashSize];
            Get(position, buf);
            return buf;
        }

        public void Get(long position, Span<byte> destination)
        {
            if (destination.Length < HashSize)
                throw new ArgumentException("Destination too small.", nameof(destination));
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);

            long currentSize = Volatile.Read(ref _size);
            if (position < 1 || position > currentSize)
                throw new ArgumentOutOfRangeException(nameof(position),
                    $"Position {position} not in range [1..{currentSize}].");

            long offset = HeaderSize + (position - 1) * HashSize;
            ReadExact(_handle, destination[..HashSize], offset);
        }

        public void Flush()
        {
            if (_readOnly)
                return;

            lock (_writeLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);
                RandomAccess.FlushToDisk(_handle);
            }
        }

        public void Truncate(long newSize)
        {
            if (_readOnly)
                throw new InvalidOperationException("Cannot truncate a read-only FileMmrStore.");
            if (newSize < 0 || !MmrPosition.IsValidSize(newSize))
                throw new ArgumentOutOfRangeException(nameof(newSize),
                    $"Truncate target {newSize} must be a non-negative valid MMR size.");

            lock (_writeLock)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);
                if (newSize > _size)
                    throw new ArgumentOutOfRangeException(nameof(newSize),
                        $"Cannot truncate from {_size} to larger size {newSize}.");
                if (newSize == _size)
                    return;

                RandomAccess.SetLength(_handle, HeaderSize + newSize * HashSize);
                RandomAccess.FlushToDisk(_handle);
                Volatile.Write(ref _size, newSize);
            }
        }

        public void Dispose()
        {
            lock (_writeLock)
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 1)
                    return;
                if (!_readOnly)
                {
                    try   { RandomAccess.FlushToDisk(_handle); }
                    catch { /* ignore on dispose */ }
                }
                _handle.Dispose();
            }
        }

        private static void ReadExact(SafeFileHandle handle, Span<byte> destination, long fileOffset)
        {
            int totalRead = 0;
            while (totalRead < destination.Length)
            {
                int n = RandomAccess.Read(handle, destination[totalRead..], fileOffset + totalRead);
                if (n == 0)
                    throw new EndOfStreamException($"Unexpected end of MMR file at offset {fileOffset + totalRead}.");
                totalRead += n;
            }
        }
    }

}
