using System.Buffers.Binary;

namespace Vanaheimr.Mmr;

/// <summary>
/// Persistenter, append-only file-basierter Store.
/// Layout: [magic 8B][version 4B BE][hashSize 4B BE] gefolgt von einem
/// flachen Array fester Hash-Größen. MMR-Größe wird beim Open aus
/// der Dateilänge abgeleitet; ein angerissener Schreibvorgang am Ende
/// wird beim Open auf den letzten ganzen Hash zurückgeschnitten.
/// </summary>
public sealed class FileMmrStore : IMmrStore
{
    private const int HeaderSize = 16;
    private static ReadOnlySpan<byte> Magic => "VHRMMR01"u8;
    private const int Version = 1;

    private readonly FileStream _stream;
    private long _size;

    public int HashSize { get; }
    public long Size => _size;
    public string Path { get; }

    public static FileMmrStore Open(string path, int hashSize)
    {
        var fs = new FileStream(
            path,
            FileMode.OpenOrCreate,
            FileAccess.ReadWrite,
            FileShare.Read,
            bufferSize: 4096,
            FileOptions.None);
        try
        {
            return new FileMmrStore(fs, hashSize, path);
        }
        catch
        {
            fs.Dispose();
            throw;
        }
    }

    private FileMmrStore(FileStream stream, int hashSize, string path)
    {
        _stream = stream;
        HashSize = hashSize;
        Path = path;

        if (stream.Length == 0)
        {
            stream.Position = 0;
            stream.Write(Magic);
            Span<byte> header = stackalloc byte[HeaderSize - 8];
            BinaryPrimitives.WriteInt32BigEndian(header[..4], Version);
            BinaryPrimitives.WriteInt32BigEndian(header[4..8], hashSize);
            stream.Write(header);
            stream.Flush(true);
            _size = 0;
            return;
        }

        if (stream.Length < HeaderSize)
            throw new InvalidDataException($"File '{path}' too small for MMR header.");

        stream.Position = 0;
        Span<byte> magicCheck = stackalloc byte[8];
        stream.ReadExactly(magicCheck);
        if (!magicCheck.SequenceEqual(Magic))
            throw new InvalidDataException($"File '{path}' has bad magic.");

        Span<byte> rest = stackalloc byte[HeaderSize - 8];
        stream.ReadExactly(rest);
        int version        = BinaryPrimitives.ReadInt32BigEndian(rest[..4]);
        int storedHashSize = BinaryPrimitives.ReadInt32BigEndian(rest[4..8]);
        if (version != Version)
            throw new InvalidDataException($"Unsupported MMR file version {version}.");
        if (storedHashSize != hashSize)
            throw new InvalidDataException(
                $"Hash size mismatch: stored {storedHashSize}, requested {hashSize}.");

        long bodyLen = stream.Length - HeaderSize;
        long count   = bodyLen / hashSize;
        long extra   = bodyLen % hashSize;

        if (extra != 0)
        {
            // Crash-Recovery: angerissenen Hash am Ende abschneiden
            stream.SetLength(HeaderSize + count * hashSize);
            stream.Flush(true);
        }

        _size = count;
        stream.Position = HeaderSize + _size * hashSize;
    }

    public void Append(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != HashSize)
            throw new ArgumentException($"Expected {HashSize} bytes, got {hash.Length}.", nameof(hash));
        _stream.Position = HeaderSize + _size * HashSize;
        _stream.Write(hash);
        _size++;
    }

    public byte[] Get(long position)
    {
        var buf = new byte[HashSize];
        Get(position, buf);
        return buf;
    }

    public void Get(long position, Span<byte> destination)
    {
        if (position < 1 || position > _size)
            throw new ArgumentOutOfRangeException(nameof(position),
                $"Position {position} not in range [1..{_size}].");
        if (destination.Length < HashSize)
            throw new ArgumentException("Destination too small.", nameof(destination));
        _stream.Position = HeaderSize + (position - 1) * HashSize;
        _stream.ReadExactly(destination[..HashSize]);
    }

    public void Flush() => _stream.Flush(flushToDisk: true);

    public void Dispose()
    {
        try   { _stream.Flush(true); }
        catch { /* ignore on dispose */ }
        _stream.Dispose();
    }
}
