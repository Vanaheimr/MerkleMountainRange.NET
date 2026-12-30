using System.Buffers.Binary;
using System.Text;

namespace Vanaheimr.Mmr;

/// <summary>
/// Sidecar-Speicher für Replay-Schutz.  Ordnet (ProducerId, ProducerSeq)-Paare
/// auf den dazu gehörenden LeafIndex zu.
///
/// Datei-Layout: append-only Sequenz von Records, jeweils
/// <code>
///   [producerIdLen:2 BE][producerId UTF-8][producerSeq:8 BE][leafIndex:8 BE]
/// </code>
/// </summary>
public sealed class ReplayProtectionStore : IDisposable
{
    private readonly FileStream                       _stream;
    private readonly Dictionary<(string, long), long> _map  = new();
    private readonly Lock                             _lock = new();
    private const int MaxProducerIdLen = 1024;

    public static ReplayProtectionStore Open(string path)
    {
        var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        try
        {
            return new ReplayProtectionStore(fs);
        }
        catch
        {
            fs.Dispose();
            throw;
        }
    }

    private ReplayProtectionStore(FileStream stream)
    {
        _stream = stream;
        Replay();
    }

    public int Count
    {
        get { lock (_lock) return _map.Count; }
    }

    /// <summary>Liefert true, wenn diese Producer-Sequence bereits gespeichert ist.</summary>
    public bool TryGet(string producerId, long producerSeq, out long leafIndex)
    {
        lock (_lock)
        {
            return _map.TryGetValue((producerId, producerSeq), out leafIndex);
        }
    }

    /// <summary>Persistiert (producerId, producerSeq) -> leafIndex und flushed.</summary>
    public void Add(string producerId, long producerSeq, long leafIndex)
    {
        ArgumentNullException.ThrowIfNull(producerId);
        var idBytes = Encoding.UTF8.GetBytes(producerId);
        if (idBytes.Length > MaxProducerIdLen)
            throw new ArgumentException($"producerId too long ({idBytes.Length} > {MaxProducerIdLen}).");

        lock (_lock)
        {
            var key = (producerId, producerSeq);
            if (_map.ContainsKey(key))
                return; // already known, idempotent

            byte[] record = new byte[2 + idBytes.Length + 8 + 8];
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(0, 2), (ushort)idBytes.Length);
            idBytes.CopyTo(record.AsSpan(2));
            BinaryPrimitives.WriteInt64BigEndian(record.AsSpan(2 + idBytes.Length, 8), producerSeq);
            BinaryPrimitives.WriteInt64BigEndian(record.AsSpan(2 + idBytes.Length + 8, 8), leafIndex);

            _stream.Position = _stream.Length;
            _stream.Write(record);
            _stream.Flush(true);

            _map[key] = leafIndex;
        }
    }

    private void Replay()
    {
        _stream.Position = 0;
        Span<byte> lenBuf = stackalloc byte[2];
        Span<byte> num    = stackalloc byte[8];

        while (_stream.Position < _stream.Length)
        {
            long recordStartPos = _stream.Position;

            int read = _stream.Read(lenBuf);
            if (read != 2)
            {
                Truncate(recordStartPos);
                return;
            }
            int idLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
            if (idLen > MaxProducerIdLen)
            {
                Truncate(recordStartPos);
                return;
            }

            byte[] idBytes = new byte[idLen];
            if (!ReadExactOrFail(_stream, idBytes))
            {
                Truncate(recordStartPos);
                return;
            }

            if (!ReadExactOrFail(_stream, num))
            {
                Truncate(recordStartPos);
                return;
            }
            long producerSeq = BinaryPrimitives.ReadInt64BigEndian(num);

            if (!ReadExactOrFail(_stream, num))
            {
                Truncate(recordStartPos);
                return;
            }
            long leafIndex = BinaryPrimitives.ReadInt64BigEndian(num);

            _map[(Encoding.UTF8.GetString(idBytes), producerSeq)] = leafIndex;
        }
    }

    private static bool ReadExactOrFail(Stream stream, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = stream.Read(buffer[total..]);
            if (n == 0) return false;
            total += n;
        }
        return true;
    }

    private void Truncate(long validEndPos)
    {
        // angerissenen Eintrag sauber an seiner Startposition abschneiden
        _stream.SetLength(validEndPos);
        _stream.Position = validEndPos;
        _stream.Flush(true);
    }

    public void Dispose() => _stream.Dispose();
}
