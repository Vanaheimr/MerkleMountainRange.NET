using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Vanaheimr.Mmr;

/// <summary>
/// High-Level wrapper über die MMR für tamper-evident Logging.
///
/// Drei (oder vier) Dateien im angegebenen Verzeichnis:
///   - log.dat       : 16-Byte-Präambel + Frames im konfigurierten <see cref="FrameFormat"/>
///   - log.idx       : 8-Byte BE Offsets in log.dat, indiziert per Blatt-Index
///   - mmr.dat       : FileMmrStore mit MMR-Knoten-Hashes
///   - producers.idx : (optional, wird auf Demand erzeugt) Replay-Schutz-Sidecar
///
/// Das Blatt hasht den vollen Frame (Header + Payload), damit Zeitstempel und
/// Length-Bindung im MMR-Hash enthalten sind.
/// </summary>
public sealed class SecureLog : IDisposable
{
    private static ReadOnlySpan<byte> Magic => "VHRLOG01"u8;
    private const  int                PreambleSize = 16;

    private readonly FileStream             _logStream;
    private readonly FileStream             _idxStream;
    private readonly MerkleMountainRange    _mmr;
    private readonly Lock                   _lock = new();
    private readonly Func<long>             _timestampSource;
    private readonly FrameFormat            _frameFormat;
    private readonly long                   _firstFrameOffset; // 0 für legacy, 16 sonst
    private readonly string                 _producersIdxPath;
    private          ReplayProtectionStore? _replay;

    public bool VerifyInternalConsistency() => _mmr.VerifyInternalConsistency();

    public static SecureLog Open(
        string         directory,
        IMmrHasher?    hasher          = null,
        Func<long>?    timestampSource = null,
        FrameFormat?   frameFormat     = null)
    {
        Directory.CreateDirectory(directory);

        var actualHasher = hasher ?? new Sha256MmrHasher();
        var store        = FileMmrStore.Open(
            Path.Combine(directory, "mmr.dat"),
            actualHasher.HashSize);

        FileStream logStream = new(
            Path.Combine(directory, "log.dat"),
            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        FileStream idxStream = new(
            Path.Combine(directory, "log.idx"),
            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);

        FrameFormat actualFormat;
        long        firstFrameOffset;

        try
        {
            (actualFormat, firstFrameOffset) = InitOrDetectFormat(logStream, frameFormat);
        }
        catch
        {
            logStream.Dispose();
            idxStream.Dispose();
            store.Dispose();
            throw;
        }

        var mmr = new MerkleMountainRange(store, actualHasher);

        long expectedIdxLen = mmr.LeafCount * 8;
        if (idxStream.Length < expectedIdxLen)
        {
            logStream.Dispose();
            idxStream.Dispose();
            mmr.Dispose();
            throw new InvalidDataException(
                $"log.idx length {idxStream.Length} smaller than expected {expectedIdxLen}.");
        }
        if (idxStream.Length > expectedIdxLen)
        {
            idxStream.SetLength(expectedIdxLen);
            idxStream.Flush(true);
        }

        return new SecureLog(
            logStream, idxStream, mmr, timestampSource, actualFormat, firstFrameOffset,
            Path.Combine(directory, "producers.idx"));
    }

    /// <summary>
    /// Liest oder schreibt die log.dat-Präambel und liefert (FrameFormat, FirstFrameOffset).
    /// Wenn die Datei leer ist, wird die Präambel angelegt.  Wenn die Datei schon Inhalte
    /// ohne Präambel enthält (Legacy), wird das DefaultFrameFormat angenommen und
    /// FirstFrameOffset = 0 zurückgegeben.
    /// </summary>
    private static (FrameFormat Format, long FirstFrameOffset) InitOrDetectFormat(
        FileStream logStream,
        FrameFormat? requestedFormat)
    {
        if (logStream.Length == 0)
        {
            var fmt = requestedFormat ?? FrameFormat.Default;
            Span<byte> preamble = stackalloc byte[PreambleSize];
            Magic.CopyTo(preamble[..8]);
            preamble[8] = fmt.FormatId;
            // [9..15] reserved -> 0
            logStream.Position = 0;
            logStream.Write(preamble);
            logStream.Flush(true);
            return (fmt, PreambleSize);
        }

        Span<byte> peek = stackalloc byte[PreambleSize];
        logStream.Position = 0;
        int read = logStream.Read(peek);

        if (read >= 8 && peek[..8].SequenceEqual(Magic))
        {
            byte formatId  = peek[8];
            var fileFormat = FrameFormat.ById(formatId);
            if (requestedFormat is not null && requestedFormat.FormatId != formatId)
                throw new InvalidOperationException(
                    $"Requested frame format {requestedFormat.Name} (id {requestedFormat.FormatId}) " +
                    $"does not match file's format id {formatId}.");
            return (fileFormat, PreambleSize);
        }

        // Legacy: kein Magic vorhanden, DefaultFrameFormat annehmen
        if (requestedFormat is not null && requestedFormat.FormatId != DefaultFrameFormat.Id)
            throw new InvalidOperationException(
                "Legacy log.dat without preamble detected; only DefaultFrameFormat is supported here.");
        return (FrameFormat.Default, 0);
    }

    private SecureLog(
        FileStream            logStream,
        FileStream            idxStream,
        MerkleMountainRange   mmr,
        Func<long>?           timestampSource,
        FrameFormat           frameFormat,
        long                  firstFrameOffset,
        string                producersIdxPath)
    {
        _logStream        = logStream;
        _idxStream        = idxStream;
        _mmr              = mmr;
        _frameFormat      = frameFormat;
        _firstFrameOffset = firstFrameOffset;
        _producersIdxPath = producersIdxPath;
        _timestampSource  = timestampSource ??
            (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000L);
    }

    public long       EntryCount   => _mmr.LeafCount;
    public long       MmrSize      => _mmr.Size;
    public IMmrHasher Hasher       => _mmr.Hasher;
    public FrameFormat FrameFormat => _frameFormat;

    public AppendResult Append(string text, AppendOptions? options = null)
        => Append(Encoding.UTF8.GetBytes(text), options);

    public AppendResult Append(ReadOnlySpan<byte> payload, AppendOptions? options = null)
    {
        lock (_lock)
        {
            var existing = TryFindReplayed(options);
            if (existing is { } e) return e;

            var r = AppendNoFlushUnsafe(payload);
            FlushUnsafe();

            RecordReplayProtection(options, r.LeafIndex);
            return r;
        }
    }

    /// <summary>Append ohne Flush — Aufrufer muss <see cref="Flush"/> rufen.</summary>
    public AppendResult AppendNoFlush(ReadOnlySpan<byte> payload, AppendOptions? options = null)
    {
        lock (_lock)
        {
            var existing = TryFindReplayed(options);
            if (existing is { } e) return e;

            var r = AppendNoFlushUnsafe(payload);
            TrackPendingReplay(options, r.LeafIndex);
            return r;
        }
    }

    private readonly Queue<(AppendOptions? opts, long leafIndex)> _pendingReplay = new();
    private readonly Dictionary<(string, long), long>             _pendingReplayIndex = new();

    private void TrackPendingReplay(AppendOptions? options, long leafIndex)
    {
        _pendingReplay.Enqueue((options, leafIndex));
        if (options?.ProducerId is { } pid)
            _pendingReplayIndex.TryAdd((pid, options.ProducerSequence), leafIndex);
    }

    /// <summary>Mehrere Payloads atomar (unter einem Lock) anhängen, dann ein Flush.</summary>
    public IReadOnlyList<AppendResult> AppendBatch(
        IEnumerable<(byte[] payload, AppendOptions? options)> entries)
    {
        var results = new List<AppendResult>();
        lock (_lock)
        {
            foreach (var (payload, options) in entries)
            {
                var existing = TryFindReplayed(options);
                if (existing is { } e) { results.Add(e); continue; }

                var r = AppendNoFlushUnsafe(payload);
                TrackPendingReplay(options, r.LeafIndex);
                results.Add(r);
            }
            FlushUnsafe();
        }
        return results;
    }

    /// <summary>Convenience-Overload ohne Options.</summary>
    public IReadOnlyList<AppendResult> AppendBatch(IEnumerable<byte[]> payloads)
        => AppendBatch(payloads.Select(p => (p, (AppendOptions?)null)));

    public void Flush()
    {
        lock (_lock) { FlushUnsafe(); }
    }

    private AppendResult? TryFindReplayed(AppendOptions? options)
    {
        if (options?.ProducerId is not { } pid) return null;

        if (!_pendingReplayIndex.TryGetValue((pid, options.ProducerSequence), out var existingIdx))
        {
            if (_replay is null && File.Exists(_producersIdxPath))
                _replay = ReplayProtectionStore.Open(_producersIdxPath);
            if (_replay is null) return null;
            if (!_replay.TryGet(pid, options.ProducerSequence, out existingIdx)) return null;
        }

        // Existing leaf nachladen
        long pos = MmrPosition.LeafIndexToPosition(existingIdx);
        var existingHash = _mmr.GetLeafHash(existingIdx);
        return new AppendResult(existingIdx, pos, existingHash, _mmr.Size, _mmr.ComputeRoot());
    }

    private void RecordReplayProtection(AppendOptions? options, long leafIndex)
    {
        if (options?.ProducerId is not { } pid) return;
        _replay ??= ReplayProtectionStore.Open(_producersIdxPath);
        _replay.Add(pid, options.ProducerSequence, leafIndex);
    }

    private AppendResult AppendNoFlushUnsafe(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > int.MaxValue)
            throw new ArgumentException("payload too large.", nameof(payload));

        long timestamp = _timestampSource();

        int    headerSize = _frameFormat.HeaderSize;
        byte[] frame      = new byte[headerSize + payload.Length];
        _frameFormat.EncodeHeader(frame.AsSpan(0, headerSize), timestamp, payload.Length);
        payload.CopyTo(frame.AsSpan(headerSize));

        long entryOffset = _logStream.Length;
        _logStream.Position = entryOffset;
        _logStream.Write(frame);

        AppendResult mmrResult = _mmr.Append(frame);

        _idxStream.Position = _idxStream.Length;
        Span<byte> offsetBuf = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(offsetBuf, entryOffset);
        _idxStream.Write(offsetBuf);

        return mmrResult;
    }

    private void FlushUnsafe()
    {
        _logStream.Flush(true);
        _idxStream.Flush(true);
        _mmr.Flush();

        // Pending Replay-Records erst NACH erfolgreichem Hauptdaten-Flush persistieren.
        while (_pendingReplay.Count > 0)
        {
            var (opts, leafIndex) = _pendingReplay.Dequeue();
            if (opts?.ProducerId is { } pid)
            {
                _replay ??= ReplayProtectionStore.Open(_producersIdxPath);
                _replay.Add(pid, opts.ProducerSequence, leafIndex);
            }
        }
        _pendingReplayIndex.Clear();
    }

    public LogEntry Read(long index)
    {
        lock (_lock)
        {
            if (index < 0 || index >= _mmr.LeafCount)
                throw new ArgumentOutOfRangeException(nameof(index));

            _idxStream.Position = index * 8;
            Span<byte> offsetBuf = stackalloc byte[8];
            _idxStream.ReadExactly(offsetBuf);
            long offset = BinaryPrimitives.ReadInt64BigEndian(offsetBuf);

            int headerSize = _frameFormat.HeaderSize;
            if (offset < _firstFrameOffset || offset > _logStream.Length - headerSize)
                throw new InvalidDataException(
                    $"Invalid frame offset {offset} for entry {index} (log length {_logStream.Length}).");

            _logStream.Position = offset;
            Span<byte> header = stackalloc byte[64]; // genug für alle Standard-Header
            if (headerSize > header.Length) header = new byte[headerSize];
            _logStream.ReadExactly(header[..headerSize]);
            _frameFormat.DecodeHeader(header[..headerSize], out long timestamp, out int len);

            long remaining = _logStream.Length - _logStream.Position;
            if (len < 0 || len > remaining)
                throw new InvalidDataException(
                    $"Invalid frame payload length {len} for entry {index} (remaining {remaining} bytes).");

            byte[] payload = new byte[len];
            _logStream.ReadExactly(payload);

            return new LogEntry(index, offset, timestamp, payload);
        }
    }

    public IEnumerable<LogEntry> ReadAll()
    {
        long n = EntryCount;
        for (long i = 0; i < n; i++)
            yield return Read(i);
    }

    public bool VerifyEntry(long index)
    {
        lock (_lock)
        {
            LogEntry entry;
            try
            {
                entry = Read(index);
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (EndOfStreamException)
            {
                return false;
            }

            int headerSize = _frameFormat.HeaderSize;
            byte[] frame = new byte[headerSize + entry.Payload.Length];
            _frameFormat.EncodeHeader(frame.AsSpan(0, headerSize), entry.Timestamp, entry.Payload.Length);
            entry.Payload.CopyTo(frame.AsSpan(headerSize));

            long   pos          = MmrPosition.LeafIndexToPosition(index);
            byte[] expectedHash = _mmr.Hasher.HashLeaf(pos, frame);
            byte[] storedHash   = _mmr.GetLeafHash(index);
            return CryptographicOperations.FixedTimeEquals(expectedHash, storedHash);
        }
    }

    public MmrInclusionProof   CreateInclusionProof(long index)     => _mmr.CreateInclusionProof(index);
    public MmrConsistencyProof CreateConsistencyProof(long oldSize) => _mmr.CreateConsistencyProof(oldSize);
    public byte[]              ComputeRoot()                        => _mmr.ComputeRoot();
    public Snapshot            CurrentSnapshot()                    => new(_mmr.Size, _mmr.LeafCount, _mmr.ComputeRoot());

    public void Dispose()
    {
        _replay?.Dispose();
        _mmr.Dispose();
        _logStream.Dispose();
        _idxStream.Dispose();
    }
}

public readonly record struct LogEntry(
    long   Index,
    long   FileOffset,
    long   Timestamp,
    byte[] Payload);

public readonly record struct Snapshot(
    long   MmrSize,
    long   LeafCount,
    byte[] Root);
