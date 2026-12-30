using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// High-level wrapper over the MMR for tamper-evident logging.
    ///
    /// Three (or four) files in the given directory:
    ///   - log.dat       : 16-byte preamble + frames in the configured <see cref="FrameFormat"/>
    ///   - log.idx       : 8-byte BE offsets into log.dat, indexed by leaf index
    ///   - mmr.dat       : FileMmrStore containing MMR node hashes
    ///   - producers.idx : (optional, created on demand) replay protection sidecar
    ///
    /// Each leaf hashes the full frame (header + payload) so timestamp and
    /// length bindings are covered by the MMR hash.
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
        private readonly long                   _firstFrameOffset; // 0 for legacy, 16 otherwise
        private readonly string                 _producersIdxPath;
        private readonly int                    _maxReplayEntries;
        private readonly ILogger?               _logger;
        private          ReplayProtectionStore? _replay;

        public bool VerifyInternalConsistency() => _mmr.VerifyInternalConsistency();

        public static SecureLog Open(
            string         directory,
            IMmrHasher?    hasher           = null,
            Func<long>?    timestampSource  = null,
            FrameFormat?   frameFormat      = null,
            int            maxReplayEntries = 0,
            ILogger?       logger           = null)
        {
            if (maxReplayEntries < 0)
                throw new ArgumentOutOfRangeException(nameof(maxReplayEntries), "maxReplayEntries must be >= 0.");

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

            string producersIdxPath = Path.Combine(directory, "producers.idx");

            // 3-file power-loss recovery across log.dat, log.idx, mmr.dat (+ producers.idx)
            long mmrLeafCount = MmrPosition.SizeToLeafCount(store.Size);
            long idxBytes     = idxStream.Length;
            long idxRemainder = idxBytes % 8;
            if (idxRemainder != 0)
            {
                long aligned = idxBytes - idxRemainder;
                logger?.LogWarning(
                    "SecureLog recovery ({Dir}): truncating partial log.idx tail from {Old} to {New} bytes.",
                    directory, idxBytes, aligned);
                idxStream.SetLength(aligned);
                idxStream.Flush(true);
                idxBytes = aligned;
            }

            long idxLeafCount    = idxBytes / 8;
            long consistentCount = Math.Min(mmrLeafCount, idxLeafCount);

            // If power loss persisted log.idx/mmr.dat before log.dat was flushed
            // (offset of the last entry points past log.dat EOF), roll back step by step.
            // Tampered length fields inside existing frames are left untouched so tampering
            // is still detected during verification.
            Span<byte> offsetBuf = stackalloc byte[8];
            while (consistentCount > 0)
            {
                idxStream.Position = (consistentCount - 1) * 8;
                idxStream.ReadExactly(offsetBuf);
                long lastOffset = BinaryPrimitives.ReadInt64BigEndian(offsetBuf);
                if (lastOffset >= firstFrameOffset && lastOffset <= logStream.Length - actualFormat.HeaderSize)
                    break;

                logger?.LogWarning(
                    "SecureLog recovery ({Dir}): rolling back uncommitted entry {Index} (offset {Offset} beyond log.dat length {Len}).",
                    directory, consistentCount - 1, lastOffset, logStream.Length);
                consistentCount--;
            }

            bool rolledBack = consistentCount < mmrLeafCount || consistentCount < idxLeafCount;

            if (consistentCount < mmrLeafCount)
            {
                long targetMmrSize = MmrPosition.LeafCountToSize(consistentCount);
                logger?.LogWarning(
                    "SecureLog recovery ({Dir}): truncating mmr.dat from {OldLeaves} leaves ({OldSize} nodes) to {NewLeaves} leaves ({NewSize} nodes).",
                    directory, mmrLeafCount, store.Size, consistentCount, targetMmrSize);
                store.Truncate(targetMmrSize);
            }

            long expectedIdxLen = consistentCount * 8;
            if (idxStream.Length != expectedIdxLen)
            {
                logger?.LogWarning(
                    "SecureLog recovery ({Dir}): truncating log.idx from {Old} to {New} bytes.",
                    directory, idxStream.Length, expectedIdxLen);
                idxStream.SetLength(expectedIdxLen);
                idxStream.Flush(true);
            }

            // Truncate uncommitted trailing bytes in log.dat past the last indexed frame
            if (consistentCount == 0)
            {
                if (logStream.Length > firstFrameOffset)
                {
                    logger?.LogWarning(
                        "SecureLog recovery ({Dir}): truncating uncommitted log.dat tail from {Old} to {New} bytes.",
                        directory, logStream.Length, firstFrameOffset);
                    logStream.SetLength(firstFrameOffset);
                    logStream.Flush(true);
                }
            }
            else
            {
                idxStream.Position = (consistentCount - 1) * 8;
                idxStream.ReadExactly(offsetBuf);
                long lastOffset = BinaryPrimitives.ReadInt64BigEndian(offsetBuf);
                int  headerSize = actualFormat.HeaderSize;
                if (lastOffset >= firstFrameOffset && lastOffset <= logStream.Length - headerSize)
                {
                    Span<byte> hdr = headerSize <= 64 ? stackalloc byte[headerSize] : new byte[headerSize];
                    logStream.Position = lastOffset;
                    logStream.ReadExactly(hdr);
                    actualFormat.DecodeHeader(hdr, out _, out int lastPayloadLen);
                    if (lastPayloadLen >= 0)
                    {
                        long expectedLogEnd = lastOffset + headerSize + lastPayloadLen;
                        if (expectedLogEnd < logStream.Length)
                        {
                            logger?.LogWarning(
                                "SecureLog recovery ({Dir}): truncating uncommitted log.dat tail from {Old} to {New} bytes.",
                                directory, logStream.Length, expectedLogEnd);
                            logStream.SetLength(expectedLogEnd);
                            logStream.Flush(true);
                        }
                    }
                }
            }

            // If replay sidecar exists and leaves were rolled back, prune orphaned entries
            if (rolledBack && File.Exists(producersIdxPath))
            {
                using var replayCleanup = ReplayProtectionStore.Open(producersIdxPath, maxReplayEntries, logger);
                replayCleanup.PruneLeafIndicesAtOrAbove(consistentCount);
            }

            var mmr = new MerkleMountainRange(store, actualHasher);

            return new SecureLog(
                logStream, idxStream, mmr, timestampSource, actualFormat, firstFrameOffset,
                producersIdxPath, maxReplayEntries, logger);
        }

        /// <summary>
        /// Reads or writes the log.dat preamble and returns (FrameFormat, FirstFrameOffset).
        /// If the file is empty, writes the preamble. If the file already contains data
        /// without a preamble (legacy), assumes DefaultFrameFormat with FirstFrameOffset = 0.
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

            // Legacy: no magic preamble present, assume DefaultFrameFormat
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
            string                producersIdxPath,
            int                   maxReplayEntries,
            ILogger?              logger)
        {
            _logStream        = logStream;
            _idxStream        = idxStream;
            _mmr              = mmr;
            _frameFormat      = frameFormat;
            _firstFrameOffset = firstFrameOffset;
            _producersIdxPath = producersIdxPath;
            _maxReplayEntries = maxReplayEntries;
            _logger           = logger;
            _timestampSource  = timestampSource ??
                (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000L);
        }

        public long       EntryCount    => _mmr.LeafCount;
        public long       MmrSize       => _mmr.Size;
        public IMmrHasher Hasher        => _mmr.Hasher;
        public FrameFormat FrameFormat  => _frameFormat;
        public long       LogFileLength { get { lock (_lock) return _logStream.Length; } }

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

        /// <summary>Appends without flushing; caller must invoke <see cref="Flush"/>.</summary>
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

        /// <summary>Appends multiple payloads atomically under one lock, followed by a single flush.</summary>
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

        /// <summary>Convenience overload without append options.</summary>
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
                    _replay = ReplayProtectionStore.Open(_producersIdxPath, _maxReplayEntries, _logger);
                if (_replay is null) return null;
                if (!_replay.TryGet(pid, options.ProducerSequence, out existingIdx)) return null;
            }

            // Load existing leaf
            long pos = MmrPosition.LeafIndexToPosition(existingIdx);
            var existingHash = _mmr.GetLeafHash(existingIdx);
            return new AppendResult(existingIdx, pos, existingHash, _mmr.Size, _mmr.ComputeRoot());
        }

        private void RecordReplayProtection(AppendOptions? options, long leafIndex)
        {
            if (options?.ProducerId is not { } pid) return;
            _replay ??= ReplayProtectionStore.Open(_producersIdxPath, _maxReplayEntries, _logger);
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

            // Persist pending replay records only AFTER primary data flush succeeds.
            while (_pendingReplay.Count > 0)
            {
                var (opts, leafIndex) = _pendingReplay.Dequeue();
                if (opts?.ProducerId is { } pid)
                {
                    _replay ??= ReplayProtectionStore.Open(_producersIdxPath, _maxReplayEntries, _logger);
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
                Span<byte> header = stackalloc byte[64]; // large enough for all standard headers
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

}
