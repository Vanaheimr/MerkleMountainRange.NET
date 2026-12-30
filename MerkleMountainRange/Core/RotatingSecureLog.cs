using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Configures thresholds for segmented log rotation in <see cref="RotatingSecureLog"/>.
    /// </summary>
    public sealed record RotationPolicy(
        long MaxEntriesPerSegment       = 100_000,
        long MaxBytesPerSegment         = 64L * 1024 * 1024,
        int? MaxRetainedSegments        = null,
        int  MaxReplayEntriesPerSegment = 100_000);

    /// <summary>
    /// Canonical genesis anchor written as entry 0 of each new segment to cryptographically
    /// chain it to the final state (root, size, leaf count) of the previous segment.
    /// Wire format: <c>[Magic "VHRSEG01" 8B][prevSegId:4 BE][prevMmrSize:8 BE][prevLeafCount:8 BE][rootLen:4 BE][prevRoot]</c>.
    /// </summary>
    public sealed record SegmentGenesisAnchor(
        int    PreviousSegmentId,
        long   PreviousMmrSize,
        long   PreviousLeafCount,
        byte[] PreviousRoot)
    {
        private static ReadOnlySpan<byte> Magic => "VHRSEG01"u8;

        public byte[] ToBytes()
        {
            ArgumentNullException.ThrowIfNull(PreviousRoot);
            var buf  = new byte[Magic.Length + 4 + 8 + 8 + 4 + PreviousRoot.Length];
            var span = buf.AsSpan();

            Magic.CopyTo(span);
            BinaryPrimitives.WriteInt32BigEndian(span[8..12],  PreviousSegmentId);
            BinaryPrimitives.WriteInt64BigEndian(span[12..20], PreviousMmrSize);
            BinaryPrimitives.WriteInt64BigEndian(span[20..28], PreviousLeafCount);
            BinaryPrimitives.WriteInt32BigEndian(span[28..32], PreviousRoot.Length);
            PreviousRoot.CopyTo(span[32..]);
            return buf;
        }

        public static bool TryParse(ReadOnlySpan<byte> bytes, out SegmentGenesisAnchor? anchor)
        {
            anchor = null;
            if (bytes.Length < 32 || !bytes[..8].SequenceEqual(Magic))
                return false;

            int  prevSegId     = BinaryPrimitives.ReadInt32BigEndian(bytes[8..12]);
            long prevMmrSize   = BinaryPrimitives.ReadInt64BigEndian(bytes[12..20]);
            long prevLeafCount = BinaryPrimitives.ReadInt64BigEndian(bytes[20..28]);
            int  rootLen       = BinaryPrimitives.ReadInt32BigEndian(bytes[28..32]);

            if (rootLen < 0 || rootLen != bytes.Length - 32)
                return false;

            anchor = new SegmentGenesisAnchor(
                PreviousSegmentId: prevSegId,
                PreviousMmrSize:   prevMmrSize,
                PreviousLeafCount: prevLeafCount,
                PreviousRoot:      bytes[32..].ToArray());
            return true;
        }
    }

    /// <summary>
    /// Result of an append into a <see cref="RotatingSecureLog"/> including its segment ID.
    /// </summary>
    public readonly record struct RotatingAppendResult(
        int          SegmentId,
        AppendResult Entry);

    /// <summary>
    /// Segmented, rotating <see cref="SecureLog"/> for long-running operation on
    /// embedded/charging-station hardware with bounded flash storage and RAM.
    ///
    /// Creates numbered subdirectories <c>seg-000000</c>, <c>seg-000001</c>, etc.
    /// On each rotation, the final <see cref="Snapshot"/> of the sealed segment is
    /// anchored as a cryptographic <see cref="SegmentGenesisAnchor"/> (entry 0) in the new segment.
    /// Optionally prunes oldest segments beyond <see cref="RotationPolicy.MaxRetainedSegments"/>.
    /// </summary>
    public sealed class RotatingSecureLog : IDisposable
    {
        private const string SegmentPrefix = "seg-";

        private readonly string                  _rootDirectory;
        private readonly RotationPolicy          _policy;
        private readonly IMmrHasher              _hasher;
        private readonly Func<long>?             _timestampSource;
        private readonly FrameFormat?            _frameFormat;
        private readonly Action<int, Snapshot>?  _onSegmentSealed;
        private readonly ILogger?                _logger;
        private readonly Lock                    _lock = new();

        private SecureLog _current;
        private int       _currentSegmentId;
        private bool      _disposed;

        public static RotatingSecureLog Open(
            string                  rootDirectory,
            RotationPolicy?         policy          = null,
            IMmrHasher?             hasher          = null,
            Func<long>?             timestampSource = null,
            FrameFormat?            frameFormat     = null,
            Action<int, Snapshot>?  onSegmentSealed = null,
            ILogger?                logger          = null)
        {
            ArgumentNullException.ThrowIfNull(rootDirectory);
            policy ??= new RotationPolicy();
            if (policy.MaxEntriesPerSegment < 2)
                throw new ArgumentOutOfRangeException(nameof(policy), "MaxEntriesPerSegment must be >= 2 (room for genesis anchor + data).");
            if (policy.MaxBytesPerSegment <= 0)
                throw new ArgumentOutOfRangeException(nameof(policy), "MaxBytesPerSegment must be > 0.");
            if (policy.MaxRetainedSegments is <= 0)
                throw new ArgumentOutOfRangeException(nameof(policy), "MaxRetainedSegments must be null or >= 1.");

            Directory.CreateDirectory(rootDirectory);

            var actualHasher = hasher ?? new Sha256MmrHasher();
            var existing     = DiscoverSegmentIds(rootDirectory);
            int activeId     = existing.Count > 0 ? existing[^1] : 0;

            var activeLog = SecureLog.Open(
                GetSegmentDirectory(rootDirectory, activeId),
                actualHasher,
                timestampSource,
                frameFormat,
                policy.MaxReplayEntriesPerSegment,
                logger);

            return new RotatingSecureLog(
                rootDirectory, policy, actualHasher, timestampSource, frameFormat,
                onSegmentSealed, logger, activeLog, activeId);
        }

        private RotatingSecureLog(
            string                  rootDirectory,
            RotationPolicy          policy,
            IMmrHasher              hasher,
            Func<long>?             timestampSource,
            FrameFormat?            frameFormat,
            Action<int, Snapshot>?  onSegmentSealed,
            ILogger?                logger,
            SecureLog               current,
            int                     currentSegmentId)
        {
            _rootDirectory    = rootDirectory;
            _policy           = policy;
            _hasher           = hasher;
            _timestampSource  = timestampSource;
            _frameFormat      = frameFormat;
            _onSegmentSealed  = onSegmentSealed;
            _logger           = logger;
            _current          = current;
            _currentSegmentId = currentSegmentId;
        }

        public int            CurrentSegmentId { get { lock (_lock) return _currentSegmentId; } }
        public RotationPolicy Policy           => _policy;
        public string         RootDirectory    => _rootDirectory;

        /// <summary>Sorted list of all segment IDs currently present on disk.</summary>
        public IReadOnlyList<int> GetSegmentIds()
        {
            lock (_lock)
                return DiscoverSegmentIds(_rootDirectory);
        }

        /// <summary>Current snapshot of the active segment.</summary>
        public Snapshot CurrentSnapshot()
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _current.CurrentSnapshot();
            }
        }

        public RotatingAppendResult Append(string text, AppendOptions? options = null)
            => Append(Encoding.UTF8.GetBytes(text), options);

        public RotatingAppendResult Append(ReadOnlySpan<byte> payload, AppendOptions? options = null)
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);

                if (NeedsRotationUnsafe(payload.Length))
                    RotateUnsafe();

                var res = _current.Append(payload, options);
                return new RotatingAppendResult(_currentSegmentId, res);
            }
        }

        /// <summary>Forces immediate rotation into a new segment with a genesis anchor.</summary>
        public int RotateNow()
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                RotateUnsafe();
                return _currentSegmentId;
            }
        }

        /// <summary>Opens a historical (or active) segment in read-only mode for read/proof queries.</summary>
        public SecureLog OpenSegment(int segmentId)
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (segmentId == _currentSegmentId)
                    _current.Flush();
            }

            string segDir = GetSegmentDirectory(_rootDirectory, segmentId);
            if (!Directory.Exists(segDir))
                throw new DirectoryNotFoundException($"Segment {segmentId} does not exist in '{_rootDirectory}'.");

            return SecureLog.OpenReadOnly(segDir, _hasher, _frameFormat, _logger);
        }

        /// <summary>
        /// Verifies all retained segments on disk (leaf hashes + internal MMR consistency)
        /// as well as the strictly contiguous cryptographic genesis anchor chain between consecutive segments.
        /// </summary>
        public bool VerifyChain()
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _current.Flush();

                var segIds = DiscoverSegmentIds(_rootDirectory);
                if (segIds.Count == 0) return true;

                int?      prevSegId = null;
                Snapshot? prevSnap  = null;

                foreach (int segId in segIds)
                {
                    if (prevSegId is { } expectedPrev && segId != expectedPrev + 1)
                        return false; // Missing intermediate segment!

                    bool isActive = segId == _currentSegmentId;
                    SecureLog? seg = null;
                    try
                    {
                        seg = isActive
                            ? _current
                            : SecureLog.OpenReadOnly(GetSegmentDirectory(_rootDirectory, segId), _hasher, _frameFormat, _logger);

                        if (!VerifySegmentAndLink(seg, segId, prevSegId, prevSnap, out var curSnap))
                            return false;

                        prevSegId = segId;
                        prevSnap  = curSnap;
                    }
                    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or EndOfStreamException)
                    {
                        return false;
                    }
                    finally
                    {
                        if (!isActive) seg?.Dispose();
                    }
                }

                return true;
            }
        }

        /// <summary>
        /// Verifies a rotating log directory on disk in strictly read-only mode without creating
        /// or mutating any files. Throws <see cref="DirectoryNotFoundException"/> if <paramref name="rootDirectory"/>
        /// does not exist.
        /// </summary>
        public static bool VerifyChainReadOnly(
            string       rootDirectory,
            out int      segmentCount,
            IMmrHasher?  hasher      = null,
            FrameFormat? frameFormat = null,
            ILogger?     logger      = null)
        {
            ArgumentNullException.ThrowIfNull(rootDirectory);
            if (!Directory.Exists(rootDirectory))
                throw new DirectoryNotFoundException($"RotatingSecureLog directory '{rootDirectory}' does not exist.");

            var actualHasher = hasher ?? new Sha256MmrHasher();
            var segIds       = DiscoverSegmentIds(rootDirectory);
            segmentCount     = segIds.Count;
            if (segIds.Count == 0)
                return true;

            int?      prevSegId = null;
            Snapshot? prevSnap  = null;

            foreach (int segId in segIds)
            {
                if (prevSegId is { } expectedPrev && segId != expectedPrev + 1)
                    return false; // Missing intermediate segment!

                try
                {
                    using var seg = SecureLog.OpenReadOnly(
                        GetSegmentDirectory(rootDirectory, segId),
                        actualHasher,
                        frameFormat,
                        logger);

                    if (!VerifySegmentAndLink(seg, segId, prevSegId, prevSnap, out var curSnap))
                        return false;

                    prevSegId = segId;
                    prevSnap  = curSnap;
                }
                catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or EndOfStreamException)
                {
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Verifies a rotating log directory on disk in strictly read-only mode without creating
        /// or mutating any files.
        /// </summary>
        public static bool VerifyChainReadOnly(
            string       rootDirectory,
            IMmrHasher?  hasher      = null,
            FrameFormat? frameFormat = null,
            ILogger?     logger      = null)
            => VerifyChainReadOnly(rootDirectory, out _, hasher, frameFormat, logger);

        private static bool VerifySegmentAndLink(
            SecureLog seg,
            int       segId,
            int?      prevSegId,
            Snapshot? prevSnap,
            out Snapshot currentSnap)
        {
            currentSnap = default;

            if (!seg.VerifyInternalConsistency())
                return false;

            long count = seg.EntryCount;
            for (long i = 0; i < count; i++)
                if (!seg.VerifyEntry(i))
                    return false;

            if (prevSegId is { } pId && prevSnap is { } pSnap)
            {
                if (segId != pId + 1)
                    return false;
                if (count == 0)
                    return false;

                var genesis = seg.Read(0);
                if (!SegmentGenesisAnchor.TryParse(genesis.Payload, out var anchor) || anchor is null)
                    return false;

                if (anchor.PreviousSegmentId != pId
                    || anchor.PreviousMmrSize != pSnap.MmrSize
                    || anchor.PreviousLeafCount != pSnap.LeafCount
                    || !CryptographicOperations.FixedTimeEquals(anchor.PreviousRoot, pSnap.Root))
                {
                    return false;
                }
            }

            currentSnap = seg.CurrentSnapshot();
            return true;
        }

        public void Flush()
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                _current.Flush();
            }
        }

        private bool NeedsRotationUnsafe(int incomingPayloadBytes)
        {
            // Segment 0 needs at least 1 entry before rotating; subsequent segments start with
            // entry 0 = SegmentGenesisAnchor, so require at least 1 user entry (EntryCount > 1)
            // before rotating to avoid creating empty genesis-only segments on oversized payloads.
            long minEntriesBeforeRotation = _currentSegmentId > 0 ? 1 : 0;
            if (_current.EntryCount <= minEntriesBeforeRotation)
                return false;

            if (_current.EntryCount >= _policy.MaxEntriesPerSegment)
                return true;

            long projected = checked(_current.LogFileLength + _current.FrameFormat.HeaderSize + incomingPayloadBytes);
            return projected > _policy.MaxBytesPerSegment;
        }

        private void RotateUnsafe()
        {
            _current.Flush();
            int      sealedId   = _currentSegmentId;
            Snapshot sealedSnap = _current.CurrentSnapshot();

            _logger?.LogInformation(
                "RotatingSecureLog ({Dir}): sealing segment {SegId} (entries={Entries}, mmrSize={Size}).",
                _rootDirectory, sealedId, sealedSnap.LeafCount, sealedSnap.MmrSize);

            // Initialize next segment and durably write genesis anchor BEFORE closing _current,
            // so on failure _current remains open and usable (SPEC §3.6).
            int nextId = sealedId + 1;
            var nextLog = SecureLog.Open(
                GetSegmentDirectory(_rootDirectory, nextId),
                _hasher,
                _timestampSource,
                _frameFormat,
                _policy.MaxReplayEntriesPerSegment,
                _logger);

            try
            {
                var anchor = new SegmentGenesisAnchor(
                    PreviousSegmentId: sealedId,
                    PreviousMmrSize:   sealedSnap.MmrSize,
                    PreviousLeafCount: sealedSnap.LeafCount,
                    PreviousRoot:      sealedSnap.Root);
                nextLog.Append(anchor.ToBytes());
            }
            catch
            {
                nextLog.Dispose();
                throw;
            }

            var oldCurrent    = _current;
            _current          = nextLog;
            _currentSegmentId = nextId;

            oldCurrent.Dispose();

            try
            {
                _onSegmentSealed?.Invoke(sealedId, sealedSnap);
            }
            catch (Exception ex)
            {
                _logger?.LogError(ex, "onSegmentSealed callback failed for segment {SegId}.", sealedId);
                throw;
            }
            finally
            {
                PruneOldSegmentsUnsafe();
            }
        }

        private void PruneOldSegmentsUnsafe()
        {
            if (_policy.MaxRetainedSegments is not { } maxKeep)
                return;

            var segIds = DiscoverSegmentIds(_rootDirectory);
            int toDelete = segIds.Count - maxKeep;
            for (int i = 0; i < toDelete; i++)
            {
                int oldId = segIds[i];
                if (oldId == _currentSegmentId) continue;

                string dir = GetSegmentDirectory(_rootDirectory, oldId);
                try
                {
                    Directory.Delete(dir, recursive: true);
                    _logger?.LogInformation("RotatingSecureLog: pruned old segment {SegId} ({Dir}).", oldId, dir);
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "RotatingSecureLog: failed to prune segment {SegId}.", oldId);
                }
            }
        }

        private static string GetSegmentDirectory(string rootDir, int segmentId)
            => Path.Combine(rootDir, $"{SegmentPrefix}{segmentId:D6}");

        private static List<int> DiscoverSegmentIds(string rootDir)
        {
            var ids = new List<int>();
            if (!Directory.Exists(rootDir)) return ids;

            foreach (string sub in Directory.EnumerateDirectories(rootDir, $"{SegmentPrefix}*"))
            {
                string name = Path.GetFileName(sub);
                if (name.StartsWith(SegmentPrefix, StringComparison.Ordinal)
                    && int.TryParse(name.AsSpan(SegmentPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out int id))
                {
                    ids.Add(id);
                }
            }
            ids.Sort();
            return ids;
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed) return;
                _disposed = true;
                _current.Dispose();
            }
        }
    }

}
