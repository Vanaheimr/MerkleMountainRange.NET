using System.Buffers.Binary;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Sidecar store for replay protection. Maps (ProducerId, ProducerSeq) pairs
    /// to their corresponding LeafIndex.
    ///
    /// File layout: append-only sequence of records, each formatted as:
    /// <code>
    ///   [producerIdLen:2 BE][producerId UTF-8][producerSeq:8 BE][leafIndex:8 BE]
    /// </code>
    /// Optionally, <see cref="MaxEntries"/> bounds the in-memory cache via FIFO eviction
    /// for resource-constrained embedded systems (e.g. charging stations).
    /// </summary>
    public sealed class ReplayProtectionStore : IDisposable
    {
        private readonly string                            _path;
        private          FileStream                        _stream;
        private readonly Dictionary<(string, long), long>  _map            = new();
        private readonly Queue<(string, long)>             _evictionOrder  = new();
        private readonly Lock                              _lock           = new();
        private readonly int                               _maxEntries;
        private readonly ILogger?                          _logger;
        private          bool                              _disposed;
        private const int MaxProducerIdLen = 1024;

        public static ReplayProtectionStore Open(string path, int maxEntries = 0, ILogger? logger = null)
        {
            if (maxEntries < 0)
                throw new ArgumentOutOfRangeException(nameof(maxEntries), "maxEntries must be >= 0 (0 = unlimited).");

            var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
            try
            {
                return new ReplayProtectionStore(path, fs, maxEntries, logger);
            }
            catch
            {
                fs.Dispose();
                throw;
            }
        }

        private ReplayProtectionStore(string path, FileStream stream, int maxEntries, ILogger? logger)
        {
            _path       = path;
            _stream     = stream;
            _maxEntries = maxEntries;
            _logger     = logger;
            Replay();
        }

        public int MaxEntries => _maxEntries;

        public int Count
        {
            get { lock (_lock) { ObjectDisposedException.ThrowIf(_disposed, this); return _map.Count; } }
        }

        /// <summary>Returns true if this producer sequence has already been recorded.</summary>
        public bool TryGet(string producerId, long producerSeq, out long leafIndex)
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _map.TryGetValue((producerId, producerSeq), out leafIndex);
            }
        }

        /// <summary>Persists (producerId, producerSeq) -> leafIndex and flushes to disk.</summary>
        public void Add(string producerId, long producerSeq, long leafIndex)
        {
            ArgumentNullException.ThrowIfNull(producerId);
            var idBytes = Encoding.UTF8.GetBytes(producerId);
            if (idBytes.Length == 0 || idBytes.Length > MaxProducerIdLen)
                throw new ArgumentException($"producerId length must be in 1..{MaxProducerIdLen} bytes (got {idBytes.Length}).", nameof(producerId));

            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                var key = (producerId, producerSeq);
                if (_map.ContainsKey(key))
                    return; // already known, idempotent

                byte[] record = EncodeRecord(idBytes, producerSeq, leafIndex);
                _stream.Position = _stream.Length;
                _stream.Write(record);
                _stream.Flush(true);

                InsertInMemoryUnsafe(key, leafIndex);
            }
        }

        /// <summary>
        /// Removes all entries whose <c>leafIndex &gt;= validLeafCount</c> after power-loss recovery
        /// and rewrites the file compactly via atomic temp-file replacement. Returns the number of removed entries.
        /// </summary>
        public int PruneLeafIndicesAtOrAbove(long validLeafCount)
        {
            if (validLeafCount < 0)
                throw new ArgumentOutOfRangeException(nameof(validLeafCount));

            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                int removed = 0;
                var kept = new List<((string ProducerId, long ProducerSeq) Key, long LeafIndex)>(_map.Count);

                if (_maxEntries > 0)
                {
                    while (_evictionOrder.Count > 0)
                    {
                        var key = _evictionOrder.Dequeue();
                        if (!_map.TryGetValue(key, out long leafIdx))
                            continue;
                        if (leafIdx >= validLeafCount)
                        {
                            _map.Remove(key);
                            removed++;
                        }
                        else
                        {
                            kept.Add((key, leafIdx));
                        }
                    }
                    foreach (var (key, _) in kept)
                        _evictionOrder.Enqueue(key);
                }
                else
                {
                    foreach (var kv in _map)
                    {
                        if (kv.Value >= validLeafCount)
                            removed++;
                        else
                            kept.Add((kv.Key, kv.Value));
                    }
                    if (removed > 0)
                    {
                        _map.Clear();
                        foreach (var (key, leafIdx) in kept)
                            _map[key] = leafIdx;
                    }
                }

                if (removed > 0)
                {
                    RewriteFileUnsafe(kept);
                    _logger?.LogWarning(
                        "ReplayProtectionStore recovery: pruned {Removed} stale entry/entries with leafIndex >= {ValidLeafCount}.",
                        removed, validLeafCount);
                }

                return removed;
            }
        }

        /// <summary>
        /// Rewrites the sidecar file compactly via atomic temp-file replacement so only entries
        /// currently in the active window remain on disk (prevents unbounded file growth when <see cref="MaxEntries"/> &gt; 0).
        /// </summary>
        public void Compact()
        {
            lock (_lock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                var entries = new List<((string ProducerId, long ProducerSeq) Key, long LeafIndex)>(_map.Count);
                if (_maxEntries > 0)
                {
                    foreach (var key in _evictionOrder)
                        if (_map.TryGetValue(key, out long leafIdx))
                            entries.Add((key, leafIdx));
                }
                else
                {
                    foreach (var kv in _map)
                        entries.Add((kv.Key, kv.Value));
                }
                RewriteFileUnsafe(entries);
            }
        }

        private void InsertInMemoryUnsafe((string, long) key, long leafIndex)
        {
            if (!_map.TryAdd(key, leafIndex))
                return;

            if (_maxEntries > 0)
            {
                _evictionOrder.Enqueue(key);
                while (_map.Count > _maxEntries && _evictionOrder.Count > 0)
                {
                    var oldest = _evictionOrder.Dequeue();
                    _map.Remove(oldest);
                }
            }
        }

        private void RewriteFileUnsafe(List<((string ProducerId, long ProducerSeq) Key, long LeafIndex)> entries)
        {
            string tmpPath = _path + ".tmp";

            using (var tmpStream = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                foreach (var ((pid, seq), leafIdx) in entries)
                {
                    byte[] idBytes = Encoding.UTF8.GetBytes(pid);
                    tmpStream.Write(EncodeRecord(idBytes, seq, leafIdx));
                }
                tmpStream.Flush(true);
            }

            // Release current handle before atomic replacement (required on Windows),
            // then reopen so subsequent appends continue seamlessly.
            _stream.Dispose();
            try
            {
                File.Move(tmpPath, _path, overwrite: true);
            }
            finally
            {
                _stream = new FileStream(_path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
                _stream.Position = _stream.Length;
            }
        }

        private static byte[] EncodeRecord(byte[] idBytes, long producerSeq, long leafIndex)
        {
            byte[] record = new byte[2 + idBytes.Length + 8 + 8];
            BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(0, 2), (ushort)idBytes.Length);
            idBytes.CopyTo(record.AsSpan(2));
            BinaryPrimitives.WriteInt64BigEndian(record.AsSpan(2 + idBytes.Length, 8), producerSeq);
            BinaryPrimitives.WriteInt64BigEndian(record.AsSpan(2 + idBytes.Length + 8, 8), leafIndex);
            return record;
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
                if (idLen == 0 || idLen > MaxProducerIdLen)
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

                InsertInMemoryUnsafe((Encoding.UTF8.GetString(idBytes), producerSeq), leafIndex);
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
            long oldLen = _stream.Length;
            // Truncate partial trailing record cleanly at its start position
            _stream.SetLength(validEndPos);
            _stream.Position = validEndPos;
            _stream.Flush(true);
            _logger?.LogWarning(
                "ReplayProtectionStore recovery: truncated corrupted tail from {OldLen} to {NewLen} bytes.",
                oldLen, validEndPos);
        }

        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed) return;
                _disposed = true;
                _stream.Dispose();
            }
        }
    }

}
