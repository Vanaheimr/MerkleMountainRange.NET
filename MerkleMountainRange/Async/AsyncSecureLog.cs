using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Asynchronous appender with batch flushing and backpressure.
    /// Producers enqueue payloads; a single worker task drains the channel,
    /// writes a batch to <see cref="SecureLog"/> without flushing, and issues a single
    /// flush for the entire batch. Each producer receives its <see cref="AppendResult"/>
    /// only after its entry is durable on disk.
    ///
    /// FlushBarrier mechanism: monotonically increasing sequence numbers (_nextSeq) plus
    /// a contiguous completion watermark (_completedWatermark). FlushAsync waits until
    /// all entries &lt;= threshold are fully completed (including Task status) and flushed.
    /// </summary>
    public sealed class AsyncSecureLog : IAsyncDisposable
    {
        private readonly SecureLog                       _log;
        private readonly bool                            _ownsLog;
        private readonly Channel<PendingAppend>          _channel;
        private readonly Task                            _workerTask;
        private readonly CancellationTokenSource         _shutdown = new();
        private readonly int                             _maxBatchSize;
        private readonly ILogger?                        _logger;
        private          int                             _disposed;

        // FlushBarrier state (watermark + out-of-order set for canceled/overtaking writes)
        private          long                            _nextSeq;
        private          long                            _completedWatermark;
        private readonly Lock                            _flushLock = new();
        private readonly HashSet<long>                   _completedAboveWatermark = new();
        private readonly LinkedList<(long Threshold, TaskCompletionSource Tcs)> _pendingFlushes = new();

        public static AsyncSecureLog Open(
            string         directory,
            IMmrHasher?    hasher           = null,
            Func<long>?    timestampSource  = null,
            FrameFormat?   frameFormat      = null,
            int            channelCapacity  = 8192,
            int            maxBatchSize     = 256,
            int            maxReplayEntries = 0,
            ILogger?       logger           = null)
        {
            var log = SecureLog.Open(directory, hasher, timestampSource, frameFormat, maxReplayEntries, logger);
            return new AsyncSecureLog(log, ownsLog: true, channelCapacity, maxBatchSize, logger);
        }

        public AsyncSecureLog(
            SecureLog log,
            bool      ownsLog          = false,
            int       channelCapacity  = 8192,
            int       maxBatchSize     = 256,
            ILogger?  logger           = null)
        {
            ArgumentNullException.ThrowIfNull(log);
            if (channelCapacity < 1)  throw new ArgumentOutOfRangeException(nameof(channelCapacity));
            if (maxBatchSize < 1)     throw new ArgumentOutOfRangeException(nameof(maxBatchSize));

            _log          = log;
            _ownsLog      = ownsLog;
            _maxBatchSize = maxBatchSize;
            _logger       = logger;
            _channel      = Channel.CreateBounded<PendingAppend>(
                new BoundedChannelOptions(channelCapacity)
                {
                    SingleReader = true,
                    SingleWriter = false,
                    FullMode     = BoundedChannelFullMode.Wait,
                });

            _workerTask = Task.Run(WorkerLoopAsync);
        }

        public long EntryCount => _log.EntryCount;
        public long MmrSize    => _log.MmrSize;

        public ValueTask<AppendResult> EnqueueAsync(
            byte[]            payload,
            AppendOptions?    options = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(payload);
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);
            if (cancellationToken.IsCancellationRequested)
                return ValueTask.FromCanceled<AppendResult>(cancellationToken);

            long seq = Interlocked.Increment(ref _nextSeq);
            var pending = new PendingAppend(seq, payload, options);
            if (cancellationToken.CanBeCanceled)
            {
                pending.CancellationRegistration = cancellationToken.Register(
                    static state =>
                    {
                        var (p, ct) = ((PendingAppend, CancellationToken))state!;
                        p.Tcs.TrySetCanceled(ct);
                    },
                    (pending, cancellationToken));
            }

            if (_channel.Writer.TryWrite(pending))
                return new ValueTask<AppendResult>(pending.Tcs.Task);

            // Channel full or closed: write asynchronously without double-wrapping the returned task
            _ = WriteSlowAsync(pending, cancellationToken);
            return new ValueTask<AppendResult>(pending.Tcs.Task);
        }

        private async Task WriteSlowAsync(PendingAppend pending, CancellationToken cancellationToken)
        {
            try
            {
                await _channel.Writer.WriteAsync(pending, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException oce)
            {
                pending.DisposeCancellation();
                pending.Tcs.TrySetCanceled(oce.CancellationToken.CanBeCanceled ? oce.CancellationToken : cancellationToken);
                MarkCompleted(pending.Seq);
            }
            catch (Exception ex)
            {
                pending.DisposeCancellation();
                pending.Tcs.TrySetException(ex);
                MarkCompleted(pending.Seq);
            }
        }

        public async IAsyncEnumerable<AppendResult> EnqueueRangeAsync(
            IAsyncEnumerable<byte[]>                  source,
            [EnumeratorCancellation] CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);

            var inflight = new Queue<Task<AppendResult>>();
            await foreach (var payload in source.WithCancellation(cancellationToken).ConfigureAwait(false))
            {
                await _channel.Writer.WaitToWriteAsync(cancellationToken).ConfigureAwait(false);
                inflight.Enqueue(EnqueueAsync(payload, null, cancellationToken).AsTask());
                while (inflight.Count > 0 && inflight.Peek().IsCompleted)
                    yield return await inflight.Dequeue().ConfigureAwait(false);
            }
            while (inflight.Count > 0)
                yield return await inflight.Dequeue().ConfigureAwait(false);
        }

        /// <summary>Forces flushing of all previously enqueued entries via a watermark barrier.</summary>
        public Task FlushAsync(CancellationToken cancellationToken = default)
        {
            long threshold = Volatile.Read(ref _nextSeq);
            long completed = Volatile.Read(ref _completedWatermark);
            if (completed >= threshold) return Task.CompletedTask;

            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_flushLock)
            {
                // Re-check under lock to prevent races
                completed = Volatile.Read(ref _completedWatermark);
                if (completed >= threshold) return Task.CompletedTask;
                _pendingFlushes.AddLast((threshold, tcs));
            }
            return cancellationToken.CanBeCanceled ? tcs.Task.WaitAsync(cancellationToken) : tcs.Task;
        }

        private async Task WorkerLoopAsync()
        {
            var batch  = new List<PendingAppend>(_maxBatchSize);
            var reader = _channel.Reader;

            try
            {
                while (await reader.WaitToReadAsync(_shutdown.Token).ConfigureAwait(false))
                {
                    batch.Clear();
                    while (batch.Count < _maxBatchSize && reader.TryRead(out var item))
                        batch.Add(item);
                    if (batch.Count == 0) continue;

                    ProcessBatch(batch);
                }
            }
            catch (OperationCanceledException) { /* shutdown */ }
            finally
            {
                while (reader.TryRead(out var item))
                {
                    item.DisposeCancellation();
                    item.Tcs.TrySetCanceled();
                    MarkCompleted(item.Seq);
                }
            }
        }

        private void ProcessBatch(List<PendingAppend> batch)
        {
            try
            {
                for (int i = 0; i < batch.Count; i++)
                    batch[i].Result = _log.AppendNoFlush(batch[i].Payload, batch[i].Options);
                _log.Flush();
            }
            catch (Exception ex)
            {
                _logger?.LogError(ex, "AsyncSecureLog: batch write/flush failed for {Count} entries.", batch.Count);
                for (int i = 0; i < batch.Count; i++)
                {
                    batch[i].DisposeCancellation();
                    batch[i].Tcs.TrySetException(ex);
                }
                MarkBatchCompleted(batch);
                return;
            }

            // Transition all TaskCompletionSources synchronously to Completed
            // BEFORE resolving flush barriers.
            for (int i = 0; i < batch.Count; i++)
            {
                batch[i].DisposeCancellation();
                batch[i].Tcs.TrySetResult(batch[i].Result);
            }

            MarkBatchCompleted(batch);
        }

        private void MarkCompleted(long seq)
        {
            List<TaskCompletionSource>? toResolve = null;

            lock (_flushLock)
            {
                AdvanceWatermarkUnsafe(seq);
                toResolve = CollectResolvedBarriersUnsafe();
            }

            if (toResolve is not null)
                foreach (var tcs in toResolve) tcs.TrySetResult();
        }

        private void MarkBatchCompleted(List<PendingAppend> batch)
        {
            List<TaskCompletionSource>? toResolve = null;

            lock (_flushLock)
            {
                for (int i = 0; i < batch.Count; i++)
                    AdvanceWatermarkUnsafe(batch[i].Seq);
                toResolve = CollectResolvedBarriersUnsafe();
            }

            if (toResolve is not null)
                foreach (var tcs in toResolve) tcs.TrySetResult();
        }

        private void AdvanceWatermarkUnsafe(long seq)
        {
            long wm = _completedWatermark;
            if (seq == wm + 1)
            {
                wm++;
                while (_completedAboveWatermark.Remove(wm + 1))
                    wm++;
                Volatile.Write(ref _completedWatermark, wm);
            }
            else if (seq > wm + 1)
            {
                _completedAboveWatermark.Add(seq);
            }
        }

        private List<TaskCompletionSource>? CollectResolvedBarriersUnsafe()
        {
            long completed = _completedWatermark;
            List<TaskCompletionSource>? toResolve = null;

            var node = _pendingFlushes.First;
            while (node is not null)
            {
                var next = node.Next;
                if (completed >= node.Value.Threshold)
                {
                    toResolve ??= new List<TaskCompletionSource>();
                    toResolve.Add(node.Value.Tcs);
                    _pendingFlushes.Remove(node);
                }
                node = next;
            }

            return toResolve;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 1) return;

            _channel.Writer.TryComplete();
            try { await _workerTask.ConfigureAwait(false); }
            catch { /* logged via individual TCS already */ }

            // Cancel pending flush barriers
            List<TaskCompletionSource>? canceled = null;
            lock (_flushLock)
            {
                if (_pendingFlushes.Count > 0)
                {
                    canceled = new List<TaskCompletionSource>(_pendingFlushes.Count);
                    foreach (var (_, tcs) in _pendingFlushes)
                        canceled.Add(tcs);
                    _pendingFlushes.Clear();
                }
            }
            if (canceled is not null)
                foreach (var tcs in canceled) tcs.TrySetCanceled();

            _shutdown.Cancel();
            _shutdown.Dispose();

            if (_ownsLog) _log.Dispose();
        }

        private sealed class PendingAppend
        {
            public PendingAppend(long seq, byte[] payload, AppendOptions? options)
            {
                Seq     = seq;
                Payload = payload;
                Options = options;
            }

            public long           Seq     { get; }
            public byte[]         Payload { get; }
            public AppendOptions? Options { get; }
            public AppendResult   Result  { get; set; }
            public CancellationTokenRegistration CancellationRegistration { get; set; }
            public TaskCompletionSource<AppendResult> Tcs { get; } =
                new(TaskCreationOptions.RunContinuationsAsynchronously);

            public void DisposeCancellation() => CancellationRegistration.Dispose();
        }
    }

}
