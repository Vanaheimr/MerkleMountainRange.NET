using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace Vanaheimr.Mmr;

/// <summary>
/// Asynchroner Appender mit Batch-Flush und Backpressure.
/// Producer enqueuen ihre Payloads; ein einzelner Worker-Task drained den Channel,
/// schreibt einen Batch in <see cref="SecureLog"/> ohne Flush, und ruft am Ende
/// einen einzigen Flush für den ganzen Batch. Jeder Producer bekommt seinen
/// <see cref="AppendResult"/> erst, wenn sein Eintrag durabel auf Disk steht.
///
/// FlushBarrier-Mechanik: monoton steigende Sequenznummern (_nextSeq) plus
/// lückenlose Abschluss-Watermark (_completedWatermark). FlushAsync wartet,
/// bis alle Einträge &lt;= threshold vollständig abgeschlossen (inkl. Task-Status)
/// und geflusht sind.
/// </summary>
public sealed class AsyncSecureLog : IAsyncDisposable
{
    private readonly SecureLog                       _log;
    private readonly bool                            _ownsLog;
    private readonly Channel<PendingAppend>          _channel;
    private readonly Task                            _workerTask;
    private readonly CancellationTokenSource         _shutdown = new();
    private readonly int                             _maxBatchSize;
    private          int                             _disposed;

    // FlushBarrier-Zustand (Watermark + Out-of-Order-Menge für abgebrochene/überholende Writes)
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
        int            maxBatchSize     = 256)
    {
        var log = SecureLog.Open(directory, hasher, timestampSource, frameFormat);
        return new AsyncSecureLog(log, ownsLog: true, channelCapacity, maxBatchSize);
    }

    public AsyncSecureLog(
        SecureLog log,
        bool      ownsLog          = false,
        int       channelCapacity  = 8192,
        int       maxBatchSize     = 256)
    {
        ArgumentNullException.ThrowIfNull(log);
        if (channelCapacity < 1)  throw new ArgumentOutOfRangeException(nameof(channelCapacity));
        if (maxBatchSize < 1)     throw new ArgumentOutOfRangeException(nameof(maxBatchSize));

        _log          = log;
        _ownsLog      = ownsLog;
        _maxBatchSize = maxBatchSize;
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

        // Channel voll oder geschlossen: asynchron nachschreiben, ohne den Task-Wrapper zu verdoppeln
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

    /// <summary>Erzwingt Flush aller bereits enqueueten Einträge — watermark-basierte Barrier.</summary>
    public Task FlushAsync(CancellationToken cancellationToken = default)
    {
        long threshold = Volatile.Read(ref _nextSeq);
        long completed = Volatile.Read(ref _completedWatermark);
        if (completed >= threshold) return Task.CompletedTask;

        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_flushLock)
        {
            // Nochmal prüfen unter Lock, gegen Race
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
            for (int i = 0; i < batch.Count; i++)
            {
                batch[i].DisposeCancellation();
                batch[i].Tcs.TrySetException(ex);
            }
            MarkBatchCompleted(batch);
            return;
        }

        // Alle TaskCompletionSources werden synchron auf Completed gesetzt,
        // BEVOR die Flush-Barriers aufgelöst werden.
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

        // Pending Flush-Barriers absägen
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
