using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace Vanaheimr.Mmr;

/// <summary>
/// Asynchroner Appender mit Batch-Flush und Backpressure.
/// Producer enqueuen ihre Payloads; ein einzelner Worker-Task drained den Channel,
/// schreibt einen Batch in <see cref="SecureLog"/> ohne Flush, und ruft am Ende
/// einen einzigen Flush für den ganzen Batch.  Jeder Producer bekommt seinen
/// <see cref="AppendResult"/> erst, wenn sein Eintrag durabel auf Disk steht.
///
/// FlushBarrier-Mechanik: zwei Counter (enqueued, completed) plus eine Liste
/// pending Flushes mit Schwellwerten.  FlushAsync wartet, bis completed &gt;=
/// enqueued zum Zeitpunkt des Aufrufs.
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

    // FlushBarrier-Zähler
    private          long                            _enqueuedCount;
    private          long                            _completedCount;
    private readonly object                          _flushLock = new();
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

    public async ValueTask<AppendResult> EnqueueAsync(
        byte[]            payload,
        AppendOptions?    options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);

        var pending = new PendingAppend(payload, options);
        Interlocked.Increment(ref _enqueuedCount);
        await _channel.Writer.WriteAsync(pending, cancellationToken).ConfigureAwait(false);

        await using var _ = cancellationToken.Register(
            static state => ((PendingAppend)state!).Tcs.TrySetCanceled(),
            pending).ConfigureAwait(false);

        return await pending.Tcs.Task.ConfigureAwait(false);
    }

    public async IAsyncEnumerable<AppendResult> EnqueueRangeAsync(
        IAsyncEnumerable<byte[]>                  source,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);

        var inflight = new Queue<PendingAppend>();
        await foreach (var payload in source.WithCancellation(cancellationToken).ConfigureAwait(false))
        {
            var p = new PendingAppend(payload, null);
            Interlocked.Increment(ref _enqueuedCount);
            await _channel.Writer.WriteAsync(p, cancellationToken).ConfigureAwait(false);
            inflight.Enqueue(p);
            while (inflight.Count > 0 && inflight.Peek().Tcs.Task.IsCompleted)
                yield return await inflight.Dequeue().Tcs.Task.ConfigureAwait(false);
        }
        while (inflight.Count > 0)
            yield return await inflight.Dequeue().Tcs.Task.ConfigureAwait(false);
    }

    /// <summary>Erzwingt Flush aller bereits enqueueten Einträge — counter-basierte Barrier.</summary>
    public Task FlushAsync(CancellationToken cancellationToken = default)
    {
        long threshold = Volatile.Read(ref _enqueuedCount);
        long completed = Volatile.Read(ref _completedCount);
        if (completed >= threshold) return Task.CompletedTask;

        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_flushLock)
        {
            // Nochmal prüfen unter Lock, gegen Race
            completed = Volatile.Read(ref _completedCount);
            if (completed >= threshold) return Task.CompletedTask;
            _pendingFlushes.AddLast((threshold, tcs));
        }
        return tcs.Task.WaitAsync(cancellationToken);
    }

    private async Task WorkerLoopAsync()
    {
        var batch = new List<PendingAppend>(_maxBatchSize);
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
                item.Tcs.TrySetCanceled();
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
                batch[i].Tcs.TrySetException(ex);
            // completed nicht hochzählen, sonst öffnen wir Barrier-Tcs trotz Fehler.
            // Stattdessen: zählen wir trotzdem hoch, aber die Caller-Tasks sind alle exception-faulted.
            Interlocked.Add(ref _completedCount, batch.Count);
            ResolveFlushBarriers();
            return;
        }

        for (int i = 0; i < batch.Count; i++)
            batch[i].Tcs.TrySetResult(batch[i].Result);

        Interlocked.Add(ref _completedCount, batch.Count);
        ResolveFlushBarriers();
    }

    private void ResolveFlushBarriers()
    {
        long completed = Volatile.Read(ref _completedCount);
        List<TaskCompletionSource>? toResolve = null;

        lock (_flushLock)
        {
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
        }

        if (toResolve is not null)
            foreach (var tcs in toResolve) tcs.TrySetResult();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;

        _channel.Writer.TryComplete();
        try { await _workerTask.ConfigureAwait(false); }
        catch { /* logged via individual TCS already */ }

        // Pending Flush-Barriers absägen
        lock (_flushLock)
        {
            foreach (var (_, tcs) in _pendingFlushes)
                tcs.TrySetCanceled();
            _pendingFlushes.Clear();
        }

        _shutdown.Cancel();
        _shutdown.Dispose();

        if (_ownsLog) _log.Dispose();
    }

    private sealed class PendingAppend
    {
        public PendingAppend(byte[] payload, AppendOptions? options)
        {
            Payload = payload;
            Options = options;
        }

        public byte[]         Payload { get; }
        public AppendOptions? Options { get; }
        public AppendResult   Result  { get; set; }
        public TaskCompletionSource<AppendResult> Tcs { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
