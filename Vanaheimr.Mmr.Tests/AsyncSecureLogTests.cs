using System.Text;
using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests;

[TestFixture]
public class AsyncSecureLogTests
{
    private string _dir = string.Empty;

    [SetUp]
    public void SetUp()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"vmmr-async-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    [TearDown]
    public void TearDown() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    [Test, CancelAfter(60_000)]
    public async Task Many_Concurrent_Appends_Roundtrip()
    {
        const int total = 5_000;
        byte[] expectedRoot;
        await using (var log = AsyncSecureLog.Open(_dir, channelCapacity: 1024, maxBatchSize: 128))
        {
            var tasks = new Task<AppendResult>[total];
            for (int i = 0; i < total; i++)
                tasks[i] = log.EnqueueAsync(Encoding.UTF8.GetBytes($"async-{i}")).AsTask();
            await Task.WhenAll(tasks);
            expectedRoot = tasks[^1].Result.Root;
            Assert.That(log.EntryCount, Is.EqualTo(total));
        }
        using var sync = SecureLog.Open(_dir);
        Assert.Multiple(() =>
        {
            Assert.That(sync.EntryCount, Is.EqualTo(total));
            Assert.That(sync.ComputeRoot(), Is.EqualTo(expectedRoot));
        });
    }

    [Test, CancelAfter(30_000)]
    public async Task FlushAsync_Waits_For_All_Enqueued()
    {
        await using var log = AsyncSecureLog.Open(_dir);
        const int n = 1_000;
        var pending = new List<Task<AppendResult>>(n);
        for (int i = 0; i < n; i++)
            pending.Add(log.EnqueueAsync(Encoding.UTF8.GetBytes($"x-{i}")).AsTask());

        await log.FlushAsync();

        Assert.That(pending.All(t => t.IsCompletedSuccessfully), Is.True);
        Assert.That(log.EntryCount, Is.EqualTo(n));
    }

    [Test, CancelAfter(10_000)]
    public async Task FlushAsync_Returns_Immediately_When_Nothing_Pending()
    {
        await using var log = AsyncSecureLog.Open(_dir);
        var t = log.FlushAsync();
        Assert.That(t.IsCompleted, Is.True, "should be synchronously complete");
        await t;
    }

    [Test, CancelAfter(30_000)]
    public async Task Multiple_FlushAsync_Resolved_When_Worker_Catches_Up()
    {
        await using var log = AsyncSecureLog.Open(_dir, channelCapacity: 32, maxBatchSize: 4);
        for (int i = 0; i < 100; i++)
            await log.EnqueueAsync(Encoding.UTF8.GetBytes($"y-{i}"));

        // Mehrere Flush-Tasks parallel
        var f1 = log.FlushAsync();
        var f2 = log.FlushAsync();
        var f3 = log.FlushAsync();
        await Task.WhenAll(f1, f2, f3);

        Assert.That(log.EntryCount, Is.EqualTo(100));
    }
}
