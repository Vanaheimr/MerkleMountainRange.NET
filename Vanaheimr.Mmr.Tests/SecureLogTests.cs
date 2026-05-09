using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests;

[TestFixture]
public class SecureLogTests
{
    private string _dir = string.Empty;

    [SetUp]
    public void SetUp()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"vmmr-slog-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    [TearDown]
    public void TearDown()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
    }

    [Test]
    public void Append_Reopen_Verify()
    {
        byte[] expectedRoot;
        using (var log = SecureLog.Open(_dir))
        {
            for (int i = 0; i < 25; i++) log.Append($"event-{i}");
            expectedRoot = log.ComputeRoot();
            for (long i = 0; i < 25; i++) Assert.That(log.VerifyEntry(i), Is.True);
        }
        using (var log = SecureLog.Open(_dir))
        {
            Assert.Multiple(() =>
            {
                Assert.That(log.EntryCount, Is.EqualTo(25));
                Assert.That(log.ComputeRoot(), Is.EqualTo(expectedRoot));
            });
        }
    }

    [Test]
    public void New_File_Has_Default_Frame_Format()
    {
        using var log = SecureLog.Open(_dir);
        log.Append("hello");
        Assert.That(log.FrameFormat.FormatId, Is.EqualTo(DefaultFrameFormat.Id));
    }

    [Test]
    public void Inclusion_Proof_From_SecureLog_Verifies_Against_Root()
    {
        using var log = SecureLog.Open(_dir);
        for (int i = 0; i < 30; i++) log.Append($"x-{i}");
        var root  = log.ComputeRoot();
        var proof = log.CreateInclusionProof(13);
        Assert.That(MerkleMountainRange.VerifyInclusionProof(log.Hasher, proof, root), Is.True);
    }
}

[TestFixture]
public class ReplayProtectionTests
{
    private string _dir = string.Empty;

    [SetUp]
    public void SetUp()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"vmmr-replay-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    [TearDown]
    public void TearDown() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    [Test]
    public void Same_Producer_Sequence_Returns_Existing_Leaf()
    {
        using var log = SecureLog.Open(_dir);
        var opts = new AppendOptions(ProducerId: "cp42", ProducerSequence: 7);
        var r1 = log.Append("first"u8, opts);
        var r2 = log.Append("retry"u8, opts);

        Assert.Multiple(() =>
        {
            Assert.That(r2.LeafIndex, Is.EqualTo(r1.LeafIndex));
            Assert.That(log.EntryCount, Is.EqualTo(1));
        });
    }

    [Test]
    public void Different_Producers_Same_Sequence_Both_Persist()
    {
        using var log = SecureLog.Open(_dir);
        var r1 = log.Append("a"u8, new AppendOptions("cp1", 100));
        var r2 = log.Append("b"u8, new AppendOptions("cp2", 100));
        Assert.That(r1.LeafIndex, Is.Not.EqualTo(r2.LeafIndex));
        Assert.That(log.EntryCount, Is.EqualTo(2));
    }

    [Test]
    public void Replay_State_Survives_Reopen()
    {
        var opts = new AppendOptions("cp42", 5);
        using (var log = SecureLog.Open(_dir))
            log.Append("once"u8, opts);

        using (var log = SecureLog.Open(_dir))
        {
            var r = log.Append("retry-after-reopen"u8, opts);
            Assert.Multiple(() =>
            {
                Assert.That(r.LeafIndex, Is.EqualTo(0));
                Assert.That(log.EntryCount, Is.EqualTo(1));
            });
        }
    }

    [Test]
    public void Sidecar_File_Created()
    {
        using (var log = SecureLog.Open(_dir))
            log.Append("x"u8, new AppendOptions("cp", 1));
        Assert.That(File.Exists(Path.Combine(_dir, "producers.idx")), Is.True);
    }
}

[TestFixture]
public class FrameFormatTests
{
    [Test]
    public void DefaultFrameFormat_Header_Roundtrip()
    {
        var fmt = FrameFormat.Default;
        Span<byte> buf = stackalloc byte[fmt.HeaderSize];
        fmt.EncodeHeader(buf, timestamp: 0x0123456789ABCDEFL, payloadLength: 42);
        fmt.DecodeHeader(buf, out long ts, out int len);
        Assert.Multiple(() =>
        {
            Assert.That(ts,  Is.EqualTo(0x0123456789ABCDEFL));
            Assert.That(len, Is.EqualTo(42));
        });
    }

    [Test]
    public void Unknown_FormatId_Throws()
    {
        Assert.Throws<NotSupportedException>(() => FrameFormat.ById(0xFF));
    }
}
