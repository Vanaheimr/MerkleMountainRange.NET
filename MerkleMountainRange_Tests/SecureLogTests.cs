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

    [Test]
    public void Corrupted_Frame_Length_Throws_InvalidData_And_VerifyEntry_Returns_False()
    {
        using (var log = SecureLog.Open(_dir))
            log.Append("hello world");

        // log.dat Layout: [16B preamble][8B timestamp][4B length][payload]
        // Überschreibe die 4-Byte-Länge mit 0x7FFFFFFF (2 GiB)
        string logPath = Path.Combine(_dir, "log.dat");
        using (var fs = new FileStream(logPath, FileMode.Open, FileAccess.ReadWrite))
        {
            fs.Position = 16 + 8;
            fs.Write(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
        }

        using (var log = SecureLog.Open(_dir))
        {
            Assert.Throws<InvalidDataException>(() => _ = log.Read(0));
            Assert.That(log.VerifyEntry(0), Is.False);
        }
    }

    [Test]
    public void Legacy_LogDat_Without_Preamble_Remains_Readable_And_Appendable()
    {
        // Erzeuge manuell eine Legacy-log.dat ohne 16-Byte-VHRLOG01-Präambel (Start bei Offset 0)
        var hasher = new Sha256MmrHasher();
        byte[] payload0 = "legacy-entry-0"u8.ToArray();
        byte[] frame0   = new byte[DefaultFrameFormat.Instance.HeaderSize + payload0.Length];
        DefaultFrameFormat.Instance.EncodeHeader(frame0, timestamp: 1_700_000_000_000_000L, payloadLength: payload0.Length);
        payload0.CopyTo(frame0, DefaultFrameFormat.Instance.HeaderSize);

        File.WriteAllBytes(Path.Combine(_dir, "log.dat"), frame0);
        File.WriteAllBytes(Path.Combine(_dir, "log.idx"), new byte[8]); // Offset 0 (8B BE)
        using (var store = FileMmrStore.Open(Path.Combine(_dir, "mmr.dat"), hasher.HashSize))
        using (var mmr   = new MerkleMountainRange(store, hasher))
            mmr.Append(frame0);

        using (var log = SecureLog.Open(_dir))
        {
            Assert.Multiple(() =>
            {
                Assert.That(log.EntryCount, Is.EqualTo(1));
                Assert.That(log.FrameFormat.FormatId, Is.EqualTo(DefaultFrameFormat.Id));
                Assert.That(log.VerifyEntry(0), Is.True);
                Assert.That(log.Read(0).Payload, Is.EqualTo(payload0));
                Assert.That(log.Read(0).FileOffset, Is.EqualTo(0));
            });

            // Weiteres Anhängen auf dem Legacy-Bestand muss funktionieren
            log.Append("new-entry-1");
            Assert.That(log.EntryCount, Is.EqualTo(2));
            Assert.That(log.VerifyEntry(0), Is.True);
            Assert.That(log.VerifyEntry(1), Is.True);
        }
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

    [Test]
    public void AppendBatch_Deduplicates_Duplicates_Within_Same_Batch()
    {
        using var log = SecureLog.Open(_dir);
        var opts = new AppendOptions("cp42", 77);
        var results = log.AppendBatch(new[]
        {
            ("first"u8.ToArray(),  (AppendOptions?)opts),
            ("second"u8.ToArray(), (AppendOptions?)opts),
            ("third"u8.ToArray(),  (AppendOptions?)new AppendOptions("cp42", 78)),
        });

        Assert.Multiple(() =>
        {
            Assert.That(log.EntryCount, Is.EqualTo(2));
            Assert.That(results[0].LeafIndex, Is.EqualTo(0));
            Assert.That(results[1].LeafIndex, Is.EqualTo(0));
            Assert.That(results[2].LeafIndex, Is.EqualTo(1));
        });
    }

    [Test]
    public void Corrupted_Tail_In_ProducersIdx_Is_Truncated_To_Record_Start()
    {
        string path = Path.Combine(_dir, "producers.idx");
        long validLen;
        using (var store = ReplayProtectionStore.Open(path))
        {
            store.Add("cp1", 10, 0);
        }
        validLen = new FileInfo(path).Length;

        // Angerissenen Record anhängen (2B idLen=4 + nur 2B Payload statt 4 + 16)
        using (var fs = new FileStream(path, FileMode.Append, FileAccess.Write))
            fs.Write(new byte[] { 0x00, 0x04, (byte)'c', (byte)'p' });

        using (var store = ReplayProtectionStore.Open(path))
        {
            Assert.That(store.Count, Is.EqualTo(1));
            Assert.That(store.TryGet("cp1", 10, out long idx), Is.True);
            Assert.That(idx, Is.EqualTo(0));
            store.Add("cp2", 20, 1);
        }

        // Nach dem Reopen müssen beide Einträge sauber lesbar sein
        using (var store = ReplayProtectionStore.Open(path))
        {
            Assert.Multiple(() =>
            {
                Assert.That(store.Count, Is.EqualTo(2));
                Assert.That(store.TryGet("cp1", 10, out var idx1), Is.True);
                Assert.That(idx1, Is.EqualTo(0));
                Assert.That(store.TryGet("cp2", 20, out var idx2), Is.True);
                Assert.That(idx2, Is.EqualTo(1));
                Assert.That(new FileInfo(path).Length, Is.GreaterThan(validLen));
            });
        }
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
