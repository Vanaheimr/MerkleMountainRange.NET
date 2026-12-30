using System.Buffers.Binary;
using Microsoft.Extensions.Logging;
using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests
{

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

            // log.dat layout: [16B preamble][8B timestamp][4B length][payload]
            // Overwrite the 4-byte length with 0x7FFFFFFF (2 GiB)
            string logPath = Path.Combine(_dir, "log.dat");
            using (var fs = new FileStream(logPath, FileMode.Open, FileAccess.ReadWrite))
            {
                fs.Position = 16 + 8;
                fs.Write(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
            }

            // Read-only mode preserves tampered frame so verification detects it without mutating disk
            using (var log = SecureLog.OpenReadOnly(_dir))
            {
                Assert.Throws<InvalidDataException>(() => _ = log.Read(0));
                Assert.That(log.VerifyEntry(0), Is.False);
            }
        }

        [Test]
        public void OpenReadOnly_Throws_On_Missing_Dir_And_Does_Not_Create_Or_Mutate()
        {
            string missingDir = Path.Combine(_dir, "never-created");
            Assert.Throws<DirectoryNotFoundException>(() => SecureLog.OpenReadOnly(missingDir));
            Assert.That(Directory.Exists(missingDir), Is.False, "OpenReadOnly must never create missing directories");

            string missingMmr = Path.Combine(_dir, "missing-mmr.dat");
            Assert.Throws<FileNotFoundException>(() => FileMmrStore.OpenReadOnly(missingMmr, 32));
            Assert.That(File.Exists(missingMmr), Is.False, "FileMmrStore.OpenReadOnly must never create files");

            using (var rw = SecureLog.Open(_dir))
                rw.Append("read-only-check");

            using (var ro = SecureLog.OpenReadOnly(_dir))
            {
                Assert.That(ro.IsReadOnly, Is.True);
                Assert.That(ro.EntryCount, Is.EqualTo(1));
                Assert.That(ro.VerifyEntry(0), Is.True);
                Assert.Throws<InvalidOperationException>(() => ro.Append("forbidden"));
                Assert.Throws<InvalidOperationException>(() => ro.Flush());
            }
        }

        [Test]
        public void PowerLoss_Recovery_Rolls_Back_MidPayload_Truncated_Frame()
        {
            byte[] rootAt2;
            using (var log = SecureLog.Open(_dir))
            {
                log.Append("entry-0", new AppendOptions("cp1", 0));
                log.Append("entry-1", new AppendOptions("cp1", 1));
                rootAt2 = log.ComputeRoot();

                log.Append("entry-2-with-a-longer-payload-for-truncation", new AppendOptions("cp1", 2));
            }

            // Simulate power loss mid-payload write of entry 2 (header present, payload truncated by 10 bytes)
            string logPath = Path.Combine(_dir, "log.dat");
            long fullLen = new FileInfo(logPath).Length;
            using (var fs = new FileStream(logPath, FileMode.Open, FileAccess.ReadWrite))
                fs.SetLength(fullLen - 10);

            // Read-only detects the corruption without truncating disk
            using (var ro = SecureLog.OpenReadOnly(_dir))
            {
                Assert.That(ro.EntryCount, Is.EqualTo(3));
                Assert.That(ro.VerifyEntry(2), Is.False);
            }
            Assert.That(new FileInfo(logPath).Length, Is.EqualTo(fullLen - 10));

            // Read-write recovery rolls back entry 2 across all 3 files + producers.idx
            using (var recovered = SecureLog.Open(_dir))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(recovered.EntryCount, Is.EqualTo(2));
                    Assert.That(recovered.ComputeRoot(), Is.EqualTo(rootAt2));
                    Assert.That(recovered.VerifyInternalConsistency(), Is.True);
                    Assert.That(recovered.VerifyEntry(0), Is.True);
                    Assert.That(recovered.VerifyEntry(1), Is.True);
                });

                // Pruned producer sequence (cp1, 2) must be accepted fresh
                var retry = recovered.Append("entry-2-retried", new AppendOptions("cp1", 2));
                Assert.That(retry.LeafIndex, Is.EqualTo(2));
            }
        }

        [Test]
        public void Partial_Preamble_In_LogDat_Is_Handled_Safely()
        {
            using (var log = SecureLog.Open(_dir)) { }

            // Truncate log.dat to 10 bytes ("VHRLOG01\0\0") — partial 8..15B preamble
            string logPath = Path.Combine(_dir, "log.dat");
            using (var fs = new FileStream(logPath, FileMode.Open, FileAccess.ReadWrite))
                fs.SetLength(10);

            Assert.Throws<InvalidDataException>(() => SecureLog.OpenReadOnly(_dir));

            using (var recovered = SecureLog.Open(_dir))
            {
                Assert.That(recovered.LogFileLength, Is.EqualTo(16));
                recovered.Append("after-partial-preamble");
                Assert.That(recovered.EntryCount, Is.EqualTo(1));
                Assert.That(recovered.VerifyEntry(0), Is.True);
            }
        }

        [Test]
        public void Disposed_SecureLog_Throws_ObjectDisposedException()
        {
            var log = SecureLog.Open(_dir);
            log.Append("before-dispose");
            log.Dispose();
            log.Dispose(); // idempotent

            Assert.Throws<ObjectDisposedException>(() => log.Append("after"));
            Assert.Throws<ObjectDisposedException>(() => log.Read(0));
            Assert.Throws<ObjectDisposedException>(() => log.VerifyEntry(0));
            Assert.Throws<ObjectDisposedException>(() => log.ComputeRoot());
        }

        [Test]
        public void Legacy_LogDat_Without_Preamble_Remains_Readable_And_Appendable()
        {
            // Manually create a legacy log.dat without the 16-byte VHRLOG01 preamble (starts at offset 0)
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

                // Further appends on legacy log must continue to work
                log.Append("new-entry-1");
                Assert.That(log.EntryCount, Is.EqualTo(2));
                Assert.That(log.VerifyEntry(0), Is.True);
                Assert.That(log.VerifyEntry(1), Is.True);
            }
        }

        [Test]
        public void PowerLoss_Recovery_Reconciles_Mmr_Ahead_Of_Idx_And_Prunes_Replay_Sidecar()
        {
            byte[] rootAt3;
            using (var log = SecureLog.Open(_dir))
            {
                for (int i = 0; i < 3; i++)
                    log.Append($"ok-{i}", new AppendOptions("cp1", i));
                rootAt3 = log.ComputeRoot();

                // Write 4th entry normally (including producers.idx)
                log.Append("uncommitted-4", new AppendOptions("cp1", 3));
            }

            // Simulate hard power loss: log.idx only persisted through entry 3 (+ 3 partial bytes),
            // while mmr.dat, log.dat, and producers.idx already contain entry 4!
            string idxPath = Path.Combine(_dir, "log.idx");
            using (var fs = new FileStream(idxPath, FileMode.Open, FileAccess.ReadWrite))
                fs.SetLength(3 * 8 + 3);

            var captureLogger = new CapturingLogger();
            using (var recovered = SecureLog.Open(_dir, logger: captureLogger))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(recovered.EntryCount, Is.EqualTo(3));
                    Assert.That(recovered.ComputeRoot(), Is.EqualTo(rootAt3));
                    Assert.That(recovered.VerifyInternalConsistency(), Is.True);
                    Assert.That(captureLogger.Messages.Any(m => m.Contains("recovery")), Is.True);
                });

                // Retrying the rolled-back (cp1, 3) must NOT be treated as a replay and must be appended fresh!
                var retry = recovered.Append("retried-4", new AppendOptions("cp1", 3));
                Assert.That(retry.LeafIndex, Is.EqualTo(3));
                Assert.That(recovered.EntryCount, Is.EqualTo(4));
                Assert.That(recovered.VerifyEntry(3), Is.True);
            }
        }

        private sealed class CapturingLogger : ILogger
        {
            public List<string> Messages { get; } = [];
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
                => Messages.Add(formatter(state, exception));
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

            // Append a partial trailing record (2B idLen=4 + only 2B payload instead of 4 + 16)
            using (var fs = new FileStream(path, FileMode.Append, FileAccess.Write))
                fs.Write(new byte[] { 0x00, 0x04, (byte)'c', (byte)'p' });

            using (var store = ReplayProtectionStore.Open(path))
            {
                Assert.That(store.Count, Is.EqualTo(1));
                Assert.That(store.TryGet("cp1", 10, out long idx), Is.True);
                Assert.That(idx, Is.EqualTo(0));
                store.Add("cp2", 20, 1);
            }

            // After reopen both entries must be cleanly readable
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

        [Test]
        public void Bounded_ReplayProtectionStore_Evicts_Oldest_Fifo_And_Compacts_Disk()
        {
            string path = Path.Combine(_dir, "bounded-producers.idx");
            long lenBeforeCompact;

            using (var store = ReplayProtectionStore.Open(path, maxEntries: 3))
            {
                for (int i = 0; i < 10; i++)
                    store.Add("cp1", i, i);

                Assert.Multiple(() =>
                {
                    Assert.That(store.Count, Is.EqualTo(3));
                    Assert.That(store.TryGet("cp1", 0, out _), Is.False);
                    Assert.That(store.TryGet("cp1", 6, out _), Is.False);
                    Assert.That(store.TryGet("cp1", 7, out var i7), Is.True);
                    Assert.That(i7, Is.EqualTo(7));
                    Assert.That(store.TryGet("cp1", 9, out var i9), Is.True);
                    Assert.That(i9, Is.EqualTo(9));
                });

                lenBeforeCompact = new FileInfo(path).Length;
                store.Compact();
                Assert.That(new FileInfo(path).Length, Is.LessThan(lenBeforeCompact));
                Assert.That(File.Exists(path + ".tmp"), Is.False, "Atomic compact must not leave .tmp file behind");
                // Subsequent appends after atomic reopen must continue working
                store.Add("cp1", 10, 10);
                Assert.That(store.TryGet("cp1", 10, out var i10), Is.True);
                Assert.That(i10, Is.EqualTo(10));
            }

            using (var reopened = ReplayProtectionStore.Open(path, maxEntries: 3))
            {
                Assert.That(reopened.Count, Is.EqualTo(3));
                Assert.That(reopened.TryGet("cp1", 8, out var i8), Is.True);
                Assert.That(i8, Is.EqualTo(8));
                Assert.That(reopened.TryGet("cp1", 10, out var i10), Is.True);
                Assert.That(i10, Is.EqualTo(10));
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

        [Test]
        public void Custom_FrameFormat_Can_Be_Registered_And_AutoDetected_On_Reopen()
        {
            var custom = new TestExtendedFrameFormat();
            FrameFormat.Register(custom);

            Assert.Throws<InvalidOperationException>(() => FrameFormat.Register(new ConflictingZeroFormat()));
            Assert.That(FrameFormat.ById(custom.FormatId), Is.SameAs(custom));

            string dir = Path.Combine(Path.GetTempPath(), $"vmmr-fmt-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                using (var log = SecureLog.Open(dir, frameFormat: custom))
                {
                    log.Append("custom-frame-payload");
                    Assert.That(log.FrameFormat.FormatId, Is.EqualTo(custom.FormatId));
                }

                // Reopen WITHOUT passing frameFormat -> must auto-detect from VHRLOG01 preamble
                using (var log = SecureLog.Open(dir))
                {
                    Assert.Multiple(() =>
                    {
                        Assert.That(log.FrameFormat.FormatId, Is.EqualTo(custom.FormatId));
                        Assert.That(log.EntryCount, Is.EqualTo(1));
                        Assert.That(log.VerifyEntry(0), Is.True);
                    });
                }
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        }

        private sealed class TestExtendedFrameFormat : FrameFormat
        {
            public override byte   FormatId   => 42;
            public override string Name       => "test-v1";
            public override int    HeaderSize => 16;

            public override void EncodeHeader(Span<byte> dest, long timestamp, int payloadLength)
            {
                BinaryPrimitives.WriteInt64BigEndian(dest[..8],    timestamp);
                BinaryPrimitives.WriteInt32BigEndian(dest[8..12],  payloadLength);
                BinaryPrimitives.WriteUInt32BigEndian(dest[12..16], 0xCAFEBABEu);
            }

            public override void DecodeHeader(ReadOnlySpan<byte> src, out long timestamp, out int payloadLength)
            {
                timestamp     = BinaryPrimitives.ReadInt64BigEndian(src[..8]);
                payloadLength = BinaryPrimitives.ReadInt32BigEndian(src[8..12]);
                if (BinaryPrimitives.ReadUInt32BigEndian(src[12..16]) != 0xCAFEBABEu)
                    throw new InvalidDataException("Bad extended frame tag.");
            }
        }

        private sealed class ConflictingZeroFormat : FrameFormat
        {
            public override byte   FormatId   => 0;
            public override string Name       => "bad-zero";
            public override int    HeaderSize => 12;
            public override void EncodeHeader(Span<byte> dest, long timestamp, int payloadLength) { }
            public override void DecodeHeader(ReadOnlySpan<byte> src, out long timestamp, out int payloadLength)
                { timestamp = 0; payloadLength = 0; }
        }
    }

}
