using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class RotatingSecureLogTests
    {
        private string _dir = string.Empty;

        [SetUp]
        public void SetUp()
        {
            _dir = Path.Combine(Path.GetTempPath(), $"vmmr-rot-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_dir);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
        }

        [Test]
        public void Auto_Rotates_By_EntryCount_Anchors_Genesis_And_Verifies_Chain()
        {
            var sealedEvents = new List<(int SegmentId, Snapshot Snap)>();
            var policy = new RotationPolicy(MaxEntriesPerSegment: 5, MaxBytesPerSegment: 1024 * 1024);

            using (var rlog = RotatingSecureLog.Open(_dir, policy, onSegmentSealed: (id, s) => sealedEvents.Add((id, s))))
            {
                for (int i = 0; i < 14; i++)
                    rlog.Append($"charge-event-{i}");

                Assert.Multiple(() =>
                {
                    Assert.That(rlog.CurrentSegmentId, Is.GreaterThanOrEqualTo(2));
                    Assert.That(sealedEvents.Count, Is.EqualTo(rlog.CurrentSegmentId));
                    Assert.That(rlog.VerifyChain(), Is.True);
                });

                // Segment 1 entry 0 must be a valid genesis anchor for segment 0
                using var seg1 = rlog.OpenSegment(1);
                var genesisEntry = seg1.Read(0);
                Assert.That(SegmentGenesisAnchor.TryParse(genesisEntry.Payload, out var anchor), Is.True);
                Assert.Multiple(() =>
                {
                    Assert.That(anchor!.PreviousSegmentId, Is.EqualTo(0));
                    Assert.That(anchor.PreviousLeafCount, Is.EqualTo(sealedEvents[0].Snap.LeafCount));
                    Assert.That(anchor.PreviousMmrSize,   Is.EqualTo(sealedEvents[0].Snap.MmrSize));
                    Assert.That(anchor.PreviousRoot,      Is.EqualTo(sealedEvents[0].Snap.Root));
                });
            }

            // Reopen resumes at the active segment and VerifyChain remains valid
            using (var reopened = RotatingSecureLog.Open(_dir, policy))
            {
                int activeBefore = reopened.CurrentSegmentId;
                reopened.Append("after-reopen");
                Assert.That(reopened.CurrentSegmentId, Is.GreaterThanOrEqualTo(activeBefore));
                Assert.That(reopened.VerifyChain(), Is.True);
            }
        }

        [Test]
        public void MaxRetainedSegments_Prunes_Oldest_Segments_And_Preserves_Remaining_Chain()
        {
            var policy = new RotationPolicy(
                MaxEntriesPerSegment: 3,
                MaxBytesPerSegment:   1024 * 1024,
                MaxRetainedSegments:  2);

            using var rlog = RotatingSecureLog.Open(_dir, policy);
            for (int i = 0; i < 12; i++)
                rlog.Append($"ev-{i}");

            var retained = rlog.GetSegmentIds();
            Assert.Multiple(() =>
            {
                Assert.That(retained.Count, Is.EqualTo(2));
                Assert.That(retained[^1], Is.EqualTo(rlog.CurrentSegmentId));
                Assert.That(retained[0],  Is.EqualTo(rlog.CurrentSegmentId - 1));
                Assert.That(rlog.VerifyChain(), Is.True);
            });
        }

        [Test]
        public void VerifyChain_Detects_Tampering_In_Earlier_Segment()
        {
            var policy = new RotationPolicy(MaxEntriesPerSegment: 4, MaxBytesPerSegment: 1024 * 1024);

            using (var rlog = RotatingSecureLog.Open(_dir, policy))
            {
                for (int i = 0; i < 8; i++)
                    rlog.Append($"tx-{i}");
                Assert.That(rlog.VerifyChain(), Is.True);
            }

            // Tamper with one byte in segment 0 log.dat
            string seg0Log = Path.Combine(_dir, "seg-000000", "log.dat");
            byte[] raw = File.ReadAllBytes(seg0Log);
            raw[^1] ^= 0xFF;
            File.WriteAllBytes(seg0Log, raw);

            using (var rlog = RotatingSecureLog.Open(_dir, policy))
                Assert.That(rlog.VerifyChain(), Is.False);
        }

        [Test]
        public void VerifyChain_Rejects_Deleted_Middle_Segment()
        {
            var policy = new RotationPolicy(MaxEntriesPerSegment: 3, MaxBytesPerSegment: 1024 * 1024);

            using (var rlog = RotatingSecureLog.Open(_dir, policy))
            {
                for (int i = 0; i < 10; i++)
                    rlog.Append($"msg-{i}");
                Assert.That(rlog.GetSegmentIds().Count, Is.GreaterThanOrEqualTo(3));
                Assert.That(rlog.VerifyChain(), Is.True);
            }

            // Delete middle segment seg-000001 -> gap between seg-000000 and seg-000002 MUST fail!
            Directory.Delete(Path.Combine(_dir, "seg-000001"), recursive: true);

            Assert.That(RotatingSecureLog.VerifyChainReadOnly(_dir, out int segCount), Is.False);
            Assert.That(segCount, Is.GreaterThanOrEqualTo(2));

            using (var rlog = RotatingSecureLog.Open(_dir, policy))
                Assert.That(rlog.VerifyChain(), Is.False);
        }

        [Test]
        public void MaxBytesPerSegment_Rotates_Without_Empty_Genesis_Segments_On_Oversized_Payloads()
        {
            var policy = new RotationPolicy(MaxEntriesPerSegment: 100, MaxBytesPerSegment: 128);

            using var rlog = RotatingSecureLog.Open(_dir, policy);
            byte[] bigPayload = new byte[200];
            Array.Fill(bigPayload, (byte)'X');

            var r0 = rlog.Append(bigPayload);
            var r1 = rlog.Append(bigPayload);
            var r2 = rlog.Append(bigPayload);

            Assert.Multiple(() =>
            {
                Assert.That(r0.SegmentId, Is.EqualTo(0));
                Assert.That(r1.SegmentId, Is.EqualTo(1));
                Assert.That(r2.SegmentId, Is.EqualTo(2));
                Assert.That(rlog.GetSegmentIds(), Is.EqualTo(new[] { 0, 1, 2 }));
                Assert.That(rlog.VerifyChain(), Is.True);
            });

            // Every segment > 0 must have genesis anchor + 1 data entry (never an empty genesis-only segment)
            using var seg1 = rlog.OpenSegment(1);
            using var seg2 = rlog.OpenSegment(2); // active segment!
            Assert.Multiple(() =>
            {
                Assert.That(seg1.EntryCount, Is.EqualTo(2));
                Assert.That(seg2.EntryCount, Is.EqualTo(2));
            });
        }

        [Test]
        public void RotateNow_And_OpenSegment_On_Active_Segment_Work_Cleanly()
        {
            var policy = new RotationPolicy(MaxEntriesPerSegment: 100, MaxBytesPerSegment: 1024 * 1024);

            using var rlog = RotatingSecureLog.Open(_dir, policy);
            rlog.Append("seg0-entry");
            int seg1Id = rlog.RotateNow();
            Assert.That(seg1Id, Is.EqualTo(1));
            rlog.Append("seg1-entry");

            // OpenSegment on the currently active segment must work read-only without file-sharing errors
            using var activeSeg = rlog.OpenSegment(rlog.CurrentSegmentId);
            Assert.Multiple(() =>
            {
                Assert.That(activeSeg.IsReadOnly, Is.True);
                Assert.That(activeSeg.EntryCount, Is.EqualTo(2));
                Assert.That(rlog.VerifyChain(), Is.True);
            });

            string missingRoot = Path.Combine(_dir, "does-not-exist");
            Assert.Throws<DirectoryNotFoundException>(() => RotatingSecureLog.VerifyChainReadOnly(missingRoot));
            Assert.That(Directory.Exists(missingRoot), Is.False);
        }
    }

}
