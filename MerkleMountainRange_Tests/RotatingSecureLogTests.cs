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
    }

}
