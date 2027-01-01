using System.Text;
using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class MmrTests
    {
        [Test]
        public void Append_17_Leaves_Has_Expected_Size()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);
            for (int i = 0; i < 17; i++) mmr.Append(Encoding.UTF8.GetBytes($"e-{i}"));

            Assert.Multiple(() =>
            {
                Assert.That(mmr.LeafCount, Is.EqualTo(17));
                Assert.That(mmr.Size, Is.EqualTo(MmrPosition.LeafCountToSize(17)));
                Assert.That(mmr.ComputeRoot().Length, Is.EqualTo(32));
            });
        }

        [Test]
        public void Inclusion_Proofs_Verify_For_All_Leaves()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);

            AppendResult? last = null;
            for (int i = 0; i < 19; i++) last = mmr.Append(Encoding.UTF8.GetBytes($"item-{i}"));
            var root = last!.Value.Root;

            for (long li = 0; li < 19; li++)
            {
                var proof = mmr.CreateInclusionProof(li);
                Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, proof, root),
                    Is.True, $"leaf {li}");
            }
        }

        [Test]
        public void Tampered_Inclusion_Proof_Is_Rejected()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);

            AppendResult? last = null;
            for (int i = 0; i < 13; i++) last = mmr.Append(Encoding.UTF8.GetBytes($"x-{i}"));
            var root = last!.Value.Root;

            var p = mmr.CreateInclusionProof(5);
            var tampered = p.LeafHash.ToArray();
            tampered[0] ^= 0xFF;
            var bad = new MmrInclusionProof(p.LeafIndex, p.LeafPosition, p.MmrSize,
                tampered, p.Path, p.Peaks, p.PeakIndex);
            Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, bad, root), Is.False);
        }

        [Test]
        public void Consistency_Proofs_Validate_All_Pairs()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);

            var rootBySize = new Dictionary<long, byte[]>();
            for (int i = 0; i < 23; i++)
            {
                var r = mmr.Append(Encoding.UTF8.GetBytes($"c-{i}"));
                rootBySize[r.NewSize] = r.Root;
            }

            var sizes = rootBySize.Keys.OrderBy(x => x).ToArray();
            for (int i = 0; i < sizes.Length; i++)
                for (int j = i; j < sizes.Length; j++)
                {
                    var proof = mmr.CreateConsistencyProof(sizes[i], sizes[j]);
                    Assert.That(MerkleMountainRange.VerifyConsistencyProof(
                        hasher, proof, rootBySize[sizes[i]], rootBySize[sizes[j]]),
                        Is.True, $"{sizes[i]} -> {sizes[j]}");
                }
        }

        [Test]
        public void VerifyInclusionProof_Rejects_Tampered_LeafIndex()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);

            for (int i = 0; i < 8; i++) mmr.Append(Encoding.UTF8.GetBytes($"item-{i}"));
            var root  = mmr.ComputeRoot();
            var proof = mmr.CreateInclusionProof(3);

            var forged = proof with { LeafIndex = 4 };
            Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, forged, root), Is.False);
        }

        [Test]
        public void Constructor_Rejects_Invalid_Store_Size()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            store.Append(new byte[hasher.HashSize]);
            store.Append(new byte[hasher.HashSize]); // size 2 is invalid

            Assert.Throws<InvalidDataException>(() => _ = new MerkleMountainRange(store, hasher));
        }

        [Test]
        public void FileMmrStore_Truncates_Incomplete_Peak_Rollup_On_Reopen()
        {
            string dir = Path.Combine(Path.GetTempPath(), $"vmmr-rollup-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                var hasher = new Sha256MmrHasher();
                string file = Path.Combine(dir, "mmr.dat");
                byte[] rootAfter3;

                using (var store = FileMmrStore.Open(file, hasher.HashSize))
                using (var mmr = new MerkleMountainRange(store, hasher))
                {
                    for (int i = 0; i < 3; i++) mmr.Append(Encoding.UTF8.GetBytes($"e-{i}"));
                    Assert.That(mmr.Size, Is.EqualTo(4));
                    rootAfter3 = mmr.ComputeRoot();
                }

                // Simulate crash mid-rollup on leaf 4 (2 extra nodes -> invalid size 6 instead of 7)
                using (var fs = new FileStream(file, FileMode.Append, FileAccess.Write))
                    fs.Write(new byte[hasher.HashSize * 2]);

                using (var store = FileMmrStore.Open(file, hasher.HashSize))
                using (var mmr = new MerkleMountainRange(store, hasher))
                {
                    Assert.Multiple(() =>
                    {
                        Assert.That(mmr.Size, Is.EqualTo(4));
                        Assert.That(mmr.LeafCount, Is.EqualTo(3));
                        Assert.That(mmr.ComputeRoot(), Is.EqualTo(rootAfter3));
                        Assert.That(mmr.VerifyInternalConsistency(), Is.True);
                    });

                    mmr.Append("e-3"u8);
                    Assert.That(mmr.Size, Is.EqualTo(7));
                    Assert.That(mmr.VerifyInternalConsistency(), Is.True);
                }
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        }

        [Test, CancelAfter(30_000)]
        public async Task Concurrent_Append_And_Read_On_FileMmrStore_Is_ThreadSafe(CancellationToken cancellationToken)
        {
            string dir = Path.Combine(Path.GetTempPath(), $"vmmr-conc-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                var hasher = new Sha256MmrHasher();
                using var store = FileMmrStore.Open(Path.Combine(dir, "mmr.dat"), hasher.HashSize);
                using var mmr = new MerkleMountainRange(store, hasher);

                mmr.Append("seed"u8);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var writer = Task.Run(() =>
                {
                    for (int i = 0; i < 300; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        mmr.Append(Encoding.UTF8.GetBytes($"w-{i}"));
                    }
                    cts.Cancel();
                }, cancellationToken);

                var reader = Task.Run(() =>
                {
                    while (!cts.IsCancellationRequested)
                    {
                        var proof = mmr.CreateInclusionProof(0);
                        var root  = mmr.ComputeRoot(proof.MmrSize);
                        Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, proof, root), Is.True);
                    }
                }, cancellationToken);

                await Task.WhenAll(writer, reader);
                Assert.That(mmr.LeafCount, Is.EqualTo(301));
                Assert.That(mmr.VerifyInternalConsistency(), Is.True);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        }

        [Test]
        public void Historical_Inclusion_Proof_Verifies_Against_Historical_Root()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr   = new MerkleMountainRange(store, hasher);

            var rootsBySize = new Dictionary<long, byte[]>();
            for (int i = 0; i < 20; i++)
            {
                var r = mmr.Append(Encoding.UTF8.GetBytes($"hist-{i}"));
                rootsBySize[r.NewSize] = r.Root;
            }

            // Verify inclusion proof for leaf 4 against the historical state at 9 leaves
            long histSize = MmrPosition.LeafCountToSize(9);
            var  proof    = mmr.CreateInclusionProof(leafIndex: 4, mmrSize: histSize);

            Assert.Multiple(() =>
            {
                Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, proof, rootsBySize[histSize]), Is.True);
                Assert.That(MerkleMountainRange.VerifyInclusionProof(hasher, proof, mmr.ComputeRoot()), Is.False);
            });
        }

        [Test]
        public void Empty_Mmr_Root_And_Consistency_From_Zero_Verify()
        {
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr   = new MerkleMountainRange(store, hasher);

            byte[] emptyRoot = mmr.ComputeRoot();
            Assert.That(emptyRoot.Length, Is.EqualTo(32));

            for (int i = 0; i < 5; i++)
                mmr.Append(Encoding.UTF8.GetBytes($"z-{i}"));

            var proof = mmr.CreateConsistencyProof(oldSize: 0, newSize: mmr.Size);
            Assert.That(
                MerkleMountainRange.VerifyConsistencyProof(hasher, proof, emptyRoot, mmr.ComputeRoot()),
                Is.True);
        }
    }

}
