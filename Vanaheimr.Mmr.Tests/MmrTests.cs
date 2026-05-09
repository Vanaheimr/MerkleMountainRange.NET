using System.Text;
using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests;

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
}
