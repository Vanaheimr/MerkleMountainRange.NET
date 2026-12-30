namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Hash function with domain separation for the four MMR hashing roles:
    /// Leaf, Internal, Bag (folding two peaks), and Root (binding the MMR size).
    /// </summary>
    public interface IMmrHasher
    {
        /// <summary>Digest length in bytes.</summary>
        int HashSize { get; }

        /// <summary>Computes the hash for a leaf at the given 1-based position.</summary>
        byte[] HashLeaf(long position, ReadOnlySpan<byte> data);

        /// <summary>Computes the hash for an internal node at the given 1-based position.</summary>
        byte[] HashInternal(long position, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right);

        /// <summary>Computes the hash when folding two peaks during bagging.</summary>
        byte[] HashBag(long mmrSize, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right);

        /// <summary>Finalizes the bagged peak hash into the MMR root, binding the size.</summary>
        byte[] HashRoot(long mmrSize, ReadOnlySpan<byte> bagged);
    }

}
