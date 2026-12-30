namespace Vanaheimr.Mmr
{

    /// <summary>
    /// An inclusion proof proves that a leaf with a given hash is contained at a
    /// specific position in an MMR of size <see cref="MmrSize"/>.
    /// </summary>
    public sealed record MmrInclusionProof(
        long LeafIndex,
        long LeafPosition,
        long MmrSize,
        byte[] LeafHash,
        byte[][] Path,
        byte[][] Peaks,
        int PeakIndex);

}
