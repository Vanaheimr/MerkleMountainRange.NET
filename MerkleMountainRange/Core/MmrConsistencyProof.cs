namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Proves that an MMR of size <see cref="NewSize"/> is append-only consistent
    /// with an earlier MMR of size <see cref="OldSize"/>.
    /// </summary>
    public sealed record MmrConsistencyProof(
        long OldSize,
        long NewSize,
        byte[][] OldPeaks,
        byte[][] NewPeaks,
        byte[][] ClimbHashes);

}
