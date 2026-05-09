namespace Vanaheimr.Mmr;

/// <summary>
/// Beweist, dass eine MMR der Größe <see cref="NewSize"/> append-only-konsistent
/// zur MMR der Größe <see cref="OldSize"/> ist.
/// </summary>
public sealed record MmrConsistencyProof(
    long OldSize,
    long NewSize,
    byte[][] OldPeaks,
    byte[][] NewPeaks,
    byte[][] ClimbHashes);
