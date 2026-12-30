namespace Vanaheimr.Mmr;

/// <summary>
/// Ein Inclusion-Proof beweist, dass ein Blatt mit gegebenem Daten-Hash an einer
/// bestimmten Position in einer MMR der Größe <see cref="MmrSize"/> enthalten ist.
/// </summary>
public sealed record MmrInclusionProof(
    long LeafIndex,
    long LeafPosition,
    long MmrSize,
    byte[] LeafHash,
    byte[][] Path,
    byte[][] Peaks,
    int PeakIndex);
