namespace Vanaheimr.Mmr.Signing.Ers;

/// <summary>
/// Eine Chain gemäß RFC 4998: SEQUENCE OF ArchiveTimeStamp.
/// Alle ATS innerhalb der Chain verwenden denselben Hash-Algorithmus
/// (festgelegt durch das digestAlgorithms-Element des EvidenceRecord
/// an gleichem Index).
/// </summary>
public sealed record ArchiveTimeStampChain(IReadOnlyList<ArchiveTimeStamp> ArchiveTimeStamps);
