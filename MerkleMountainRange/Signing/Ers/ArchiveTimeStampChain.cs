namespace Vanaheimr.Mmr.Signing.Ers
{

    /// <summary>
    /// A chain according to RFC 4998: SEQUENCE OF ArchiveTimeStamp.
    /// All ATS entries within a chain share the same digest algorithm.
    /// </summary>
    public sealed record ArchiveTimeStampChain(IReadOnlyList<ArchiveTimeStamp> ArchiveTimeStamps);

}
