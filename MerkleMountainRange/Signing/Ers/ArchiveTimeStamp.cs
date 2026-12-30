using Org.BouncyCastle.Asn1;

namespace Vanaheimr.Mmr.Signing.Ers
{

    /// <summary>
    /// A single ArchiveTimeStamp according to RFC 4998 §4.1:
    /// <code>
    /// ArchiveTimeStamp ::= SEQUENCE {
    ///     digestAlgorithm [0] IMPLICIT AlgorithmIdentifier OPTIONAL,
    ///     attributes      [1] IMPLICIT Attributes OPTIONAL,
    ///     reducedHashtree [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL,
    ///     timeStamp           ContentInfo
    /// }
    /// </code>
    /// </summary>
    public sealed record ArchiveTimeStamp(
        byte[]                                TimeStampToken,
        DerObjectIdentifier?                  DigestAlgorithmOid = null,
        IReadOnlyList<IReadOnlyList<byte[]>>? ReducedHashtree    = null);

}
