namespace Vanaheimr.Mmr.Signing.Ers;

/// <summary>
/// Ein einzelner ArchiveTimeStamp gemäß RFC 4998 §4.1.
/// Wir nutzen nur das Pflichtfeld <c>timeStamp</c> (CMS ContentInfo / RFC 3161 Token).
/// Optionale Felder digestAlgorithm/attributes/reducedHashtree bleiben weg
/// (Single-Data-Object-Fall, Algorithmus aus der Chain übernommen).
/// </summary>
public sealed record ArchiveTimeStamp(byte[] TimeStampToken);
