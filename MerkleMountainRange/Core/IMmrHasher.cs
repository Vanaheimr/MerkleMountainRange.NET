namespace Vanaheimr.Mmr;

/// <summary>
/// Hash-Funktion mit Domain-Separation für die vier MMR-Hash-Rollen:
/// Leaf, Internal, Bag (zwei Peaks zusammenfalten), Root (Größe binden).
/// </summary>
public interface IMmrHasher
{
    /// <summary>Länge eines Hashes in Bytes.</summary>
    int HashSize { get; }

    /// <summary>Hash für ein Blatt an gegebener 1-basierter Position.</summary>
    byte[] HashLeaf(long position, ReadOnlySpan<byte> data);

    /// <summary>Hash für einen inneren Knoten an gegebener 1-basierter Position.</summary>
    byte[] HashInternal(long position, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right);

    /// <summary>Hash für das paarweise Falten zweier Peaks beim Bagging.</summary>
    byte[] HashBag(long mmrSize, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right);

    /// <summary>Finalisiert den gebaggten Wert zur MMR-Wurzel und bindet die Größe.</summary>
    byte[] HashRoot(long mmrSize, ReadOnlySpan<byte> bagged);
}
