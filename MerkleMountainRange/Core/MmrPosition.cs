using System.Numerics;

namespace Vanaheimr.Mmr;

/// <summary>
/// Reine Positions-Mathematik für 1-basiertes MMR-Indexing.
/// Alle Methoden sind statisch und seiteneffektfrei.
/// </summary>
public static class MmrPosition
{
    /// <summary>
    /// Höhe des Knotens an Position <paramref name="position"/>.
    /// Blätter haben Höhe 0.
    /// </summary>
    public static int Height(long position)
    {
        if (position <= 0)
            throw new ArgumentOutOfRangeException(nameof(position));

        // Algorithmus: Solange Position nicht "all ones" ist (also kein Peak einer
        // perfekten Subtree), das größte (2^k)-1 unterhalb der MSB abziehen.
        // Das wandert in der Baumstruktur nach links zu der entsprechenden Subtree.
        long p = position;
        while (!IsAllOnes(p))
        {
            int bits  = BitLength(p);
            long jump = (1L << (bits - 1)) - 1;
            p -= jump;
        }
        return BitLength(p) - 1;
    }

    /// <summary>True, wenn n von der Form 2^k - 1 ist.</summary>
    public static bool IsAllOnes(long n) => n > 0 && ((n + 1) & n) == 0;

    /// <summary>Anzahl signifikanter Bits in n (n &gt; 0 vorausgesetzt).</summary>
    public static int BitLength(long n)
    {
        if (n <= 0) return 0;
        return 64 - BitOperations.LeadingZeroCount((ulong)n);
    }

    /// <summary>MMR-Größe (Anzahl aller Knoten) für gegebene Blatt-Anzahl.</summary>
    public static long LeafCountToSize(long leafCount)
    {
        if (leafCount < 0) throw new ArgumentOutOfRangeException(nameof(leafCount));
        if (leafCount == 0) return 0;
        return 2 * leafCount - BitOperations.PopCount((ulong)leafCount);
    }

    /// <summary>1-basierte Position des Blattes mit gegebenem 0-basiertem Blatt-Index.</summary>
    public static long LeafIndexToPosition(long leafIndex)
    {
        if (leafIndex < 0) throw new ArgumentOutOfRangeException(nameof(leafIndex));
        return 2 * leafIndex + 1 - BitOperations.PopCount((ulong)leafIndex);
    }

    /// <summary>
    /// Liefert die Peak-Positionen einer MMR der gegebenen Größe in
    /// links-nach-rechts-Reihenfolge (gleichbedeutend mit absteigender Höhe).
    /// </summary>
    public static List<long> Peaks(long mmrSize)
    {
        var peaks = new List<long>();
        if (mmrSize <= 0) return peaks;

        long pos       = 0;
        long remaining = mmrSize;
        int height     = BitLength(remaining + 1) - 1;

        while (remaining > 0 && height >= 0)
        {
            long peakSize = (1L << (height + 1)) - 1;
            if (peakSize <= remaining)
            {
                pos += peakSize;
                peaks.Add(pos);
                remaining -= peakSize;
            }
            height--;
        }

        return peaks;
    }

    /// <summary>
    /// Position des Geschwister-Knotens. <paramref name="isLeftChild"/> ist true,
    /// wenn <paramref name="position"/> linkes Kind seines Eltern-Knotens ist.
    /// </summary>
    public static long Sibling(long position, int height, out bool isLeftChild)
    {
        long offset = (1L << (height + 1)) - 1;

        // position ist rechtes Kind <=> height(position+1) > height(position).
        // Begründung: in der Lauf-Reihenfolge der MMR-Knoten ist position+1 genau
        // dann der Eltern-Knoten (eine Stufe höher), wenn wir gerade rechts gelandet sind.
        if (Height(position + 1) > height)
        {
            isLeftChild = false;
            return position - offset;
        }
        isLeftChild = true;
        return position + offset;
    }

    /// <summary>Position des Eltern-Knotens.</summary>
    public static long Parent(long position, int height, bool isLeftChild)
        => isLeftChild
            ? position + (1L << (height + 1))
            : position + 1;

    /// <summary>Rechnet aus einer (gültigen) MMR-Größe die Blatt-Anzahl zurück.</summary>
    public static long SizeToLeafCount(long mmrSize)
    {
        if (mmrSize < 0) throw new ArgumentOutOfRangeException(nameof(mmrSize));
        if (mmrSize == 0) return 0;
        long leafCount = 0;
        foreach (var peakPos in Peaks(mmrSize))
            leafCount += 1L << Height(peakPos);
        return leafCount;
    }

    /// <summary>
    /// Prüft, ob <paramref name="mmrSize"/> eine gültige MMR-Größe ist
    /// (d.h. exakt aus disjunkten perfekten Binärbäumen absteigender Höhe besteht).
    /// </summary>
    public static bool IsValidSize(long mmrSize)
        => mmrSize >= 0 && LargestValidSizeAtOrBelow(mmrSize) == mmrSize;

    /// <summary>
    /// Liefert die größte gültige MMR-Größe &lt;= <paramref name="mmrSize"/>.
    /// Wird bei der Crash-Recovery benötigt, um unvollständige Peak-Rollups abzuschneiden.
    /// </summary>
    public static long LargestValidSizeAtOrBelow(long mmrSize)
    {
        if (mmrSize < 0) throw new ArgumentOutOfRangeException(nameof(mmrSize));
        if (mmrSize == 0) return 0;

        long validSize = 0;
        long remaining = mmrSize;
        int  height    = BitLength(remaining + 1) - 1;

        while (remaining > 0 && height >= 0)
        {
            long peakSize = (1L << (height + 1)) - 1;
            if (peakSize <= remaining)
            {
                validSize += peakSize;
                remaining -= peakSize;
            }
            height--;
        }

        return validSize;
    }
}
