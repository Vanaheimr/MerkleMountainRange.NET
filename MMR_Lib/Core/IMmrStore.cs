namespace Vanaheimr.Mmr;

/// <summary>
/// Append-only Speicher für MMR-Knoten-Hashes, indiziert über die
/// 1-basierte Position. Keine Lücken erlaubt – die MMR ist im Positionsraum dicht.
/// </summary>
public interface IMmrStore : IDisposable
{
    int HashSize { get; }
    long Size { get; }

    void Append(ReadOnlySpan<byte> hash);
    byte[] Get(long position);
    void Get(long position, Span<byte> destination);
    void Flush();
}
