using System.Buffers.Binary;

namespace Vanaheimr.Mmr;

/// <summary>
/// Abstraktes Frame-Format für SecureLog-Einträge.  Ein Format definiert die
/// Header-Struktur (Zeitstempel, optionale Felder) und die Encoding/Decoding-Regeln.
///
/// log.dat erhält bei neuer Format-fähiger Datei eine 16-Byte-Präambel
/// (8B Magic "VHRLOG01" + 1B FormatId + 7B reserved).  Legacy-Dateien ohne
/// Präambel werden weiterhin gelesen und implizit als <see cref="DefaultFrameFormat"/>
/// behandelt, um auf alten Datenbeständen weiterarbeiten zu können.
/// </summary>
public abstract class FrameFormat
{
    /// <summary>1-Byte Format-ID, geschrieben in die log.dat-Präambel.</summary>
    public abstract byte FormatId { get; }

    /// <summary>Menschenlesbarer Name.</summary>
    public abstract string Name { get; }

    /// <summary>Größe des Headers in Bytes (Frame-Größe = HeaderSize + PayloadLänge).</summary>
    public abstract int HeaderSize { get; }

    /// <summary>Schreibt den Header in <paramref name="dest"/>.  dest.Length muss &gt;= HeaderSize sein.</summary>
    public abstract void EncodeHeader(Span<byte> dest, long timestamp, int payloadLength);

    /// <summary>Liest den Header aus <paramref name="src"/>.</summary>
    public abstract void DecodeHeader(ReadOnlySpan<byte> src, out long timestamp, out int payloadLength);

    public static FrameFormat Default => DefaultFrameFormat.Instance;

    public static FrameFormat ById(byte id) => id switch
    {
        DefaultFrameFormat.Id => DefaultFrameFormat.Instance,
        _ => throw new NotSupportedException($"Unknown frame format id {id}"),
    };

    public static IEnumerable<FrameFormat> RegisteredFormats() => new FrameFormat[]
    {
        DefaultFrameFormat.Instance,
    };
}

/// <summary>Standard-Format: 12 Bytes Header [ts:8 BE][len:4 BE].</summary>
public sealed class DefaultFrameFormat : FrameFormat
{
    public const byte Id = 0;
    public static readonly DefaultFrameFormat Instance = new();
    private DefaultFrameFormat() { }

    public override byte   FormatId   => Id;
    public override string Name       => "default";
    public override int    HeaderSize => 12;

    public override void EncodeHeader(Span<byte> dest, long timestamp, int payloadLength)
    {
        if (dest.Length < 12) throw new ArgumentException("dest too small");
        BinaryPrimitives.WriteInt64BigEndian(dest[..8],   timestamp);
        BinaryPrimitives.WriteInt32BigEndian(dest[8..12], payloadLength);
    }

    public override void DecodeHeader(ReadOnlySpan<byte> src, out long timestamp, out int payloadLength)
    {
        if (src.Length < 12) throw new ArgumentException("src too small");
        timestamp     = BinaryPrimitives.ReadInt64BigEndian(src[..8]);
        payloadLength = BinaryPrimitives.ReadInt32BigEndian(src[8..12]);
    }
}
