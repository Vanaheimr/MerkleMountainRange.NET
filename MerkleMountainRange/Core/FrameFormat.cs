using System.Buffers.Binary;
using System.Collections.Concurrent;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Abstract frame format for SecureLog entries. A format defines the header
    /// structure (timestamp, optional fields) and encoding/decoding rules.
    ///
    /// New format-aware log.dat files begin with a 16-byte preamble
    /// (8B magic "VHRLOG01" + 1B FormatId + 7B reserved). Legacy files without a
    /// preamble remain readable and are implicitly treated as <see cref="DefaultFrameFormat"/>
    /// for backward compatibility.
    ///
    /// Custom formats can be registered via <see cref="Register(FrameFormat)"/>.
    /// </summary>
    public abstract class FrameFormat
    {
        private static readonly ConcurrentDictionary<byte, FrameFormat> Registry = new()
        {
            [DefaultFrameFormat.Id] = DefaultFrameFormat.Instance,
        };

        /// <summary>1-byte format ID written into the log.dat preamble.</summary>
        public abstract byte FormatId { get; }

        /// <summary>Human-readable format name.</summary>
        public abstract string Name { get; }

        /// <summary>Header size in bytes (total frame size = HeaderSize + payload length).</summary>
        public abstract int HeaderSize { get; }

        /// <summary>Writes the header into <paramref name="dest"/>. dest.Length must be &gt;= HeaderSize.</summary>
        public abstract void EncodeHeader(Span<byte> dest, long timestamp, int payloadLength);

        /// <summary>Reads the header from <paramref name="src"/>.</summary>
        public abstract void DecodeHeader(ReadOnlySpan<byte> src, out long timestamp, out int payloadLength);

        public static FrameFormat Default => DefaultFrameFormat.Instance;

        /// <summary>
        /// Registers a custom <see cref="FrameFormat"/> under its <see cref="FormatId"/>.
        /// ID 0 (<see cref="DefaultFrameFormat"/>) is reserved and cannot be overwritten.
        /// </summary>
        public static void Register(FrameFormat format)
        {
            ArgumentNullException.ThrowIfNull(format);
            if (format.FormatId == DefaultFrameFormat.Id && !ReferenceEquals(format, DefaultFrameFormat.Instance))
                throw new InvalidOperationException("Frame format id 0 is reserved for DefaultFrameFormat.");
            if (format.HeaderSize <= 0)
                throw new ArgumentOutOfRangeException(nameof(format), "HeaderSize must be positive.");

            Registry[format.FormatId] = format;
        }

        public static bool TryGetById(byte id, out FrameFormat? format)
            => Registry.TryGetValue(id, out format);

        public static FrameFormat ById(byte id)
            => Registry.TryGetValue(id, out var fmt)
                ? fmt
                : throw new NotSupportedException($"Unknown frame format id {id}");

        public static IEnumerable<FrameFormat> RegisteredFormats() => Registry.Values.ToArray();
    }

    /// <summary>Default format: 12-byte header [ts:8 BE][len:4 BE].</summary>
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

}
