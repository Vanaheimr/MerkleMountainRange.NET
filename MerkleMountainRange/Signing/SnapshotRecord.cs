using System.Buffers.Binary;
using System.Text;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Canonical, signable snapshot of an MMR state.
    ///
    /// Format versions:
    ///   V1 (magic "VHRSNAP1") — without attributes
    ///   V2 (magic "VHRSNAP2") — with attributes bag (signer audit trail)
    ///
    /// V2 is always used when writing; V1 remains accepted when reading.
    /// </summary>
    public sealed record SnapshotRecord(
        long                              MmrSize,
        long                              LeafCount,
        int                               HashAlgorithmId,
        byte[]                            Root,
        DateTimeOffset                    CreatedAt,
        byte[]                            Nonce,
        string                            SignerId,
        IReadOnlyDictionary<string,string>? Attributes = null)
    {
        public const int HashAlgSha256 = 1;
        public const int HashAlgSha384 = 2;
        public const int HashAlgSha512 = 3;

        private static ReadOnlySpan<byte> MagicV1 => "VHRSNAP1"u8;
        private static ReadOnlySpan<byte> MagicV2 => "VHRSNAP2"u8;

        public byte[] ToCanonicalBytes()
        {
            ArgumentNullException.ThrowIfNull(Root);
            ArgumentNullException.ThrowIfNull(Nonce);
            ArgumentNullException.ThrowIfNull(SignerId);

            var signerIdBytes = Encoding.UTF8.GetBytes(SignerId);
            var attrs         = Attributes ?? EmptyAttrs;
            var attrBlock     = EncodeAttributes(attrs);

            int len =
                MagicV2.Length +
                8 + 8 + 4 +
                4 + Root.Length +
                8 +
                4 + Nonce.Length +
                4 + signerIdBytes.Length +
                4 + attrBlock.Length;

            var buf  = new byte[len];
            var span = buf.AsSpan();

            MagicV2.CopyTo(span); span = span[MagicV2.Length..];

            BinaryPrimitives.WriteInt64BigEndian(span,        MmrSize);
            BinaryPrimitives.WriteInt64BigEndian(span[8..],   LeafCount);
            BinaryPrimitives.WriteInt32BigEndian(span[16..],  HashAlgorithmId);
            BinaryPrimitives.WriteInt32BigEndian(span[20..],  Root.Length);
            Root.CopyTo(span[24..]);
            span = span[(24 + Root.Length)..];

            BinaryPrimitives.WriteInt64BigEndian(span,        CreatedAt.ToUnixTimeMilliseconds());
            BinaryPrimitives.WriteInt32BigEndian(span[8..],   Nonce.Length);
            Nonce.CopyTo(span[12..]);
            span = span[(12 + Nonce.Length)..];

            BinaryPrimitives.WriteInt32BigEndian(span, signerIdBytes.Length);
            signerIdBytes.CopyTo(span[4..]);
            span = span[(4 + signerIdBytes.Length)..];

            BinaryPrimitives.WriteInt32BigEndian(span, attrBlock.Length);
            attrBlock.CopyTo(span[4..]);

            return buf;
        }

        public static SnapshotRecord ParseCanonical(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length < 8) throw new InvalidDataException("Snapshot too short.");

            if (bytes[..8].SequenceEqual(MagicV2)) return ParseV2(bytes[8..]);
            if (bytes[..8].SequenceEqual(MagicV1)) return ParseV1(bytes[8..]);
            throw new InvalidDataException("Bad snapshot magic.");
        }

        private static SnapshotRecord ParseV2(ReadOnlySpan<byte> s)
        {
            ParseCommonPrefix(s, out var common, out var afterSignerId);

            if (afterSignerId.Length < 4) throw new InvalidDataException("V2 missing attrs len.");
            int attrLen = BinaryPrimitives.ReadInt32BigEndian(afterSignerId);
            afterSignerId = afterSignerId[4..];
            if (attrLen < 0 || attrLen > afterSignerId.Length)
                throw new InvalidDataException("Bad attribute length.");
            if (attrLen != afterSignerId.Length)
                throw new InvalidDataException("Unexpected trailing bytes after V2 attributes.");
            var attrs = DecodeAttributes(afterSignerId[..attrLen]);

            return common with { Attributes = attrs };
        }

        private static SnapshotRecord ParseV1(ReadOnlySpan<byte> s)
        {
            ParseCommonPrefix(s, out var common, out var trailing);
            if (trailing.Length != 0)
                throw new InvalidDataException("Unexpected trailing bytes in V1 snapshot.");
            return common; // without attributes
        }

        private static void ParseCommonPrefix(
            ReadOnlySpan<byte> s,
            out SnapshotRecord common,
            out ReadOnlySpan<byte> afterSignerId)
        {
            if (s.Length < 24)
                throw new InvalidDataException("Snapshot truncated before root header.");

            long size       = BinaryPrimitives.ReadInt64BigEndian(s);
            long leafCount  = BinaryPrimitives.ReadInt64BigEndian(s[8..]);
            int  hashAlgId  = BinaryPrimitives.ReadInt32BigEndian(s[16..]);
            int  rootLen    = BinaryPrimitives.ReadInt32BigEndian(s[20..]);
            s = s[24..];

            if (rootLen < 0 || rootLen > 256 || rootLen > s.Length)
                throw new InvalidDataException("Bad root length.");
            var root = s[..rootLen].ToArray();
            s = s[rootLen..];

            if (s.Length < 12)
                throw new InvalidDataException("Snapshot truncated before timestamp/nonce header.");

            long createdMs = BinaryPrimitives.ReadInt64BigEndian(s);
            int  nonceLen  = BinaryPrimitives.ReadInt32BigEndian(s[8..]);
            s = s[12..];

            if (nonceLen < 0 || nonceLen > 256 || nonceLen > s.Length)
                throw new InvalidDataException("Bad nonce length.");
            var nonce = s[..nonceLen].ToArray();
            s = s[nonceLen..];

            if (s.Length < 4)
                throw new InvalidDataException("Snapshot truncated before signerId length.");

            int signerIdLen = BinaryPrimitives.ReadInt32BigEndian(s);
            s = s[4..];
            if (signerIdLen < 0 || signerIdLen > 1024 || signerIdLen > s.Length)
                throw new InvalidDataException("Bad signerId length.");
            string signerId = Encoding.UTF8.GetString(s[..signerIdLen]);
            afterSignerId = s[signerIdLen..];

            DateTimeOffset createdAt;
            try
            {
                createdAt = DateTimeOffset.FromUnixTimeMilliseconds(createdMs);
            }
            catch (ArgumentOutOfRangeException ex)
            {
                throw new InvalidDataException($"Invalid CreatedAt timestamp {createdMs}.", ex);
            }

            common = new SnapshotRecord(
                MmrSize:         size,
                LeafCount:       leafCount,
                HashAlgorithmId: hashAlgId,
                Root:            root,
                CreatedAt:       createdAt,
                Nonce:           nonce,
                SignerId:        signerId);
        }

        // ---- Attribute encoding ----
        // Format: [count:2 BE]([keyLen:2 BE][key UTF-8][valueLen:4 BE][value UTF-8])*

        private static readonly Dictionary<string,string> EmptyAttrs = new();

        private static byte[] EncodeAttributes(IReadOnlyDictionary<string,string> attrs)
        {
            if (attrs.Count == 0) return Array.Empty<byte>();
            if (attrs.Count > ushort.MaxValue) throw new InvalidOperationException("too many attributes");

            // Serialize sorted for deterministic bytes
            var sorted = attrs.OrderBy(kv => kv.Key, StringComparer.Ordinal).ToArray();

            // Precompute total byte length
            int total = 2;
            foreach (var (k, v) in sorted)
            {
                total += 2 + Encoding.UTF8.GetByteCount(k) + 4 + Encoding.UTF8.GetByteCount(v);
            }
            var buf = new byte[total];
            var span = buf.AsSpan();
            BinaryPrimitives.WriteUInt16BigEndian(span, (ushort)sorted.Length);
            span = span[2..];

            foreach (var (k, v) in sorted)
            {
                var kb = Encoding.UTF8.GetBytes(k);
                var vb = Encoding.UTF8.GetBytes(v);
                if (kb.Length > ushort.MaxValue) throw new InvalidOperationException("attribute key too long");
                BinaryPrimitives.WriteUInt16BigEndian(span, (ushort)kb.Length);
                kb.CopyTo(span[2..]);
                span = span[(2 + kb.Length)..];
                BinaryPrimitives.WriteInt32BigEndian(span, vb.Length);
                vb.CopyTo(span[4..]);
                span = span[(4 + vb.Length)..];
            }
            return buf;
        }

        private static IReadOnlyDictionary<string,string> DecodeAttributes(ReadOnlySpan<byte> raw)
        {
            if (raw.Length == 0) return EmptyAttrs;
            if (raw.Length < 2) throw new InvalidDataException("attrs truncated");

            int count = BinaryPrimitives.ReadUInt16BigEndian(raw);
            raw = raw[2..];

            // Each attribute requires at least 2B keyLen + 4B valLen = 6 bytes; guard before allocating.
            if (count > raw.Length / 6)
                throw new InvalidDataException($"Attribute count {count} exceeds available bytes ({raw.Length}).");

            var dict = new Dictionary<string,string>(count, StringComparer.Ordinal);
            for (int i = 0; i < count; i++)
            {
                if (raw.Length < 2) throw new InvalidDataException("attrs truncated");
                int kLen = BinaryPrimitives.ReadUInt16BigEndian(raw);
                raw = raw[2..];
                if (raw.Length < kLen) throw new InvalidDataException("attrs truncated");
                string k = Encoding.UTF8.GetString(raw[..kLen]);
                raw = raw[kLen..];

                if (raw.Length < 4) throw new InvalidDataException("attrs truncated");
                int vLen = BinaryPrimitives.ReadInt32BigEndian(raw);
                raw = raw[4..];
                if (vLen < 0 || raw.Length < vLen) throw new InvalidDataException("attrs truncated");
                string v = Encoding.UTF8.GetString(raw[..vLen]);
                raw = raw[vLen..];

                dict[k] = v;
            }
            if (raw.Length != 0) throw new InvalidDataException("Unexpected trailing bytes in attributes.");
            return dict;
        }
    }

}
