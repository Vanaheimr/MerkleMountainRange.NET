using System.Buffers.Binary;
using System.Text;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Snapshot with local signature and optional RFC 3161 timestamp token.
    /// Wire format: Big-Endian, length-prefixed, magic "VHRSGN01".
    /// </summary>
    public sealed record SignedSnapshot(
        SnapshotRecord Record,
        byte[]?        Rfc3161Token,
        string         LocalSignatureAlgorithmOid,
        byte[]         LocalSignature,
        byte[]?        SignerCertificateDer)
    {
        private static ReadOnlySpan<byte> Magic => "VHRSGN01"u8;

        private readonly byte[]?         _rawRecordBytes;
        private readonly SnapshotRecord? _rawRecordSource;

        /// <summary>
        /// Creates a <see cref="SignedSnapshot"/> preserving explicit raw canonical record bytes
        /// (e.g. legacy <c>VHRSNAP1</c> bytes) so verification checks signatures and RFC 3161 tokens
        /// over the exact bytes that were originally signed.
        /// </summary>
        public SignedSnapshot(
            SnapshotRecord record,
            byte[]?        rfc3161Token,
            string         localSignatureAlgorithmOid,
            byte[]         localSignature,
            byte[]?        signerCertificateDer,
            byte[]?        rawRecordBytes)
            : this(record, rfc3161Token, localSignatureAlgorithmOid, localSignature, signerCertificateDer)
        {
            if (rawRecordBytes is not null)
            {
                _rawRecordBytes  = rawRecordBytes;
                _rawRecordSource = record;
            }
        }

        /// <summary>
        /// Original canonical record bytes (<c>VHRSNAP1</c> or <c>VHRSNAP2</c>) preserved from parsing,
        /// or <see cref="SnapshotRecord.ToCanonicalBytes"/> when constructed directly or when
        /// <see cref="Record"/> has been replaced (e.g. via a <c>with</c> expression).
        /// </summary>
        public byte[] RawRecordBytes =>
            _rawRecordBytes is not null && ReferenceEquals(_rawRecordSource, Record)
                ? _rawRecordBytes
                : Record.ToCanonicalBytes();

        public byte[] Serialize()
        {
            var record   = RawRecordBytes;
            var algBytes = Encoding.ASCII.GetBytes(LocalSignatureAlgorithmOid);
            var tsa      = Rfc3161Token         ?? Array.Empty<byte>();
            var cert     = SignerCertificateDer ?? Array.Empty<byte>();

            int len =
                Magic.Length +
                4 + record.Length +
                4 + tsa.Length +
                4 + algBytes.Length +
                4 + LocalSignature.Length +
                4 + cert.Length;

            var buf  = new byte[len];
            var span = buf.AsSpan();
            Magic.CopyTo(span); span = span[Magic.Length..];

            span = WriteLp(span, record);
            span = WriteLp(span, tsa);
            span = WriteLp(span, algBytes);
            span = WriteLp(span, LocalSignature);
            _    = WriteLp(span, cert);
            return buf;
        }

        public static SignedSnapshot Parse(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length < Magic.Length || !bytes[..Magic.Length].SequenceEqual(Magic))
                throw new InvalidDataException("Bad signed-snapshot magic.");
            var s = bytes[Magic.Length..];

            s = ReadLp(s, out var recordBytes);
            s = ReadLp(s, out var tsaBytes);
            s = ReadLp(s, out var algBytes);
            s = ReadLp(s, out var sigBytes);
            s = ReadLp(s, out var certBytes);
            if (s.Length != 0)
                throw new InvalidDataException("Unexpected trailing bytes in signed snapshot.");

            return new SignedSnapshot(
                record:                     SnapshotRecord.ParseCanonical(recordBytes),
                rfc3161Token:               tsaBytes.Length  == 0 ? null : tsaBytes,
                localSignatureAlgorithmOid: Encoding.ASCII.GetString(algBytes),
                localSignature:             sigBytes,
                signerCertificateDer:       certBytes.Length == 0 ? null : certBytes,
                rawRecordBytes:             recordBytes);
        }

        public static SignedSnapshot ReadFromFile(string path) => Parse(File.ReadAllBytes(path));
        public        void           WriteToFile(string path)  => File.WriteAllBytes(path, Serialize());

        private static Span<byte> WriteLp(Span<byte> dest, ReadOnlySpan<byte> data)
        {
            BinaryPrimitives.WriteInt32BigEndian(dest, data.Length);
            data.CopyTo(dest[4..]);
            return dest[(4 + data.Length)..];
        }

        private static ReadOnlySpan<byte> ReadLp(ReadOnlySpan<byte> src, out byte[] data)
        {
            if (src.Length < 4) throw new InvalidDataException("Truncated.");
            int len = BinaryPrimitives.ReadInt32BigEndian(src);
            if (len < 0 || len > src.Length - 4) throw new InvalidDataException($"Bad length {len}.");
            data = src.Slice(4, len).ToArray();
            return src[(4 + len)..];
        }
    }

}
