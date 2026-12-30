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

        public byte[] Serialize()
        {
            var record   = Record.ToCanonicalBytes();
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
                Record:                     SnapshotRecord.ParseCanonical(recordBytes),
                Rfc3161Token:               tsaBytes.Length  == 0 ? null : tsaBytes,
                LocalSignatureAlgorithmOid: Encoding.ASCII.GetString(algBytes),
                LocalSignature:             sigBytes,
                SignerCertificateDer:       certBytes.Length == 0 ? null : certBytes);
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
