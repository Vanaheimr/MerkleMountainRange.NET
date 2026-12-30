using System.Buffers.Binary;
using System.Text;
using NUnit.Framework;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class SnapshotRecordTests
    {
        private static SnapshotRecord MakeRecord(IReadOnlyDictionary<string,string>? attrs = null)
            => new SnapshotRecord(
                MmrSize:         42,
                LeafCount:       7,
                HashAlgorithmId: SnapshotRecord.HashAlgSha256,
                Root:            new byte[32],
                CreatedAt:       DateTimeOffset.UnixEpoch.AddHours(1),
                Nonce:           new byte[] { 1, 2, 3 },
                SignerId:        "test-signer",
                Attributes:      attrs);

        [Test]
        public void V2_Roundtrip_Without_Attributes()
        {
            var rec = MakeRecord();
            var bytes = rec.ToCanonicalBytes();
            var rt = SnapshotRecord.ParseCanonical(bytes);
            Assert.Multiple(() =>
            {
                Assert.That(rt.MmrSize,   Is.EqualTo(rec.MmrSize));
                Assert.That(rt.LeafCount, Is.EqualTo(rec.LeafCount));
                Assert.That(rt.SignerId,  Is.EqualTo(rec.SignerId));
                Assert.That(rt.Attributes, Is.Null.Or.Empty);
            });
        }

        [Test]
        public void V2_Roundtrip_With_Attributes()
        {
            var attrs = new Dictionary<string,string>
            {
                ["operator"] = "alice@oca",
                ["host"]     = "cp42",
                ["empty"]    = "",
            };
            var rec = MakeRecord(attrs);
            var bytes = rec.ToCanonicalBytes();
            var rt = SnapshotRecord.ParseCanonical(bytes);

            Assert.That(rt.Attributes, Is.Not.Null);
            Assert.That(rt.Attributes!.Count, Is.EqualTo(3));
            Assert.That(rt.Attributes["operator"], Is.EqualTo("alice@oca"));
            Assert.That(rt.Attributes["empty"], Is.EqualTo(""));
        }

        [Test]
        public void Attributes_Are_Serialized_In_Canonical_Order()
        {
            var attrs1 = new Dictionary<string,string> { ["b"] = "2", ["a"] = "1" };
            var attrs2 = new Dictionary<string,string> { ["a"] = "1", ["b"] = "2" };
            var b1 = MakeRecord(attrs1).ToCanonicalBytes();
            var b2 = MakeRecord(attrs2).ToCanonicalBytes();
            Assert.That(b1, Is.EqualTo(b2));
        }

        [Test]
        public void V1_Snapshot_Still_Parses()
        {
            // V1 magic + minimal body without attributes block
            var v1 = BuildV1Bytes();
            var rt = SnapshotRecord.ParseCanonical(v1);
            Assert.Multiple(() =>
            {
                Assert.That(rt.MmrSize,   Is.EqualTo(42));
                Assert.That(rt.SignerId,  Is.EqualTo("v1-signer"));
                Assert.That(rt.Attributes, Is.Null.Or.Empty);
            });
        }

        private static byte[] BuildV1Bytes()
        {
            var signer = Encoding.UTF8.GetBytes("v1-signer");
            byte[] root = new byte[32];
            byte[] nonce = new byte[] { 9, 9 };

            int total = 8                                   // magic
                      + 8 + 8 + 4                           // mmrSize, leafCount, hashAlgId
                      + 4 + root.Length                     // root
                      + 8                                   // createdAt
                      + 4 + nonce.Length                    // nonce
                      + 4 + signer.Length;                  // signerId

            var buf = new byte[total];
            var s   = buf.AsSpan();

            Encoding.ASCII.GetBytes("VHRSNAP1").CopyTo(s); s = s[8..];

            BinaryPrimitives.WriteInt64BigEndian(s,         42);
            BinaryPrimitives.WriteInt64BigEndian(s[8..],    7);
            BinaryPrimitives.WriteInt32BigEndian(s[16..],   1);
            BinaryPrimitives.WriteInt32BigEndian(s[20..],   root.Length);
            root.CopyTo(s[24..]);
            s = s[(24 + root.Length)..];

            BinaryPrimitives.WriteInt64BigEndian(s,         0);
            BinaryPrimitives.WriteInt32BigEndian(s[8..],    nonce.Length);
            nonce.CopyTo(s[12..]);
            s = s[(12 + nonce.Length)..];

            BinaryPrimitives.WriteInt32BigEndian(s, signer.Length);
            signer.CopyTo(s[4..]);
            return buf;
        }

        [Test]
        public void Truncated_V2_Snapshot_Always_Throws_InvalidDataException()
        {
            var full = MakeRecord(new Dictionary<string, string> { ["k"] = "v" }).ToCanonicalBytes();
            for (int len = 0; len < full.Length; len++)
            {
                int sliceLen = len;
                Assert.Throws<InvalidDataException>(
                    () => SnapshotRecord.ParseCanonical(full.AsSpan(0, sliceLen)),
                    $"len={sliceLen}");
            }
        }

        [Test]
        public void Trailing_Bytes_Are_Rejected()
        {
            var v2 = MakeRecord().ToCanonicalBytes().Concat(new byte[] { 0x00 }).ToArray();
            var v1 = BuildV1Bytes().Concat(new byte[] { 0x00 }).ToArray();

            Assert.Throws<InvalidDataException>(() => SnapshotRecord.ParseCanonical(v2));
            Assert.Throws<InvalidDataException>(() => SnapshotRecord.ParseCanonical(v1));
        }

        [Test]
        public void SignedSnapshot_Rejects_Overflow_Length_And_Trailing_Bytes()
        {
            // Overflow length int.MaxValue right after magic "VHRSGN01"
            byte[] overflow = new byte[8 + 4];
            Encoding.ASCII.GetBytes("VHRSGN01").CopyTo(overflow, 0);
            BinaryPrimitives.WriteInt32BigEndian(overflow.AsSpan(8, 4), int.MaxValue);
            Assert.Throws<InvalidDataException>(() => SignedSnapshot.Parse(overflow));

            var signed = new SignedSnapshot(
                Record:                     MakeRecord(),
                Rfc3161Token:               null,
                LocalSignatureAlgorithmOid: SignatureAlgorithmInfo.OidEcdsaWithSha256,
                LocalSignature:             new byte[] { 1, 2, 3 },
                SignerCertificateDer:       null);
            byte[] withTrailing = signed.Serialize().Concat(new byte[] { 0xFF }).ToArray();
            Assert.Throws<InvalidDataException>(() => SignedSnapshot.Parse(withTrailing));
        }
    }

}
