using System.Security.Cryptography;
using NUnit.Framework;
using Vanaheimr.Mmr.Signing.Ers;

namespace Vanaheimr.Mmr.Tests;

[TestFixture]
public class ErsTests
{
    [Test]
    public void EvidenceRecord_Encode_Decode_Roundtrip()
    {
        byte[] fakeToken = new byte[] { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
        var ats   = new ArchiveTimeStamp(fakeToken);
        var chain = new ArchiveTimeStampChain(new[] { ats });
        var er = new EvidenceRecord(
            chains:              new[] { chain },
            digestAlgorithmOids: new[] { EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256) });

        var rt = EvidenceRecord.Decode(er.Encode());

        Assert.Multiple(() =>
        {
            Assert.That(rt.Chains.Count, Is.EqualTo(1));
            Assert.That(rt.Chains[0].ArchiveTimeStamps.Count, Is.EqualTo(1));
            Assert.That(rt.Chains[0].ArchiveTimeStamps[0].TimeStampToken, Is.EqualTo(fakeToken));
        });
    }

    [Test]
    public void EvidenceRecord_Multiple_Chains_Survive_Roundtrip()
    {
        var t1 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 1, 2 });
        var t2 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 3, 4 });
        var t3 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 5, 6 });

        var er = new EvidenceRecord(
            chains: new[]
            {
                new ArchiveTimeStampChain(new[] { t1, t2 }),
                new ArchiveTimeStampChain(new[] { t3 }),
            },
            digestAlgorithmOids: new[]
            {
                EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256),
                EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512),
            });

        var rt = EvidenceRecord.Decode(er.Encode());
        Assert.That(rt.Chains.Count, Is.EqualTo(2));
        Assert.That(rt.Chains[0].ArchiveTimeStamps.Count, Is.EqualTo(2));
        Assert.That(rt.Chains[1].ArchiveTimeStamps.Count, Is.EqualTo(1));
    }
}
