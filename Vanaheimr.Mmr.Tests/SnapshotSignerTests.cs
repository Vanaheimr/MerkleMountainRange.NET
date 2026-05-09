using NUnit.Framework;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests;

[TestFixture]
public class SnapshotSignerTests
{
    private string _dir = string.Empty;

    [SetUp]
    public void SetUp()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"vmmr-snap-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dir);
    }

    [TearDown]
    public void TearDown() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    [Test]
    public async Task Ecdsa_P256_Sign_And_Verify()
    {
        using var log = SecureLog.Open(_dir);
        for (int i = 0; i < 50; i++) log.Append($"e-{i}");
        var snap = log.CurrentSnapshot();

        using var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
        var ss = new SnapshotSigner(signer);
        var signed = await ss.SignAsync(snap, "test");

        var v = SnapshotVerifier.Verify(signed, signer.ToVerifier());
        Assert.That(v.LocalSignatureValid, Is.True);
        Assert.That(v.OverallValid, Is.True);
    }

    [Test]
    public async Task Ed25519_Sign_And_Verify()
    {
        using var log = SecureLog.Open(_dir);
        log.Append("hi");
        var snap = log.CurrentSnapshot();

        var signer = BouncyCastleLocalSigner.Generate(SignatureAlgorithm.Ed25519);
        var ss = new SnapshotSigner(signer);
        var signed = await ss.SignAsync(snap, "ed-test");

        var v = SnapshotVerifier.Verify(signed, signer.ToVerifier());
        Assert.That(v.LocalSignatureValid, Is.True);
    }

    [Test]
    public async Task MlDsa65_Sign_And_Verify()
    {
        using var log = SecureLog.Open(_dir);
        log.Append("hi");
        var snap = log.CurrentSnapshot();

        var signer = BouncyCastleLocalSigner.Generate(SignatureAlgorithm.MlDsa65);
        var ss = new SnapshotSigner(signer);
        var signed = await ss.SignAsync(snap, "mldsa-test");

        Assert.That(signed.LocalSignatureAlgorithmOid, Is.EqualTo(SignatureAlgorithmInfo.OidMlDsa65));

        var v = SnapshotVerifier.Verify(signed, signer.ToVerifier());
        Assert.That(v.LocalSignatureValid, Is.True);

        // Round-trip Serialize / Parse
        var parsed = SignedSnapshot.Parse(signed.Serialize());
        Assert.That(parsed.LocalSignatureAlgorithmOid, Is.EqualTo(SignatureAlgorithmInfo.OidMlDsa65));
        var v2 = SnapshotVerifier.Verify(parsed, signer.ToVerifier());
        Assert.That(v2.LocalSignatureValid, Is.True);
    }

    [Test]
    public async Task Tampered_Local_Signature_Is_Rejected()
    {
        using var log = SecureLog.Open(_dir);
        log.Append("a");
        var snap = log.CurrentSnapshot();
        using var signer = EcdsaLocalSigner.Generate();
        var ss = new SnapshotSigner(signer);
        var signed = await ss.SignAsync(snap, "tt");

        var sig = signed.LocalSignature.ToArray();
        sig[0] ^= 0xFF;
        var bad = signed with { LocalSignature = sig };

        var v = SnapshotVerifier.Verify(bad, signer.ToVerifier());
        Assert.That(v.LocalSignatureValid, Is.False);
    }

    [Test]
    public async Task Audit_Attributes_RoundTrip_And_Bind_To_Signature()
    {
        using var log = SecureLog.Open(_dir);
        log.Append("a");
        var snap = log.CurrentSnapshot();
        using var signer = EcdsaLocalSigner.Generate();
        var ss = new SnapshotSigner(signer);

        var attrs = new Dictionary<string,string>
        {
            ["operator"]   = "alice",
            ["host"]       = "cp42",
            ["build_hash"] = "deadbeef",
        };
        var signed = await ss.SignAsync(snap, "tt", attrs);

        var parsed = SignedSnapshot.Parse(signed.Serialize());
        Assert.That(parsed.Record.Attributes!.Count, Is.EqualTo(3));
        Assert.That(parsed.Record.Attributes["operator"], Is.EqualTo("alice"));

        // Tampered attribute -> signature breaks
        var mutated = new Dictionary<string,string>(parsed.Record.Attributes!) { ["operator"] = "mallory" };
        var bad = parsed with { Record = parsed.Record with { Attributes = mutated } };
        Assert.That(SnapshotVerifier.Verify(bad, signer.ToVerifier()).LocalSignatureValid, Is.False);
    }
}
