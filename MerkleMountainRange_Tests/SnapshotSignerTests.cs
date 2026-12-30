using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NUnit.Framework;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests
{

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

        [Test]
        public async Task Signer_Certificate_PublicKey_Must_Match_Signature()
        {
            using var log = SecureLog.Open(_dir);
            log.Append("cert-check");
            var snap = log.CurrentSnapshot();

            using var keyA = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var keyB = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var now = DateTimeOffset.UtcNow;
            using var certA = new CertificateRequest("CN=SignerA", keyA, HashAlgorithmName.SHA256)
                .CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            using var certB = new CertificateRequest("CN=SignerB", keyB, HashAlgorithmName.SHA256)
                .CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

            using var signerA = new EcdsaLocalSigner(keyA, HashAlgorithmName.SHA256, certA.Export(X509ContentType.Cert));
            var ss = new SnapshotSigner(signerA);
            var signed = await ss.SignAsync(snap, "cert-test");

            using var verifierA = (EcdsaLocalVerifier)signerA.ToVerifier();
            var okResult = SnapshotVerifier.Verify(signed, verifierA);
            Assert.Multiple(() =>
            {
                Assert.That(okResult.LocalSignatureValid, Is.True);
                Assert.That(okResult.SignerCertificateValidAtSignTime, Is.True);
                Assert.That(okResult.OverallValid, Is.True);
            });

            // Substitute an unrelated, currently valid certificate (keyB) -> must be rejected
            var swappedCert = signed with { SignerCertificateDer = certB.Export(X509ContentType.Cert) };
            using var badResult = SnapshotVerifier.Verify(swappedCert, verifierA);
            Assert.Multiple(() =>
            {
                Assert.That(badResult.LocalSignatureValid, Is.True);
                Assert.That(badResult.SignerCertificateValidAtSignTime, Is.False);
                Assert.That(badResult.OverallValid, Is.False);
            });
        }

        [Test]
        public async Task SignerTrustAnchors_Validates_Certificate_Chain_And_Presence()
        {
            using var log = SecureLog.Open(_dir);
            log.Append("chain-check");
            var snap = log.CurrentSnapshot();

            var now = DateTimeOffset.UtcNow;

            // Root CA
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rootReq = new CertificateRequest("CN=Vanaheimr Test Root CA", rootKey, HashAlgorithmName.SHA256);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            using var rootCert = rootReq.CreateSelfSigned(now.AddDays(-10), now.AddDays(365));

            // Unrelated Root CA
            using var otherRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var otherRootReq = new CertificateRequest("CN=Untrusted Root CA", otherRootKey, HashAlgorithmName.SHA256);
            otherRootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            using var otherRootCert = otherRootReq.CreateSelfSigned(now.AddDays(-10), now.AddDays(365));

            // Signer leaf certificate issued by Root CA
            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafReq = new CertificateRequest("CN=Log Signer Node", leafKey, HashAlgorithmName.SHA256);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            using var leafCert = leafReq.Create(rootCert, now.AddDays(-1), now.AddDays(30), new byte[] { 1, 2, 3, 4 });

            using var signer = new EcdsaLocalSigner(leafKey, HashAlgorithmName.SHA256, leafCert.Export(X509ContentType.Cert));
            var signed = await new SnapshotSigner(signer).SignAsync(snap, "chain-node");
            using var verifier = (EcdsaLocalVerifier)signer.ToVerifier();

            // 1) Matching trust anchor -> valid
            var goodAnchors = new X509Certificate2Collection { rootCert };
            using (var vOk = SnapshotVerifier.Verify(signed, verifier, new VerifyOptions { SignerTrustAnchors = goodAnchors }))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(vOk.LocalSignatureValid, Is.True);
                    Assert.That(vOk.SignerCertificateValidAtSignTime, Is.True);
                    Assert.That(vOk.SignerCertificateTrusted, Is.True);
                    Assert.That(vOk.OverallValid, Is.True);
                });
            }

            // 2) Wrong trust anchor -> rejected
            var wrongAnchors = new X509Certificate2Collection { otherRootCert };
            using (var vWrong = SnapshotVerifier.Verify(signed, verifier, new VerifyOptions { SignerTrustAnchors = wrongAnchors }))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(vWrong.LocalSignatureValid, Is.True);
                    Assert.That(vWrong.SignerCertificateTrusted, Is.False);
                    Assert.That(vWrong.OverallValid, Is.False);
                });
            }

            // 3) Trust anchor required, but no signer cert embedded -> rejected
            var noCert = signed with { SignerCertificateDer = null };
            using (var vNoCert = SnapshotVerifier.Verify(noCert, verifier, new VerifyOptions { SignerTrustAnchors = goodAnchors }))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(vNoCert.SignerCertificatePresent, Is.False);
                    Assert.That(vNoCert.SignerCertificateTrusted, Is.False);
                    Assert.That(vNoCert.OverallValid, Is.False);
                });
            }
        }

        [TestCase(SignatureAlgorithm.MlDsa65)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_128f)]
        public async Task Pqc_LoadFromPem_Derives_PublicKey_Without_Separate_PublicPem(SignatureAlgorithm alg)
        {
            using var log = SecureLog.Open(_dir);
            log.Append("pqc-pem-test");
            var snap = log.CurrentSnapshot();

            var generated = BouncyCastleLocalSigner.Generate(alg);
            string privPath = Path.Combine(_dir, $"{alg}.pem");
            File.WriteAllText(privPath, generated.ExportPrivateKeyPem());

            // Load with private-key PEM ONLY (public key is derived automatically)
            var reloaded = BouncyCastleLocalSigner.LoadFromPem(privPath);
            var signed   = await new SnapshotSigner(reloaded).SignAsync(snap, "pqc-pem");

            using var v = SnapshotVerifier.Verify(signed, reloaded.ToVerifier());
            Assert.That(v.OverallValid, Is.True);
        }

        [TestCase(SignatureAlgorithm.MlDsa65)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_128f)]
        public async Task PqcBackend_Auto_Selects_Native_Or_Falls_Back_To_BouncyCastle(SignatureAlgorithm alg)
        {
            using var log = SecureLog.Open(_dir);
            log.Append("pqc-backend-test");
            var snap = log.CurrentSnapshot();

            bool nativeSupported = SignatureAlgorithmInfo.IsNativePqcSupported(alg);

            // 1) BouncyCastle forced
            var bcSigner = LocalSignerFactory.Generate(alg, PqcBackend.BouncyCastle);
            Assert.That(bcSigner, Is.InstanceOf<BouncyCastleLocalSigner>());

            // 2) Auto: native when OS supports it, otherwise BouncyCastle
            var autoSigner = LocalSignerFactory.Generate(alg, PqcBackend.Auto);
            try
            {
                if (nativeSupported)
                    Assert.That(autoSigner, Is.InstanceOf<NativePqcLocalSigner>());
                else
                    Assert.That(autoSigner, Is.InstanceOf<BouncyCastleLocalSigner>());

                var signed = await new SnapshotSigner(autoSigner).SignAsync(snap, "pqc-auto");
                var verifier = autoSigner.ToVerifier();
                try
                {
                    using var res = SnapshotVerifier.Verify(signed, verifier);
                    Assert.That(res.OverallValid, Is.True);
                }
                finally
                {
                    (verifier as IDisposable)?.Dispose();
                }
            }
            finally
            {
                (autoSigner as IDisposable)?.Dispose();
            }

            // 3) Native forced
            if (!nativeSupported)
            {
                Assert.Throws<PlatformNotSupportedException>(() => LocalSignerFactory.Generate(alg, PqcBackend.Native));
            }
            else
            {
                using var nativeSigner = (NativePqcLocalSigner)LocalSignerFactory.Generate(alg, PqcBackend.Native);
                var signed = await new SnapshotSigner(nativeSigner).SignAsync(snap, "pqc-native");
                using var nativeVerifier = (NativePqcLocalVerifier)nativeSigner.ToVerifier();
                using var res = SnapshotVerifier.Verify(signed, nativeVerifier);
                Assert.That(res.OverallValid, Is.True);
            }
        }

        [TestCase(SignatureAlgorithm.MlDsa44)]
        [TestCase(SignatureAlgorithm.MlDsa65)]
        [TestCase(SignatureAlgorithm.MlDsa87)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_128f)]
        public async Task Native_And_BouncyCastle_Pqc_Cross_Interop(SignatureAlgorithm alg)
        {
            if (!SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                Assert.Ignore($"Native .NET PQC not supported on this OS for {alg}.");

            using var log = SecureLog.Open(_dir);
            log.Append("cross-interop");
            var snap = log.CurrentSnapshot();

            // A) Native signs -> BouncyCastle verifies via PEM
            string natPriv = Path.Combine(_dir, $"{alg}-nat.pem");
            string natPub  = Path.Combine(_dir, $"{alg}-nat.pub.pem");
            using (var natSigner = NativePqcLocalSigner.Generate(alg))
            {
                File.WriteAllText(natPriv, natSigner.ExportPrivateKeyPem());
                File.WriteAllText(natPub,  natSigner.ExportPublicKeyPem());

                var signed = await new SnapshotSigner(natSigner).SignAsync(snap, "nat-to-bc");
                var bcVerifier = LocalVerifierFactory.LoadFromPem(natPub, signed.LocalSignatureAlgorithmOid, PqcBackend.BouncyCastle);
                using var v = SnapshotVerifier.Verify(signed, bcVerifier);
                Assert.That(v.OverallValid, Is.True, "Native signature must verify with BouncyCastle");
            }

            // B) BouncyCastle signs -> Native verifies via PEM
            string bcPriv = Path.Combine(_dir, $"{alg}-bc.pem");
            string bcPub  = Path.Combine(_dir, $"{alg}-bc.pub.pem");
            var bcSigner = BouncyCastleLocalSigner.Generate(alg);
            File.WriteAllText(bcPriv, bcSigner.ExportPrivateKeyPem());
            File.WriteAllText(bcPub,  bcSigner.ExportPublicKeyPem());

            var signedByBc = await new SnapshotSigner(bcSigner).SignAsync(snap, "bc-to-nat");
            using (var natVerifier = (NativePqcLocalVerifier)LocalVerifierFactory.LoadFromPem(
                bcPub, signedByBc.LocalSignatureAlgorithmOid, PqcBackend.Native))
            {
                using var v = SnapshotVerifier.Verify(signedByBc, natVerifier);
                Assert.That(v.OverallValid, Is.True, "BouncyCastle signature must verify with Native .NET");
            }

            // C) Load BouncyCastle private PEM into Native signer & sign
            using (var natReloaded = (NativePqcLocalSigner)LocalSignerFactory.LoadFromPem(
                bcPriv, algorithm: alg, pqcBackend: PqcBackend.Native))
            {
                var signedReloaded = await new SnapshotSigner(natReloaded).SignAsync(snap, "bc-pem-in-nat");
                var bcVerifier2 = LocalVerifierFactory.LoadFromPem(bcPub, signedReloaded.LocalSignatureAlgorithmOid, PqcBackend.BouncyCastle);
                using var v = SnapshotVerifier.Verify(signedReloaded, bcVerifier2);
                Assert.That(v.OverallValid, Is.True, "BC private PEM loaded in Native signer must verify with BC");
            }
        }

        [Test]
        public async Task SnapshotSigner_Uses_Async_ILocalSigner_And_Honors_Cancellation()
        {
            using var log = SecureLog.Open(_dir);
            log.Append("async-hsm");
            var snap = log.CurrentSnapshot();

            using var inner = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
            var asyncHsm = new MockAsyncHsmSigner(inner);
            var ss = new SnapshotSigner(asyncHsm);

            var signed = await ss.SignAsync(snap, "hsm-node");
            Assert.That(asyncHsm.SignAsyncCalls, Is.EqualTo(1));

            using var verifier = (EcdsaLocalVerifier)inner.ToVerifier();
            using var v = SnapshotVerifier.Verify(signed, verifier);
            Assert.That(v.OverallValid, Is.True);

            using var cts = new CancellationTokenSource();
            cts.Cancel();
            await Assert.ThrowsAsync<OperationCanceledException>(
                () => ss.SignAsync(snap, "hsm-node", cancellationToken: cts.Token));
        }

        private sealed class MockAsyncHsmSigner(EcdsaLocalSigner inner) : ILocalSigner
        {
            public int     SignAsyncCalls { get; private set; }
            public string  AlgorithmOid   => inner.AlgorithmOid;
            public byte[]? CertificateDer => inner.CertificateDer;

            public byte[] Sign(ReadOnlySpan<byte> data)
                => throw new InvalidOperationException("Sync Sign() must not be called by SnapshotSigner.SignAsync.");

            public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await Task.Yield();
                SignAsyncCalls++;
                return inner.Sign(data.Span);
            }

            public ILocalVerifier ToVerifier() => inner.ToVerifier();
        }
    }

}
