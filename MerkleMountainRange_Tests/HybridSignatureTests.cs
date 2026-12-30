using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class HybridSignatureTests
    {
        private string _dir = string.Empty;

        [SetUp]
        public void SetUp()
        {
            _dir = Path.Combine(Path.GetTempPath(), $"vmmr-hyb-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_dir);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
        }

        private static readonly SignatureAlgorithm[] AllHybridAlgorithms =
        [
            SignatureAlgorithm.HybridEd25519MlDsa44,
            SignatureAlgorithm.HybridEcdsaP256MlDsa44,
            SignatureAlgorithm.HybridEd25519MlDsa65,
            SignatureAlgorithm.HybridEcdsaP384MlDsa65,
            SignatureAlgorithm.HybridEd448MlDsa87,
            SignatureAlgorithm.HybridEcdsaP521MlDsa87,
            SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f,
            SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f,
        ];

        [TestCaseSource(nameof(AllHybridAlgorithms))]
        public async Task Hybrid_Generate_Sign_Verify_Tamper_And_Pem_RoundTrip(SignatureAlgorithm alg)
        {
            Assert.That(SignatureAlgorithmInfo.IsHybrid(alg), Is.True);
            var (classicalAlg, pqcAlg) = SignatureAlgorithmInfo.GetHybridComponents(alg);
            string expectedOid = SignatureAlgorithmInfo.GetOid(alg);
            Assert.That(SignatureAlgorithmInfo.FromOid(expectedOid), Is.EqualTo(alg));
            Assert.That(SignatureAlgorithmInfo.IsHybrid(classicalAlg), Is.False);
            Assert.That(SignatureAlgorithmInfo.IsPqc(pqcAlg), Is.True);

            byte[] message = Encoding.UTF8.GetBytes($"hybrid-message-{alg}");

            using var signer = (HybridLocalSigner)LocalSignerFactory.Generate(alg, PqcBackend.BouncyCastle);
            Assert.That(signer.AlgorithmOid, Is.EqualTo(expectedOid));

            byte[] sig = await signer.SignAsync(message);
            Assert.That(sig.AsSpan(0, 8).SequenceEqual("VHRHYB01"u8), Is.True);

            using var verifier = (HybridLocalVerifier)signer.ToVerifier();
            Assert.That(verifier.Verify(message, sig), Is.True);

            // Tamper classical half -> MUST fail
            int cLen = (int)BinaryPrimitives.ReadUInt32BigEndian(sig.AsSpan(8, 4));
            byte[] badClassical = (byte[])sig.Clone();
            badClassical[12 + (cLen / 2)] ^= 0xFF;
            Assert.That(verifier.Verify(message, badClassical), Is.False, "Tampered classical half must fail");

            // Tamper PQC half -> MUST fail
            int pqcStart = 12 + cLen + 4;
            byte[] badPqc = (byte[])sig.Clone();
            badPqc[pqcStart] ^= 0xFF;
            Assert.That(verifier.Verify(message, badPqc), Is.False, "Tampered PQC half must fail");

            // Trailing byte -> MUST fail
            byte[] trailing = sig.Concat(new byte[] { 0x00 }).ToArray();
            Assert.That(verifier.Verify(message, trailing), Is.False, "Trailing byte must fail");

            // Wrong message -> MUST fail
            byte[] wrongMsg = (byte[])message.Clone();
            wrongMsg[0] ^= 0x01;
            Assert.That(verifier.Verify(wrongMsg, sig), Is.False, "Wrong message must fail");

            // PKCS#8 and SPKI PEM round-trip via factories (with auto-detection!)
            string privPath = Path.Combine(_dir, $"{alg}.pem");
            string pubPath  = Path.Combine(_dir, $"{alg}.pub.pem");
            File.WriteAllText(privPath, LocalSignerFactory.ExportPrivateKeyPem(signer));
            File.WriteAllText(pubPath,  LocalSignerFactory.ExportPublicKeyPem(signer));

            using var reloadedSigner = (HybridLocalSigner)LocalSignerFactory.LoadFromPem(
                privPath, algorithm: null, pqcBackend: PqcBackend.BouncyCastle);
            Assert.That(reloadedSigner.AlgorithmOid, Is.EqualTo(expectedOid));

            byte[] sig2 = reloadedSigner.Sign(message);
            Assert.That(verifier.Verify(message, sig2), Is.True);

            // Auto-detect verifier from PEM (no OID passed) and via FromSpkiDer
            using var autoVerifier = (HybridLocalVerifier)LocalVerifierFactory.LoadFromPem(pubPath, PqcBackend.BouncyCastle);
            Assert.That(autoVerifier.AlgorithmOid, Is.EqualTo(expectedOid));
            Assert.That(autoVerifier.Verify(message, sig), Is.True);
            Assert.That(autoVerifier.Verify(message, sig2), Is.True);

            byte[] spkiDer = signer.ExportSubjectPublicKeyInfo();
            using var spkiVerifier = (HybridLocalVerifier)LocalVerifierFactory.FromSpkiDer(spkiDer, pqcBackend: PqcBackend.BouncyCastle);
            Assert.That(spkiVerifier.Verify(message, sig), Is.True);
        }

        [Test]
        public void Hybrid_Cross_Algorithm_Signature_Is_Rejected()
        {
            byte[] msg = "cross-alg-test"u8.ToArray();
            using var s44 = HybridLocalSigner.Generate(SignatureAlgorithm.HybridEd25519MlDsa44, PqcBackend.BouncyCastle);
            using var s65 = HybridLocalSigner.Generate(SignatureAlgorithm.HybridEd25519MlDsa65, PqcBackend.BouncyCastle);

            byte[] sig44 = s44.Sign(msg);
            using var v65 = (HybridLocalVerifier)s65.ToVerifier();
            Assert.That(v65.Verify(msg, sig44), Is.False);
        }

        [Test]
        public void Hybrid_PreImage_Matches_Spec_Layout()
        {
            string oid = SignatureAlgorithmInfo.OidHybridEd25519MlDsa65;
            byte[] msg = "hello"u8.ToArray();
            byte[] pre = HybridLocalSigner.BuildPreImage(oid, msg);

            byte[] oidAscii = Encoding.ASCII.GetBytes(oid);
            byte[] sha512   = SHA512.HashData(msg);

            Assert.Multiple(() =>
            {
                Assert.That(pre.Length, Is.EqualTo(8 + 2 + oidAscii.Length + 64));
                Assert.That(pre.AsSpan(0, 8).SequenceEqual("VHRHYB01"u8), Is.True);
                Assert.That(BinaryPrimitives.ReadUInt16BigEndian(pre.AsSpan(8, 2)), Is.EqualTo((ushort)oidAscii.Length));
                Assert.That(pre.AsSpan(10, oidAscii.Length).SequenceEqual(oidAscii), Is.True);
                Assert.That(pre.AsSpan(10 + oidAscii.Length).SequenceEqual(sha512), Is.True);
            });
        }

        [TestCase(SignatureAlgorithm.HybridEd25519MlDsa65)]
        [TestCase(SignatureAlgorithm.HybridEcdsaP384MlDsa65)]
        [TestCase(SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f)]
        public void Hybrid_Native_And_BouncyCastle_Backend_Interop(SignatureAlgorithm alg)
        {
            if (!SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                Assert.Ignore($"Native .NET PQC not supported on this OS for {alg}.");

            byte[] msg = "hybrid-backend-interop"u8.ToArray();
            string privPath = Path.Combine(_dir, $"{alg}-nat.pem");
            string pubPath  = Path.Combine(_dir, $"{alg}-nat.pub.pem");

            using (var natSigner = (HybridLocalSigner)LocalSignerFactory.Generate(alg, PqcBackend.Native))
            {
                File.WriteAllText(privPath, natSigner.ExportPrivateKeyPem());
                File.WriteAllText(pubPath,  natSigner.ExportPublicKeyPem());

                byte[] natSig = natSigner.Sign(msg);
                using var bcVerifier = (HybridLocalVerifier)LocalVerifierFactory.LoadFromPem(
                    pubPath, natSigner.AlgorithmOid, PqcBackend.BouncyCastle);
                Assert.That(bcVerifier.Verify(msg, natSig), Is.True, "Native hybrid sig must verify with BC");
            }

            using (var bcSigner = (HybridLocalSigner)LocalSignerFactory.LoadFromPem(
                privPath, algorithm: alg, pqcBackend: PqcBackend.BouncyCastle))
            {
                byte[] bcSig = bcSigner.Sign(msg);
                using var natVerifier = (HybridLocalVerifier)LocalVerifierFactory.LoadFromPem(
                    pubPath, bcSigner.AlgorithmOid, PqcBackend.Native);
                Assert.That(natVerifier.Verify(msg, bcSig), Is.True, "BC hybrid sig must verify with Native");
            }
        }

        [TestCase("hybrid-ed25519-ml-dsa-44",          SignatureAlgorithm.HybridEd25519MlDsa44)]
        [TestCase("hybrid-ecdsa-p256-ml-dsa-44",       SignatureAlgorithm.HybridEcdsaP256MlDsa44)]
        [TestCase("hybrid-ed25519-ml-dsa-65",          SignatureAlgorithm.HybridEd25519MlDsa65)]
        [TestCase("hybrid-ecdsa-p384-ml-dsa-65",       SignatureAlgorithm.HybridEcdsaP384MlDsa65)]
        [TestCase("hybrid-ed448-ml-dsa-87",            SignatureAlgorithm.HybridEd448MlDsa87)]
        [TestCase("hybrid-ecdsa-p521-ml-dsa-87",       SignatureAlgorithm.HybridEcdsaP521MlDsa87)]
        [TestCase("hybrid-ed25519-slh-dsa-sha2-128f",  SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f)]
        [TestCase("hybrid-ecdsa-p256-slh-dsa-sha2-128f", SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f)]
        public void ParseName_Supports_All_8_Hybrid_Cli_Names(string cliName, SignatureAlgorithm expected)
        {
            Assert.That(SignatureAlgorithmInfo.ParseName(cliName), Is.EqualTo(expected));
        }

        [TestCase(SignatureAlgorithm.EcdsaP521Sha512)]
        [TestCase(SignatureAlgorithm.Ed448)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_128s)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_192s)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_192f)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_256s)]
        [TestCase(SignatureAlgorithm.SlhDsaSha2_256f)]
        public async Task Remaining_Standalone_Algorithms_Sign_And_Verify_RoundTrip(SignatureAlgorithm alg)
        {
            var signer = LocalSignerFactory.Generate(alg, PqcBackend.BouncyCastle);
            try
            {
                string privPath = Path.Combine(_dir, $"{alg}.pem");
                string pubPath  = Path.Combine(_dir, $"{alg}.pub.pem");
                File.WriteAllText(privPath, LocalSignerFactory.ExportPrivateKeyPem(signer));
                File.WriteAllText(pubPath,  LocalSignerFactory.ExportPublicKeyPem(signer));

                var reloaded = LocalSignerFactory.LoadFromPem(privPath, pqcBackend: PqcBackend.BouncyCastle);
                var verifier = LocalVerifierFactory.LoadFromPem(pubPath, signer.AlgorithmOid, PqcBackend.BouncyCastle);
                try
                {
                    var snap   = new Snapshot(1, 1, SHA256.HashData("standalone-test"u8));
                    var signed = await new SnapshotSigner(reloaded).SignAsync(snap, $"test-{alg}");
                    using var v = SnapshotVerifier.Verify(signed, verifier);
                    Assert.That(v.OverallValid, Is.True, $"Verification failed for {alg}");
                }
                finally
                {
                    (reloaded as IDisposable)?.Dispose();
                    (verifier as IDisposable)?.Dispose();
                }
            }
            finally
            {
                (signer as IDisposable)?.Dispose();
            }
        }

        [TestCase(SignatureAlgorithm.EcdsaP256Sha256, SignatureAlgorithmInfo.OidEcdsaWithSha256)]
        [TestCase(SignatureAlgorithm.EcdsaP384Sha384, SignatureAlgorithmInfo.OidEcdsaWithSha384)]
        [TestCase(SignatureAlgorithm.EcdsaP521Sha512, SignatureAlgorithmInfo.OidEcdsaWithSha512)]
        public void Ecdsa_AutoLoad_Matches_Hash_To_Curve_KeySize(SignatureAlgorithm alg, string expectedOid)
        {
            string privPath = Path.Combine(_dir, $"ec-{alg}.pem");
            string pubPath  = Path.Combine(_dir, $"ec-{alg}.pub.pem");
            using (var gen = EcdsaLocalSigner.Generate(alg))
            {
                File.WriteAllText(privPath, gen.ExportPrivateKeyPem());
                File.WriteAllText(pubPath,  gen.ExportPublicKeyPem());
            }

            // Load WITHOUT specifying algorithm or hash -> must infer SHA256/384/512 from curve!
            var loadedSigner   = LocalSignerFactory.LoadFromPem(privPath);
            var loadedVerifier = LocalVerifierFactory.LoadFromPem(pubPath);
            try
            {
                Assert.Multiple(() =>
                {
                    Assert.That(loadedSigner.AlgorithmOid,   Is.EqualTo(expectedOid));
                    Assert.That(loadedVerifier.AlgorithmOid, Is.EqualTo(expectedOid));
                });

                byte[] msg = "ecdsa-curve-match"u8.ToArray();
                byte[] sig = loadedSigner.Sign(msg);
                Assert.That(loadedVerifier.Verify(msg, sig), Is.True);
            }
            finally
            {
                (loadedSigner as IDisposable)?.Dispose();
                (loadedVerifier as IDisposable)?.Dispose();
            }
        }

        [Test]
        public void Factories_Propagate_FileNotFoundException_On_Missing_Pem()
        {
            string missing = Path.Combine(_dir, "does-not-exist.pem");
            Assert.Throws<FileNotFoundException>(() => LocalSignerFactory.LoadFromPem(missing));
            Assert.Throws<FileNotFoundException>(() => LocalVerifierFactory.LoadFromPem(missing));
        }
    }

}
