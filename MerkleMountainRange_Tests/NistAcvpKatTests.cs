using System.Formats.Asn1;
using System.Text.Json;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Parameters;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class NistAcvpKatTests
    {
        private static string? FindVectorsPath()
        {
            // Check relative path from current directory first
            string direct = Path.GetFullPath(Path.Combine("..", "..", "..", "..", "vectors", "nist-acvp-kat.json"));
            if (File.Exists(direct))
                return direct;

            // Walk up from test assembly base directory (e.g. bin/Release/net11.0 -> repo root)
            string? dir = AppContext.BaseDirectory;
            for (int depth = 0; depth < 10 && dir is not null; depth++)
            {
                string candidate = Path.Combine(dir, "vectors", "nist-acvp-kat.json");
                if (File.Exists(candidate))
                    return candidate;
                dir = Directory.GetParent(dir)?.FullName;
            }

            return null;
        }

        private static byte[] BuildSpkiDer(string oid, byte[] rawPublicKey)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(oid);
                }
                writer.WriteBitString(rawPublicKey, unusedBitCount: 0);
            }
            return writer.Encode();
        }

        private static void VerifyVectorAcrossBackends(
            string parameterSet,
            int    tcId,
            string kind,
            byte[] pk,
            byte[] message,
            byte[] signature,
            bool   expectedValid)
        {
            SignatureAlgorithm alg = SignatureAlgorithmInfo.ParseName(parameterSet);
            string             oid = SignatureAlgorithmInfo.GetOid(alg);
            byte[]             spkiDer = BuildSpkiDer(oid, pk);

            // 1) BouncyCastle backend (always available)
            ILocalVerifier bcVerifier = LocalVerifierFactory.FromSpkiDer(spkiDer, oid, PqcBackend.BouncyCastle);
            using (bcVerifier as IDisposable)
            {
                bool bcResult = bcVerifier.Verify(message, signature);
                Assert.That(
                    bcResult,
                    Is.EqualTo(expectedValid),
                    $"BouncyCastle {parameterSet} {kind} tcId={tcId} expected={expectedValid} actual={bcResult}");
            }

            // 2) Native .NET PQC backend (when supported on current OS)
            if (SignatureAlgorithmInfo.IsNativePqcSupported(alg))
            {
                ILocalVerifier nativeVerifier = LocalVerifierFactory.FromSpkiDer(spkiDer, oid, PqcBackend.Native);
                using (nativeVerifier as IDisposable)
                {
                    bool nativeResult = nativeVerifier.Verify(message, signature);
                    Assert.That(
                        nativeResult,
                        Is.EqualTo(expectedValid),
                        $"Native {parameterSet} {kind} tcId={tcId} expected={expectedValid} actual={nativeResult}");
                }
            }
        }

        private static byte[] ResolvePublicKey(string parameterSet, JsonElement tc)
        {
            if (tc.TryGetProperty("pk", out var pkEl) && pkEl.ValueKind == JsonValueKind.String)
                return Convert.FromHexString(pkEl.GetString()!);

            byte[] sk = Convert.FromHexString(tc.GetProperty("sk").GetString()!);
            SignatureAlgorithm alg = SignatureAlgorithmInfo.ParseName(parameterSet);
            return alg switch
            {
                SignatureAlgorithm.MlDsa44 => MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, sk).GetPublicKey().GetEncoded(),
                SignatureAlgorithm.MlDsa65 => MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, sk).GetPublicKey().GetEncoded(),
                SignatureAlgorithm.MlDsa87 => MLDsaPrivateKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_87, sk).GetPublicKey().GetEncoded(),
                _ => throw new InvalidOperationException($"Missing 'pk' for {parameterSet} test vector."),
            };
        }

        [Test]
        public void Verify_All_Nist_Acvp_Fips204_And_Fips205_SigVer_And_SigGen_Vectors()
        {
            string? vectorsPath = FindVectorsPath();
            if (vectorsPath is null)
            {
                Assert.Ignore("NIST ACVP KAT file (vectors/nist-acvp-kat.json) not found (standalone repository mode).");
                return;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(vectorsPath));
            int checkedCount = 0;

            foreach (string family in new[] { "mlDsa", "slhDsa" })
            {
                JsonElement famEl = doc.RootElement.GetProperty(family);

                // sigVer vectors (expected outcome = testPassed)
                foreach (JsonElement tc in famEl.GetProperty("sigVer").EnumerateArray())
                {
                    string paramSet   = tc.GetProperty("parameterSet").GetString()!;
                    int    tcId       = tc.GetProperty("tcId").GetInt32();
                    byte[] pk         = ResolvePublicKey(paramSet, tc);
                    byte[] message    = Convert.FromHexString(tc.GetProperty("message").GetString()!);
                    byte[] signature  = Convert.FromHexString(tc.GetProperty("signature").GetString()!);
                    bool   testPassed = tc.GetProperty("testPassed").GetBoolean();

                    VerifyVectorAcrossBackends(paramSet, tcId, "sigVer", pk, message, signature, testPassed);
                    checkedCount++;
                }

                // sigGen vectors (verify generated signature against pk [derived from sk when omitted] and message -> must be true)
                foreach (JsonElement tc in famEl.GetProperty("sigGen").EnumerateArray())
                {
                    string paramSet  = tc.GetProperty("parameterSet").GetString()!;
                    int    tcId      = tc.GetProperty("tcId").GetInt32();
                    byte[] pk        = ResolvePublicKey(paramSet, tc);
                    byte[] message   = Convert.FromHexString(tc.GetProperty("message").GetString()!);
                    byte[] signature = Convert.FromHexString(tc.GetProperty("signature").GetString()!);

                    VerifyVectorAcrossBackends(paramSet, tcId, "sigGen", pk, message, signature, expectedValid: true);
                    checkedCount++;
                }
            }

            Assert.That(checkedCount, Is.EqualTo(18), "Expected 3+3 ML-DSA + 6+6 SLH-DSA ACVP vectors.");
        }
    }

}
