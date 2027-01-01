using System.Security.Cryptography;
using NUnit.Framework;
using Vanaheimr.Mmr.Signing;
using Vanaheimr.Mmr.Signing.Ers;

namespace Vanaheimr.Mmr.Tests
{

    /// <summary>
    /// Integration tests that hit a real public RFC 3161 TSA (freetsa.org).  They are
    /// gated on the "Integration" NUnit category so they are skipped by default.
    ///
    /// Run explicitly with:
    ///   dotnet test --filter "TestCategory=Integration"
    /// </summary>
    [TestFixture, Category("Integration")]
    public class FreeTsaIntegrationTests
    {
        private const string FreeTsaUrl = "https://freetsa.org/tsr";
        private string _dir = string.Empty;

        [SetUp]
        public void SetUp()
        {
            _dir = Path.Combine(Path.GetTempPath(), $"vmmr-freetsa-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_dir);
        }

        [TearDown]
        public void TearDown()
        {
            if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
        }

        private static async Task EnsureFreeTsaReachableAsync(CancellationToken cancellationToken)
        {
            try
            {
                using var ping = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
                _ = await ping.GetAsync(FreeTsaUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                // POST-only endpoint — accept 405/501 as reachable.
            }
            catch (Exception ex)
            {
                Assert.Ignore($"freetsa.org not reachable: {ex.Message}");
            }
        }

        [Test, CancelAfter(60_000)]
        public async Task Snapshot_Sign_With_FreeTSA_Verify_Locally(CancellationToken cancellationToken)
        {
            await EnsureFreeTsaReachableAsync(cancellationToken);

            using var log = SecureLog.Open(_dir);
            for (int i = 0; i < 25; i++) log.Append($"freetsa-{i}");
            var snap = log.CurrentSnapshot();

            using var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
            using var tsa    = new Rfc3161TimestampClient(new Uri(FreeTsaUrl));
            var snapshotSigner = new SnapshotSigner(signer, tsa);
            var signed = await snapshotSigner.SignAsync(snap, "vanaheimr-itest", cancellationToken: cancellationToken);

            Assert.That(signed.Rfc3161Token, Is.Not.Null.And.Not.Empty);

            // Verify without trust anchor: self-signed token signature suffices
            using var verifier = (EcdsaLocalVerifier)signer.ToVerifier();
            using var v = SnapshotVerifier.Verify(signed, verifier);
            Assert.Multiple(() =>
            {
                Assert.That(v.LocalSignatureValid, Is.True, "ECDSA local sig");
                Assert.That(v.Rfc3161TokenPresent, Is.True, "TSA token present");
                Assert.That(v.Rfc3161TokenValid,   Is.True, "TSA token self-validates");
                Assert.That(v.Rfc3161Timestamp,    Is.Not.Null);
                Assert.That(v.Rfc3161Timestamp!.Value, Is.GreaterThan(DateTimeOffset.UtcNow.AddMinutes(-10)));
                Assert.That(v.Rfc3161Timestamp.Value,  Is.LessThan(DateTimeOffset.UtcNow.AddMinutes(10)));
            });
        }

        [Test, CancelAfter(120_000)]
        public async Task Ers_Create_Renew_Verify_Against_FreeTSA(CancellationToken cancellationToken)
        {
            await EnsureFreeTsaReachableAsync(cancellationToken);

            using var log = SecureLog.Open(_dir);
            for (int i = 0; i < 10; i++) log.Append($"ers-{i}");
            var snap = log.CurrentSnapshot();

            using var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
            using var tsa    = new Rfc3161TimestampClient(new Uri(FreeTsaUrl));
            var snapshotSigner = new SnapshotSigner(signer, tsa);
            var signed = await snapshotSigner.SignAsync(snap, "ers-itest", cancellationToken: cancellationToken);

            // 1) Promote ER from snapshot
            var er = EvidenceRecord.FromSignedSnapshot(signed, HashAlgorithmName.SHA256);
            Assert.That(er.Chains.Count, Is.EqualTo(1));
            Assert.That(er.Chains[0].ArchiveTimeStamps.Count, Is.EqualTo(1));

            // 2) Time renewal: append a second TSA token to the same chain
            var renewed = await er.RenewTimestampAsync(tsa, cancellationToken);
            Assert.That(renewed.Chains[^1].ArchiveTimeStamps.Count, Is.EqualTo(2));

            // 3) Verify against original data
            byte[] originalData = signed.Record.ToCanonicalBytes();
            bool ok = renewed.Verify(originalData, out var details);
            Assert.That(ok, Is.True, $"verify failed: {string.Join("; ", details.SelectMany(d => d.Warnings))}");
            Assert.That(details.Count, Is.EqualTo(2));
            Assert.That(details.All(d => d.Valid), Is.True);

            // 4) Hash-tree renewal: start a new chain with SHA-512
            var renewed2 = await renewed.RenewHashAlgorithmAsync(originalData, HashAlgorithmName.SHA512, tsa, cancellationToken);
            Assert.That(renewed2.Chains.Count, Is.EqualTo(2));
            bool ok2 = renewed2.Verify(originalData, out var details2);
            Assert.That(ok2, Is.True, $"hash-renewal verify failed: " +
                string.Join("; ", details2.SelectMany(d => d.Warnings)));
        }
    }

}
