using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using NUnit.Framework;
using Org.BouncyCastle.Asn1;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Vanaheimr.Mmr.Signing;
using Vanaheimr.Mmr.Signing.Ers;

namespace Vanaheimr.Mmr.Tests
{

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
            var t1 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 1, 2 }, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256));
            var t2 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 3, 4 }, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256));
            var t3 = new ArchiveTimeStamp(
                new byte[] { 0x04, 0x02, 5, 6 },
                EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512),
                ReducedHashtree: [[new byte[] { 1, 2, 3 }, new byte[] { 4, 5, 6 }]]);

            var er = new EvidenceRecord(
                chains:
                [
                    new ArchiveTimeStampChain([t1, t2]),
                    new ArchiveTimeStampChain([t3]),
                ],
                digestAlgorithmOids:
                [
                    EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256),
                    EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512),
                ]);

            var rt = EvidenceRecord.Decode(er.Encode());
            Assert.Multiple(() =>
            {
                Assert.That(rt.Chains.Count, Is.EqualTo(2));
                Assert.That(rt.Chains[0].ArchiveTimeStamps.Count, Is.EqualTo(2));
                Assert.That(rt.Chains[1].ArchiveTimeStamps.Count, Is.EqualTo(1));
                Assert.That(rt.Chains[1].ArchiveTimeStamps[0].ReducedHashtree, Is.Not.Null);
                Assert.That(rt.Chains[1].ArchiveTimeStamps[0].ReducedHashtree!.Count, Is.EqualTo(1));
                Assert.That(rt.Chains[1].ArchiveTimeStamps[0].ReducedHashtree![0].Count, Is.EqualTo(2));
            });
        }

        [Test]
        public void EvidenceRecord_Decode_Rejects_Empty_Chain()
        {
            var erAsn = new DerSequence(
                DerInteger.ValueOf(1),
                new DerSequence(new AlgorithmIdentifier(EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))),
                new DerSequence((Asn1Encodable)new DerSequence())); // 1 empty chain

            Assert.Throws<InvalidDataException>(() => EvidenceRecord.Decode(erAsn.GetEncoded()));
        }

        [TestCase("SHA256",   32)]
        [TestCase("SHA384",   48)]
        [TestCase("SHA512",   64)]
        [TestCase("SHA3-256", 32)]
        [TestCase("SHA3-384", 48)]
        [TestCase("SHA3-512", 64)]
        public void TimestampClient_Supports_Sha2_And_Sha3_Hashes_And_Oid_AutoDetection(string algName, int expectedLen)
        {
            var alg = new HashAlgorithmName(algName);
            var oid = EvidenceRecord.OidForHashAlg(alg);

            Assert.Multiple(() =>
            {
                Assert.That(EvidenceRecord.HashAlgForOid(oid), Is.EqualTo(alg));
                Assert.That(Rfc3161TimestampClient.TryMapHashOid(oid.Id, out var mapped), Is.True);
                Assert.That(mapped, Is.EqualTo(alg));
                Assert.That(Rfc3161TimestampClient.HashData("vanaheimr-ers"u8, alg).Length, Is.EqualTo(expectedLen));
            });
        }

        [Test]
        public void Rfc4998_Full_Lifecycle_TimeRenewal_And_HashTreeRenewal_Offline_Verifies()
        {
            var now = DateTimeOffset.UtcNow;
            using var tsa1 = MockTsa.Create("CN=Mock TSA 1", now.AddDays(-10), now.AddDays(30));
            using var tsa2 = MockTsa.Create("CN=Mock TSA 2", now.AddDays(-5),  now.AddDays(60));

            byte[] data = "canonical-snapshot-payload-v2"u8.ToArray();

            // 1) Initial ATS (Chain 0, ATS 0, SHA-256)
            byte[] tst0 = tsa1.IssueTokenForData(data, HashAlgorithmName.SHA256, now.AddMinutes(-30));
            var er = new EvidenceRecord(
                [new ArchiveTimeStampChain([new ArchiveTimeStamp(tst0, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]);

            // 2) Time-stamp renewal per RFC 4998 §5.1 (Chain 0, ATS 1, SHA-256)
            byte[] tst1 = tsa1.IssueTokenForData(tst0, HashAlgorithmName.SHA256, now.AddMinutes(-20));
            er = er.AppendTimestampRenewal(tst1);

            // 3) Hash-tree renewal per RFC 4998 §5.2 (Chain 1, ATS 0, SHA-512)
            var (rootHash1, tree1) = er.PrepareHashTreeRenewal(data, HashAlgorithmName.SHA512);
            byte[] tst2 = tsa2.IssueTokenForHash(rootHash1, HashAlgorithmName.SHA512, now.AddMinutes(-10));
            er = er.AppendHashTreeRenewal(tst2, HashAlgorithmName.SHA512, tree1);

            // 4) Second hash-tree renewal (Chain 2, ATS 0, SHA-384)
            var (rootHash2, tree2) = er.PrepareHashTreeRenewal(data, HashAlgorithmName.SHA384);
            byte[] tst3 = tsa2.IssueTokenForHash(rootHash2, HashAlgorithmName.SHA384, now.AddMinutes(-5));
            er = er.AppendHashTreeRenewal(tst3, HashAlgorithmName.SHA384, tree2);

            // DER encode -> decode roundtrip
            byte[] encoded = er.Encode();
            var decoded = EvidenceRecord.Decode(encoded);

            // Verify ASN.1 structure: [0] IMPLICIT digestAlgorithm & [2] IMPLICIT reducedHashtree present
            var atsRenewal = decoded.Chains[1].ArchiveTimeStamps[0];
            Assert.Multiple(() =>
            {
                Assert.That(decoded.Chains.Count, Is.EqualTo(3));
                Assert.That(atsRenewal.DigestAlgorithmOid, Is.EqualTo(EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512)));
                Assert.That(atsRenewal.ReducedHashtree, Is.Not.Null);
                Assert.That(atsRenewal.ReducedHashtree!.Count, Is.EqualTo(1));
                Assert.That(atsRenewal.ReducedHashtree![0].Count, Is.EqualTo(2));
                // Binary ascending order per RFC 4998 §4.2
                Assert.That(
                    atsRenewal.ReducedHashtree![0][0].AsSpan().SequenceCompareTo(atsRenewal.ReducedHashtree![0][1]),
                    Is.LessThanOrEqualTo(0));
            });

            // Full verification including trust anchors
            var anchors = new X509Certificate2Collection { tsa1.Certificate, tsa2.Certificate };
            bool ok = decoded.Verify(data, out var details, new ErsVerifyOptions { TrustAnchors = anchors });
            Assert.Multiple(() =>
            {
                Assert.That(ok, Is.True, string.Join("; ", details.SelectMany(d => d.Warnings)));
                Assert.That(details.Count, Is.EqualTo(4));
                Assert.That(details.All(d => d.Valid), Is.True);
            });

            // Tampered original data -> must fail
            byte[] tamperedData = (byte[])data.Clone();
            tamperedData[0] ^= 0xFF;
            Assert.That(decoded.Verify(tamperedData, out _, new ErsVerifyOptions { TrustAnchors = anchors }), Is.False);
        }

        [Test]
        public void Rfc4998_HashTreeRenewal_Detects_Tampering_In_Earlier_Chain()
        {
            var now = DateTimeOffset.UtcNow;
            using var tsa = MockTsa.Create("CN=Mock TSA", now.AddDays(-10), now.AddDays(30));

            byte[] data = "immutable-log-root"u8.ToArray();
            byte[] tst0 = tsa.IssueTokenForData(data, HashAlgorithmName.SHA256, now.AddMinutes(-30));
            byte[] tst1 = tsa.IssueTokenForData(tst0, HashAlgorithmName.SHA256, now.AddMinutes(-20));

            var er = new EvidenceRecord(
                [new ArchiveTimeStampChain([new ArchiveTimeStamp(tst0, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)])
                .AppendTimestampRenewal(tst1);

            var (rootHash, tree) = er.PrepareHashTreeRenewal(data, HashAlgorithmName.SHA512);
            byte[] tst2 = tsa.IssueTokenForHash(rootHash, HashAlgorithmName.SHA512, now.AddMinutes(-10));
            er = er.AppendHashTreeRenewal(tst2, HashAlgorithmName.SHA512, tree);

            // Replace ATS 1 in chain 0 with another valid token (issued 1 min later):
            // Chain 0 alone would still be valid, but h_seq = H_new(DER(prevSequence)) in chain 1 MUST fail!
            byte[] altTst1 = tsa.IssueTokenForData(tst0, HashAlgorithmName.SHA256, now.AddMinutes(-19));
            var tamperedChain0 = new ArchiveTimeStampChain([
                er.Chains[0].ArchiveTimeStamps[0],
                new ArchiveTimeStamp(altTst1, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)),
            ]);
            var tamperedEr = new EvidenceRecord(
                [tamperedChain0, er.Chains[1]],
                er.DigestAlgorithmOids);

            bool ok = tamperedEr.Verify(data, out var details);
            Assert.Multiple(() =>
            {
                Assert.That(ok, Is.False);
                Assert.That(details[^1].ChainIndex, Is.EqualTo(1));
                Assert.That(details[^1].Valid, Is.False);
            });
        }

        [Test]
        public void Rfc4998_Verify_Rejects_NonMonotonic_And_PostExpiry_Renewals()
        {
            var now = DateTimeOffset.UtcNow;
            byte[] data = "monotonic-test"u8.ToArray();

            // 1) Non-monotonic timestamp (ts1 < ts0)
            using (var tsa = MockTsa.Create("CN=Mock TSA Mono", now.AddDays(-10), now.AddDays(30)))
            {
                byte[] tst0 = tsa.IssueTokenForData(data, HashAlgorithmName.SHA256, now.AddMinutes(-10));
                byte[] tst1 = tsa.IssueTokenForData(tst0, HashAlgorithmName.SHA256, now.AddMinutes(-20)); // older!

                var er = new EvidenceRecord(
                    [new ArchiveTimeStampChain([new ArchiveTimeStamp(tst0, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))])],
                    [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)])
                    .AppendTimestampRenewal(tst1);

                bool ok = er.Verify(data, out var details);
                Assert.That(ok, Is.False);
                Assert.That(details[^1].Warnings.Any(w => w.Contains("precedes previous")), Is.True);
            }

            // 2) Renewal after previous TSA certificate expired
            using (var expiredTsa = MockTsa.Create("CN=Expired TSA", now.AddDays(-30), now.AddDays(-1)))
            using (var freshTsa   = MockTsa.Create("CN=Fresh TSA",   now.AddDays(-5),  now.AddDays(30)))
            {
                // Initial timestamp was issued within expiredTsa's validity period
                byte[] tst0 = expiredTsa.IssueTokenForData(data, HashAlgorithmName.SHA256, now.AddDays(-10));
                // Renewal occurs AFTER expiredTsa expired (now > now.AddDays(-1))
                byte[] tst1 = freshTsa.IssueTokenForData(tst0, HashAlgorithmName.SHA256, now);

                var er = new EvidenceRecord(
                    [new ArchiveTimeStampChain([new ArchiveTimeStamp(tst0, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))])],
                    [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)])
                    .AppendTimestampRenewal(tst1);

                bool ok = er.Verify(data, out var details);
                Assert.That(ok, Is.False);
                Assert.That(details[^1].Warnings.Any(w => w.Contains("after expiration")), Is.True);
            }
        }

        [Test]
        public void Rfc4998_Decode_Handles_Deduplicated_DigestAlgorithms_And_Omitted_AtsDigestAlgorithm()
        {
            var now = DateTimeOffset.UtcNow;
            using var tsa = MockTsa.Create("CN=Mock TSA Dedup", now.AddDays(-10), now.AddDays(30));

            byte[] data = "external-er-compat"u8.ToArray();
            byte[] tst0 = tsa.IssueTokenForData(data, HashAlgorithmName.SHA256, now.AddMinutes(-20));

            // Chain 0 WITHOUT [0] digestAlgorithm (common in external RFC 4998 producers)
            var er0 = new EvidenceRecord(
                [new ArchiveTimeStampChain([new ArchiveTimeStamp(tst0, DigestAlgorithmOid: null)])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]);

            // Hash-tree renewal also using SHA-256 -> top-level digestAlgorithms has only 1 deduplicated entry
            // even though 2 chains exist
            var (rootHash, tree) = er0.PrepareHashTreeRenewal(data, HashAlgorithmName.SHA256);
            byte[] tst1 = tsa.IssueTokenForHash(rootHash, HashAlgorithmName.SHA256, now.AddMinutes(-10));
            var er1 = er0.AppendHashTreeRenewal(tst1, HashAlgorithmName.SHA256, tree);

            byte[] der = er1.Encode();

            // Verify top-level digestAlgorithms is deduplicated (Count == 1 for 2 chains)
            var topSeq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(der));
            Assert.That(Asn1Sequence.GetInstance(topSeq[1]).Count, Is.EqualTo(1));

            // Decode + Verify must still succeed losslessly
            var decoded = EvidenceRecord.Decode(der);
            Assert.That(decoded.Chains.Count, Is.EqualTo(2));
            Assert.That(decoded.Chains[0].ArchiveTimeStamps[0].DigestAlgorithmOid, Is.Null);
            Assert.That(decoded.Verify(data, out var details), Is.True, string.Join("; ", details.SelectMany(d => d.Warnings)));
        }

        [Test]
        public void EvidenceRecord_Decode_Rejects_Trailing_Bytes_And_Mixed_Algorithm_Chain()
        {
            var t1 = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 1, 2 }, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256));
            var er = new EvidenceRecord(
                [new ArchiveTimeStampChain([t1])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]);

            byte[] derWithTrailing = er.Encode().Concat(new byte[] { 0x05, 0x00 }).ToArray();
            Assert.Throws<InvalidDataException>(() => EvidenceRecord.Decode(derWithTrailing));

            // Constructor rejects mixed digest algorithms in the same chain
            var t2Bad = new ArchiveTimeStamp(new byte[] { 0x04, 0x02, 3, 4 }, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512));
            Assert.Throws<ArgumentException>(() => new EvidenceRecord(
                [new ArchiveTimeStampChain([t1, t2Bad])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]));

            // Decode rejects mixed digest algorithms in the same chain
            var mixedAts1 = new DerSequence(
                new DerTaggedObject(false, 0, new AlgorithmIdentifier(EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))),
                new DerOctetString(new byte[] { 1, 2 }));
            var mixedAts2 = new DerSequence(
                new DerTaggedObject(false, 0, new AlgorithmIdentifier(EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA512))),
                new DerOctetString(new byte[] { 3, 4 }));
            var mixedErAsn = new DerSequence(
                DerInteger.ValueOf(1),
                new DerSequence(new AlgorithmIdentifier(EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256))),
                new DerSequence((Asn1Encodable)new DerSequence(mixedAts1, mixedAts2)));
            Assert.Throws<InvalidDataException>(() => EvidenceRecord.Decode(mixedErAsn.GetEncoded()));
        }

        [Test]
        public void Rfc4998_SingleElement_PartialHashtree0_Passes_HData_Through_Without_DoubleHashing()
        {
            var now = DateTimeOffset.UtcNow;
            using var tsa = MockTsa.Create("CN=Mock TSA SingleElem", now.AddDays(-10), now.AddDays(30));

            byte[] data  = "single-element-level0"u8.ToArray();
            byte[] hData = SHA256.HashData(data);

            // Per RFC 4998 §4.2, a 1-element PartialHashtree[0] containing only hData MUST NOT be re-hashed;
            // the timestamp is directly over hData!
            byte[] tst = tsa.IssueTokenForHash(hData, HashAlgorithmName.SHA256, now.AddMinutes(-5));

            IReadOnlyList<IReadOnlyList<byte[]>> singleElemTree = [[hData]];
            var ats = new ArchiveTimeStamp(tst, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256), singleElemTree);
            var er  = new EvidenceRecord([new ArchiveTimeStampChain([ats])], [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]);

            var rt = EvidenceRecord.Decode(er.Encode());
            bool ok = rt.Verify(data, out var details);
            Assert.That(ok, Is.True, string.Join("; ", details.SelectMany(d => d.Warnings)));
        }

        [Test]
        public void EvidenceRecord_Decode_Malformed_Der_Fuzzing_Only_Throws_InvalidDataException()
        {
            var t1 = new ArchiveTimeStamp(new byte[] { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF }, EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256));
            var validDer = new EvidenceRecord(
                [new ArchiveTimeStampChain([t1])],
                [EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256)]).Encode();

            // 1) All truncated prefixes
            for (int len = 0; len < validDer.Length; len++)
            {
                byte[] slice = validDer[..len];
                Assert.Throws<InvalidDataException>(() => EvidenceRecord.Decode(slice), $"truncation len={len}");
            }

            // 2) Deeply nested SEQUENCE (> 64 levels) must throw InvalidDataException, never StackOverflowException
            byte[] deep = new byte[160];
            for (int i = 0; i < 80; i++)
            {
                deep[i * 2]     = 0x30;
                deep[i * 2 + 1] = (byte)((79 - i) * 2);
            }
            Assert.Throws<InvalidDataException>(() => EvidenceRecord.Decode(deep));

            // 3) Seeded randomized mutations and random garbage
            var rng = new Random(133742);
            for (int iter = 0; iter < 500; iter++)
            {
                byte[] candidate;
                if (iter % 2 == 0)
                {
                    candidate = (byte[])validDer.Clone();
                    int flips = rng.Next(1, 5);
                    for (int f = 0; f < flips; f++)
                        candidate[rng.Next(candidate.Length)] ^= (byte)rng.Next(1, 256);
                }
                else
                {
                    candidate = new byte[rng.Next(0, 128)];
                    rng.NextBytes(candidate);
                }

                try
                {
                    _ = EvidenceRecord.Decode(candidate);
                }
                catch (InvalidDataException)
                {
                    // Expected for malformed inputs
                }
                catch (Exception ex)
                {
                    Assert.Fail($"Unexpected exception type {ex.GetType().FullName} on fuzz iter {iter}: {ex.Message}");
                }
            }
        }

        // ---- In-process mock RFC 3161 TSA for offline tests ----

        private sealed class MockTsa : IDisposable
        {
            private readonly ECDsa            _key;
            public           X509Certificate2 Certificate { get; }
            private          long             _serial = 1;

            private MockTsa(ECDsa key, X509Certificate2 cert)
            {
                _key        = key;
                Certificate = cert;
            }

            public static MockTsa Create(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
            {
                var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                // RFC 3161 §2.3: id-kp-timeStamping (1.3.6.1.5.5.7.3.8) must be critical
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.8") }, critical: true));
                var cert = req.CreateSelfSigned(notBefore, notAfter);
                return new MockTsa(key, cert);
            }

            public byte[] IssueTokenForData(byte[] data, HashAlgorithmName hashAlg, DateTimeOffset genTime)
                => IssueTokenForHash(Rfc3161TimestampClient.HashData(data, hashAlg), hashAlg, genTime);

            public byte[] IssueTokenForHash(byte[] hash, HashAlgorithmName hashAlg, DateTimeOffset genTime)
            {
                string hashOid = EvidenceRecord.OidForHashAlg(hashAlg).Id;

                // TSTInfo DER (RFC 3161 §2.4.2)
                var w = new AsnWriter(AsnEncodingRules.DER);
                using (w.PushSequence())
                {
                    w.WriteInteger(1); // version v1
                    w.WriteObjectIdentifier("1.2.3.4.5.6.7"); // test policy OID
                    using (w.PushSequence()) // MessageImprint
                    {
                        using (w.PushSequence()) // AlgorithmIdentifier
                            w.WriteObjectIdentifier(hashOid);
                        w.WriteOctetString(hash);
                    }
                    w.WriteInteger(Interlocked.Increment(ref _serial));
                    w.WriteGeneralizedTime(genTime.ToUniversalTime(), omitFractionalSeconds: true);
                }
                byte[] tstInfoDer = w.Encode();

                // ESS SigningCertificateV2 attribute (RFC 5035)
                byte[] certSha256 = SHA256.HashData(Certificate.RawData);
                var ess = new AsnWriter(AsnEncodingRules.DER);
                using (ess.PushSequence()) // SigningCertificateV2
                using (ess.PushSequence()) // certs SEQUENCE OF ESSCertIDv2
                using (ess.PushSequence()) // ESSCertIDv2 (default SHA-256)
                    ess.WriteOctetString(certSha256);

                var contentInfo = new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), tstInfoDer);
                var signedCms   = new SignedCms(contentInfo, detached: false);
                var signer      = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, Certificate)
                {
                    DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"), // SHA-256
                    IncludeOption   = X509IncludeOption.EndCertOnly,
                };
                signer.SignedAttributes.Add(new AsnEncodedData(
                    new Oid("1.2.840.113549.1.9.16.2.47"), ess.Encode()));

                signedCms.ComputeSignature(signer);
                return signedCms.Encode();
            }

            public void Dispose()
            {
                Certificate.Dispose();
                _key.Dispose();
            }
        }
    }

}
