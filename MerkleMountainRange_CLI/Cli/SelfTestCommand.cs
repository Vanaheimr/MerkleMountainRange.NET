using System.Text;
using Vanaheimr.Mmr.Signing;
using Vanaheimr.Mmr.Signing.Ers;
using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Cli
{

    public static class SelfTestCommand
    {
        public static int Run(string[] args)
        {
            try
            {
                PositionMathSanity();
                BasicMmrTest();
                HistoricalRootTest();
                InclusionProofsTest();
                ConsistencyProofsTest();
                PersistenceRoundtrip();
                SecureLogDemo();
                AsyncSecureLogTest();
                ReplayProtectionTest();
                SnapshotSignerEcdsaTest();
                SnapshotSignerEd25519Test();
                SnapshotSignerMlDsa65Test();
                SnapshotAuditAttributesTest();
                ErsRoundtripOfflineTest();

                Console.WriteLine("\nAll tests passed.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"\nFAILED: {ex.Message}");
                Console.Error.WriteLine(ex.StackTrace);
                return 1;
            }
        }

        private static void PositionMathSanity()
        {
            Console.WriteLine("[1] Position math");
            int[] expected = { 0, 0, 1, 0, 0, 1, 2, 0, 0, 1, 0, 0, 1, 2, 3 };
            for (int i = 0; i < expected.Length; i++)
                Assert(MmrPosition.Height(i + 1) == expected[i], $"height({i + 1})");

            long[] sizes = { 0, 1, 3, 4, 7, 8, 10, 11, 15, 16, 18, 19, 22 };
            for (int leaves = 0; leaves < sizes.Length; leaves++)
                Assert(MmrPosition.LeafCountToSize(leaves) == sizes[leaves], $"LeafCountToSize({leaves})");

            var p11 = MmrPosition.Peaks(11);
            Assert(p11.Count == 3 && p11[0] == 7 && p11[1] == 10 && p11[2] == 11, "Peaks(11)");
            Console.WriteLine("    ok");
        }

        private static void BasicMmrTest()
        {
            Console.WriteLine("[2] Basic MMR (in-memory)");
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);
            for (int i = 0; i < 17; i++) mmr.Append(Encoding.UTF8.GetBytes($"event-{i}"));
            Assert(mmr.LeafCount == 17, "leaf count");
            Assert(mmr.Size == MmrPosition.LeafCountToSize(17), "size");
            Assert(mmr.ComputeRoot().Length == 32, "root size");
            Console.WriteLine("    ok");
        }

        private static void HistoricalRootTest()
        {
            Console.WriteLine("[3] Historical root");
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);
            var rootsAtSize = new Dictionary<long, byte[]>();
            for (int i = 0; i < 13; i++)
            {
                var r = mmr.Append(Encoding.UTF8.GetBytes($"line-{i}"));
                rootsAtSize[r.NewSize] = r.Root;
            }
            foreach (var (size, expected) in rootsAtSize)
                Assert(mmr.ComputeRoot(size).SequenceEqual(expected), $"root@{size}");
            Console.WriteLine("    ok");
        }

        private static void InclusionProofsTest()
        {
            Console.WriteLine("[4] Inclusion proofs");
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);
            AppendResult? last = null;
            for (int i = 0; i < 19; i++) last = mmr.Append(Encoding.UTF8.GetBytes($"item-{i}"));
            var root = last!.Value.Root;
            for (long li = 0; li < 19; li++)
            {
                var p = mmr.CreateInclusionProof(li);
                Assert(MerkleMountainRange.VerifyInclusionProof(hasher, p, root), $"proof[{li}]");
            }
            var p7 = mmr.CreateInclusionProof(7);
            var bad = new MmrInclusionProof(p7.LeafIndex, p7.LeafPosition, p7.MmrSize,
                Tamper(p7.LeafHash), p7.Path, p7.Peaks, p7.PeakIndex);
            Assert(!MerkleMountainRange.VerifyInclusionProof(hasher, bad, root), "tamper rejected");
            Console.WriteLine("    ok");
        }

        private static void ConsistencyProofsTest()
        {
            Console.WriteLine("[5] Consistency proofs");
            var hasher = new Sha256MmrHasher();
            using var store = new InMemoryMmrStore(hasher.HashSize);
            using var mmr = new MerkleMountainRange(store, hasher);
            var rootBySize = new Dictionary<long, byte[]>();
            for (int i = 0; i < 23; i++)
            {
                var r = mmr.Append(Encoding.UTF8.GetBytes($"c-{i}"));
                rootBySize[r.NewSize] = r.Root;
            }
            long[] cps = rootBySize.Keys.OrderBy(x => x).ToArray();
            for (int i = 0; i < cps.Length; i++)
                for (int j = i; j < cps.Length; j++)
                {
                    var proof = mmr.CreateConsistencyProof(cps[i], cps[j]);
                    Assert(MerkleMountainRange.VerifyConsistencyProof(hasher, proof,
                        rootBySize[cps[i]], rootBySize[cps[j]]),
                        $"consistency {cps[i]} -> {cps[j]}");
                }
            Console.WriteLine("    ok");
        }

        private static void PersistenceRoundtrip()
        {
            Console.WriteLine("[6] File persistence");
            string dir = TempDir("mmr");
            try
            {
                var hasher = new Sha256MmrHasher();
                byte[] root1;
                {
                    using var store = FileMmrStore.Open(Path.Combine(dir, "mmr.dat"), hasher.HashSize);
                    using var mmr = new MerkleMountainRange(store, hasher);
                    for (int i = 0; i < 11; i++) mmr.Append(Encoding.UTF8.GetBytes($"persist-{i}"));
                    root1 = mmr.ComputeRoot();
                }
                {
                    using var store = FileMmrStore.Open(Path.Combine(dir, "mmr.dat"), hasher.HashSize);
                    using var mmr = new MerkleMountainRange(store, hasher);
                    Assert(mmr.LeafCount == 11, "reopen leaf count");
                    Assert(mmr.ComputeRoot().SequenceEqual(root1), "reopen root");
                }
                string mmrFile = Path.Combine(dir, "mmr.dat");
                using (var fs = new FileStream(mmrFile, FileMode.Open, FileAccess.Write))
                {
                    fs.Position = fs.Length;
                    fs.WriteByte(0x42);
                }
                {
                    using var store = FileMmrStore.Open(mmrFile, hasher.HashSize);
                    using var mmr = new MerkleMountainRange(store, hasher);
                    Assert(mmr.LeafCount == 11, "post-crash leaf count");
                    Assert(mmr.ComputeRoot().SequenceEqual(root1), "post-crash root");
                }
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void SecureLogDemo()
        {
            Console.WriteLine("[7] SecureLog demo");
            string dir = TempDir("slog");
            try
            {
                byte[] expectedRoot;
                using (var log = SecureLog.Open(dir))
                {
                    for (int i = 0; i < 25; i++) log.Append($"audit-event-{i}");
                    expectedRoot = log.ComputeRoot();
                    Assert(log.EntryCount == 25, "entry count");
                    for (long i = 0; i < 25; i++) Assert(log.VerifyEntry(i), $"verify[{i}]");
                    Assert(log.FrameFormat.FormatId == DefaultFrameFormat.Id, "default frame format");
                }
                using (var log = SecureLog.Open(dir))
                {
                    Assert(log.EntryCount == 25, "reopen count");
                    Assert(log.ComputeRoot().SequenceEqual(expectedRoot), "reopen root");
                    var p = log.CreateInclusionProof(13);
                    Assert(MerkleMountainRange.VerifyInclusionProof(log.Hasher, p, expectedRoot), "proof");
                }
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void AsyncSecureLogTest()
        {
            Console.WriteLine("[8] AsyncSecureLog with FlushBarrier");
            string dir = TempDir("asynclog");
            try
            {
                const int total = 5_000;
                byte[] expectedRoot = SyncContext.Run(async () =>
                {
                    await using var log = AsyncSecureLog.Open(dir, channelCapacity: 1024, maxBatchSize: 128);
                    var tasks = new Task<AppendResult>[total];
                    for (int i = 0; i < total; i++)
                        tasks[i] = log.EnqueueAsync(Encoding.UTF8.GetBytes($"async-{i}")).AsTask();
                    await log.FlushAsync();              // <-- counter-based barrier
                    Assert(tasks.All(t => t.IsCompletedSuccessfully), "all completed after FlushAsync");
                    Assert(log.EntryCount == total, $"EntryCount {log.EntryCount}/{total}");
                    return tasks[^1].Result.Root;
                });
                using (var log = SecureLog.Open(dir))
                {
                    Assert(log.EntryCount == total, "post-reopen count");
                    Assert(log.ComputeRoot().SequenceEqual(expectedRoot), "post-reopen root");
                    var rng = new Random(42);
                    for (int i = 0; i < 50; i++)
                    {
                        long idx = rng.NextInt64(0, total);
                        Assert(log.VerifyEntry(idx), $"async sample[{idx}]");
                    }
                }
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void ReplayProtectionTest()
        {
            Console.WriteLine("[9] Replay protection (producers.idx)");
            string dir = TempDir("replay");
            try
            {
                using (var log = SecureLog.Open(dir))
                {
                    var opts = new AppendOptions(ProducerId: "cp42", ProducerSequence: 100);
                    var r1 = log.Append("first attempt"u8, opts);
                    Assert(r1.LeafIndex == 0, "first leaf");
                    var r2 = log.Append("retry of same"u8, opts);   // same (producer, seq) → idempotent
                    Assert(r2.LeafIndex == r1.LeafIndex, $"replay should reuse leaf {r1.LeafIndex}, got {r2.LeafIndex}");
                    Assert(log.EntryCount == 1, "still 1 entry");

                    var r3 = log.Append("second"u8, new AppendOptions("cp42", 101));
                    Assert(r3.LeafIndex == 1, "second producer-seq -> new leaf");
                    Assert(log.EntryCount == 2, "now 2 entries");

                    // Different producer, same seq -> new entry
                    var r4 = log.Append("from other CP"u8, new AppendOptions("cp99", 100));
                    Assert(r4.LeafIndex == 2, "different producer-id allowed");
                    Assert(log.EntryCount == 3, "3 entries");
                }
                // Reopen: replay-state survives
                using (var log = SecureLog.Open(dir))
                {
                    Assert(log.EntryCount == 3, "reopen count");
                    var r5 = log.Append("reopened replay"u8, new AppendOptions("cp42", 100));
                    Assert(r5.LeafIndex == 0, "reopen replay still works");
                    Assert(log.EntryCount == 3, "no new entry on replay across reopen");
                }
                Assert(File.Exists(Path.Combine(dir, "producers.idx")), "sidecar created");
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void SnapshotSignerEcdsaTest()
        {
            Console.WriteLine("[10] Snapshot signer (ECDSA, no TSA)");
            string dir = TempDir("signer-ecdsa");
            try
            {
                using var log = SecureLog.Open(dir);
                for (int i = 0; i < 100; i++) log.Append($"sealed-{i}");
                var snap = log.CurrentSnapshot();

                using var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
                var snapshotSigner = new SnapshotSigner(signer);
                var signed = SyncContext.Run(() => snapshotSigner.SignAsync(snap, "selftest@vanaheimr"));

                var bytes  = signed.Serialize();
                var parsed = SignedSnapshot.Parse(bytes);
                Assert(parsed.Record.Root.SequenceEqual(snap.Root), "serialized root");

                var v = SnapshotVerifier.Verify(parsed, signer.ToVerifier());
                Assert(v.LocalSignatureValid, "ECDSA verify");
                Assert(!v.Rfc3161TokenPresent, "no TSA");
                Assert(v.OverallValid, "OverallValid");

                var bad = parsed with { Record = parsed.Record with { Root = Tamper(parsed.Record.Root) } };
                Assert(!SnapshotVerifier.Verify(bad, signer.ToVerifier()).LocalSignatureValid, "tamper reject");
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void SnapshotSignerEd25519Test()
        {
            Console.WriteLine("[11] Snapshot signer (Ed25519)");
            string dir = TempDir("signer-ed25519");
            try
            {
                using var log = SecureLog.Open(dir);
                for (int i = 0; i < 50; i++) log.Append($"ed-{i}");
                var snap = log.CurrentSnapshot();

                var signer = BouncyCastleLocalSigner.Generate(SignatureAlgorithm.Ed25519);
                var snapshotSigner = new SnapshotSigner(signer);
                var signed = SyncContext.Run(() => snapshotSigner.SignAsync(snap, "ed-selftest"));

                var v = SnapshotVerifier.Verify(signed, signer.ToVerifier());
                Assert(v.LocalSignatureValid, "Ed25519 verify");

                var bad = signed with { LocalSignature = Tamper(signed.LocalSignature) };
                Assert(!SnapshotVerifier.Verify(bad, signer.ToVerifier()).LocalSignatureValid, "Ed25519 tamper reject");
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void SnapshotSignerMlDsa65Test()
        {
            Console.WriteLine("[12] Snapshot signer (ML-DSA-65, FIPS 204)");
            string dir = TempDir("signer-mldsa65");
            try
            {
                using var log = SecureLog.Open(dir);
                for (int i = 0; i < 30; i++) log.Append($"mldsa-{i}");
                var snap = log.CurrentSnapshot();

                var signer = BouncyCastleLocalSigner.Generate(SignatureAlgorithm.MlDsa65);
                var snapshotSigner = new SnapshotSigner(signer);
                var signed = SyncContext.Run(() => snapshotSigner.SignAsync(snap, "mldsa-selftest"));

                // Round-trip Serialize/Parse
                var bytes  = signed.Serialize();
                var parsed = SignedSnapshot.Parse(bytes);
                Assert(parsed.LocalSignatureAlgorithmOid == SignatureAlgorithmInfo.OidMlDsa65, "ML-DSA-65 OID");

                var v = SnapshotVerifier.Verify(parsed, signer.ToVerifier());
                Assert(v.LocalSignatureValid, "ML-DSA-65 verify");

                var bad = parsed with { LocalSignature = Tamper(parsed.LocalSignature) };
                Assert(!SnapshotVerifier.Verify(bad, signer.ToVerifier()).LocalSignatureValid, "ML-DSA-65 tamper reject");
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void SnapshotAuditAttributesTest()
        {
            Console.WriteLine("[13] Snapshot audit attributes (V2)");
            string dir = TempDir("attrs");
            try
            {
                using var log = SecureLog.Open(dir);
                log.Append("hello");
                var snap = log.CurrentSnapshot();
                using var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256);
                var sigsigner = new SnapshotSigner(signer);

                var attrs = new Dictionary<string,string>
                {
                    ["operator"]     = "alice@oca.example",
                    ["host"]         = "cp-test-42",
                    ["build_hash"]   = "abc123def",
                    ["tool_version"] = "selftest-1.0",
                };
                var signed = SyncContext.Run(() => sigsigner.SignAsync(snap, "selftest", attrs));

                var bytes  = signed.Serialize();
                var parsed = SignedSnapshot.Parse(bytes);
                Assert(parsed.Record.Attributes is { Count: 4 }, "attributes round-tripped");
                Assert(parsed.Record.Attributes!["operator"] == "alice@oca.example", "operator attr");

                var v = SnapshotVerifier.Verify(parsed, signer.ToVerifier());
                Assert(v.LocalSignatureValid, "V2 record verify");

                // Tamper with an attribute should break the signature
                var mutatedAttrs = new Dictionary<string,string>(parsed.Record.Attributes)
                {
                    ["operator"] = "mallory@evil.example",
                };
                var tamperedRecord = parsed.Record with { Attributes = mutatedAttrs };
                var tamperedSigned = parsed with { Record = tamperedRecord };
                Assert(!SnapshotVerifier.Verify(tamperedSigned, signer.ToVerifier()).LocalSignatureValid,
                    "attribute tamper rejected");
            }
            finally { CleanDir(dir); }
            Console.WriteLine("    ok");
        }

        private static void ErsRoundtripOfflineTest()
        {
            Console.WriteLine("[14] ERS encoding roundtrip");
            byte[] fakeTokenDer = new byte[] { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
            var ats   = new ArchiveTimeStamp(fakeTokenDer);
            var chain = new ArchiveTimeStampChain(new[] { ats });
            var er = new EvidenceRecord(
                chains:              new[] { chain },
                digestAlgorithmOids: new[] { EvidenceRecord.OidForHashAlg(HashAlgorithmName.SHA256) });
            byte[] der = er.Encode();
            var rt = EvidenceRecord.Decode(der);
            Assert(rt.Chains.Count == 1, "chain count");
            Assert(rt.Chains[0].ArchiveTimeStamps[0].TimeStampToken.SequenceEqual(fakeTokenDer), "token bytes");
            Console.WriteLine("    ok");
        }

        // ---- helpers ----

        private static string TempDir(string tag)
        {
            string dir = Path.Combine(Path.GetTempPath(), $"vmmr-{tag}-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            return dir;
        }
        private static void   CleanDir(string d)  { if (Directory.Exists(d)) Directory.Delete(d, true); }

        private static byte[] Tamper(byte[] data)
        {
            var c = (byte[])data.Clone();
            c[0] ^= 0xFF;
            return c;
        }

        private static void Assert(bool cond, string msg)
        {
            if (!cond) throw new InvalidOperationException("assertion failed: " + msg);
        }

        private static class SyncContext
        {
            public static T Run<T>(Func<Task<T>> fn) => Task.Run(fn).GetAwaiter().GetResult();
        }
    }

}
