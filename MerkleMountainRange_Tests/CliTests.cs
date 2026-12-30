using System.Text.Json;
using NUnit.Framework;
using Vanaheimr.Mmr.Cli;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class CliTests
    {
        private string _dir = string.Empty;

        [SetUp]
        public void SetUp()
        {
            _dir = Path.Combine(Path.GetTempPath(), $"vmmr-clitest-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_dir);
        }

        [TearDown]
        public void TearDown()
        {
            CliLogger.Shutdown();
            if (Directory.Exists(_dir)) Directory.Delete(_dir, true);
        }

        [Test]
        public void ExtractCommand_Handles_Leading_And_Trailing_Global_Flags()
        {
            var (cmd1, args1) = Program.ExtractCommand(["--json", "--quiet", "verify", "/tmp/log", "--snapshot", "s.bin"]);
            Assert.Multiple(() =>
            {
                Assert.That(cmd1, Is.EqualTo("verify"));
                Assert.That(args1, Is.EqualTo(new[] { "--json", "--quiet", "/tmp/log", "--snapshot", "s.bin" }));
            });

            var (cmd2, args2) = Program.ExtractCommand(["info", "/tmp/log", "--json"]);
            Assert.Multiple(() =>
            {
                Assert.That(cmd2, Is.EqualTo("info"));
                Assert.That(args2, Is.EqualTo(new[] { "/tmp/log", "--json" }));
            });

            var (cmd3, args3) = Program.ExtractCommand(["--json", "--verbose"]);
            Assert.Multiple(() =>
            {
                Assert.That(cmd3, Is.Null);
                Assert.That(args3, Is.Empty);
            });
        }

        [Test]
        public void CliArgs_Positional_Does_Not_Swallow_Argument_After_Boolean_Flag()
        {
            Assert.Multiple(() =>
            {
                Assert.That(CliArgs.Positional(["--json", "/var/log/cp42"], 0), Is.EqualTo("/var/log/cp42"));
                Assert.That(CliArgs.Positional(["--quiet", "--verbose", "/var/log/cp42"], 0), Is.EqualTo("/var/log/cp42"));
                Assert.That(CliArgs.Positional(["--snapshot", "snap.bin", "--check-revocation", "/var/log/cp42"], 0),
                    Is.EqualTo("/var/log/cp42"));
                Assert.That(CliArgs.Positional(["--standard-attrs", "/var/log/cp42", "--out", "snap.bin"], 0),
                    Is.EqualTo("/var/log/cp42"));
            });
        }

        [TestCase("ecdsa-p384")]
        [TestCase("ml-dsa-65")]
        [TestCase("hybrid-ed25519-ml-dsa-65")]
        [TestCase("hybrid-ecdsa-p256-ml-dsa-44")]
        public async Task EndToEnd_Keygen_Sign_Verify_And_Tamper_Detection(string algorithm)
        {
            string logDir   = Path.Combine(_dir, "log");
            string privPath = Path.Combine(_dir, "key.pem");
            string pubPath  = Path.Combine(_dir, "key.pub.pem");
            string snapPath = Path.Combine(_dir, "snap.bin");

            using (var log = SecureLog.Open(logDir))
            {
                for (int i = 0; i < 10; i++)
                    log.Append($"cli-event-{i}");
            }

            // 1) Keygen
            int keygenRc = await Program.Main(["keygen", "--algorithm", algorithm, "--out", privPath, "--pub", pubPath]);
            Assert.That(keygenRc, Is.EqualTo(0));
            Assert.That(File.Exists(privPath), Is.True);
            Assert.That(File.Exists(pubPath), Is.True);

            // 2) Sign (works for ML-DSA-65 without --public-key via automatic key derivation)
            int signRc = await Program.Main([
                "sign", logDir,
                "--algorithm", algorithm,
                "--key", privPath,
                "--standard-attrs",
                "--operator", "tester@vanaheimr",
                "--attr", "env=unit-test",
                "--out", snapPath,
            ]);
            Assert.That(signRc, Is.EqualTo(0));

            // 3) Verify with leading --json flag
            string verifyJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(verifyJson))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.True);
                    Assert.That(doc.RootElement.GetProperty("EntriesChecked").GetInt64(), Is.EqualTo(10));
                    Assert.That(doc.RootElement.GetProperty("SnapshotCheck").GetProperty("LocalSignatureValid").GetBoolean(), Is.True);
                });
            }

            // 4) Verify-Snapshot with --json before the file path
            string snapJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-snapshot", "--json", snapPath, "--public-key", pubPath]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(snapJson))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.True);
                    Assert.That(doc.RootElement.GetProperty("Attributes").GetProperty("env").GetString(), Is.EqualTo("unit-test"));
                });
            }

            // 5) Tampering in log.dat -> verify must return exit code 1
            string logFile = Path.Combine(logDir, "log.dat");
            byte[] raw = File.ReadAllBytes(logFile);
            raw[^1] ^= 0xFF;
            File.WriteAllBytes(logFile, raw);

            int tamperRc = await Program.Main(["--json", "verify", logDir, "--snapshot", snapPath, "--public-key", pubPath]);
            Assert.That(tamperRc, Is.EqualTo(1));
        }

        [Test]
        public async Task Unknown_Command_And_Missing_File_Return_NonZero_Exit_Codes()
        {
            int unknownRc = await Program.Main(["does-not-exist"]);
            Assert.That(unknownRc, Is.EqualTo(2));

            int missingRc = await Program.Main([
                "verify-snapshot", Path.Combine(_dir, "missing.bin"),
                "--public-key", Path.Combine(_dir, "missing.pub.pem"),
            ]);
            Assert.That(missingRc, Is.EqualTo(1));

            int badBackendRc = await Program.Main([
                "keygen", "--algorithm", "ml-dsa-65",
                "--pqc-backend", "invalid-backend",
                "--out", Path.Combine(_dir, "x.pem"),
            ]);
            Assert.That(badBackendRc, Is.EqualTo(2));
        }

        [Test]
        public async Task Cli_PqcBackend_BouncyCastle_And_Auto_Interoperate()
        {
            string logDir   = Path.Combine(_dir, "pqc-cli-log");
            string privPath = Path.Combine(_dir, "mldsa.pem");
            string pubPath  = Path.Combine(_dir, "mldsa.pub.pem");
            string snapPath = Path.Combine(_dir, "mldsa.snap");

            using (var log = SecureLog.Open(logDir))
                log.Append("pqc-cli-entry");

            Assert.That(await Program.Main([
                "keygen", "--algorithm", "ml-dsa-65", "--pqc-backend", "bouncycastle",
                "--out", privPath, "--pub", pubPath,
            ]), Is.EqualTo(0));

            Assert.That(await Program.Main([
                "sign", logDir, "--algorithm", "ml-dsa-65", "--pqc-backend", "auto",
                "--key", privPath, "--out", snapPath,
            ]), Is.EqualTo(0));

            Assert.That(await Program.Main([
                "--json", "verify-snapshot", snapPath, "--public-key", pubPath, "--pqc-backend", "bouncycastle",
            ]), Is.EqualTo(0));
        }

        [Test]
        public async Task Cli_Info_And_Verify_ReadOnly_Fail_On_Missing_Dir_Without_Creating_It()
        {
            string missingDir = Path.Combine(_dir, "missing-log-dir");

            Assert.That(await Program.Main(["info", missingDir]), Is.EqualTo(1));
            Assert.That(Directory.Exists(missingDir), Is.False);

            Assert.That(await Program.Main(["verify", missingDir]), Is.EqualTo(1));
            Assert.That(Directory.Exists(missingDir), Is.False);

            Assert.That(await Program.Main(["verify", missingDir, "--recover"]), Is.EqualTo(1));
            Assert.That(Directory.Exists(missingDir), Is.False);
        }

        [Test]
        public async Task Cli_Verify_ReadOnly_Vs_Recover_On_Truncated_Log()
        {
            string logDir = Path.Combine(_dir, "recover-log");
            using (var log = SecureLog.Open(logDir))
            {
                log.Append("entry-0");
                log.Append("entry-1-longer-payload");
            }

            // Truncate last entry mid-payload
            string logDat = Path.Combine(logDir, "log.dat");
            long truncatedLen = new FileInfo(logDat).Length - 5;
            using (var fs = new FileStream(logDat, FileMode.Open, FileAccess.ReadWrite))
                fs.SetLength(truncatedLen);

            // Read-only verify fails and MUST NOT mutate log.dat
            Assert.That(await Program.Main(["--json", "verify", logDir]), Is.EqualTo(1));
            Assert.That(new FileInfo(logDat).Length, Is.EqualTo(truncatedLen));

            // verify --recover truncates uncommitted entry and verifies cleanly
            string jsonOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "verify", logDir, "--recover"]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using var doc = JsonDocument.Parse(jsonOut);
            Assert.Multiple(() =>
            {
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.True);
                Assert.That(doc.RootElement.GetProperty("EntriesChecked").GetInt64(), Is.EqualTo(1));
            });
        }

        [Test]
        public async Task Cli_Append_And_Idempotent_Replay_With_Json()
        {
            string logDir = Path.Combine(_dir, "append-log");

            string out1 = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["append", logDir, "--data", "hello-utf8-äöü", "--producer", "cp-1", "--seq", "42", "--json"]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(out1))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(doc.RootElement.GetProperty("Command").GetString(), Is.EqualTo("append"));
                    Assert.That(doc.RootElement.GetProperty("LeafIndex").GetInt64(), Is.EqualTo(0));
                    Assert.That(doc.RootElement.GetProperty("LeafPosition").GetInt64(), Is.EqualTo(1));
                    Assert.That(doc.RootElement.GetProperty("MmrSize").GetInt64(), Is.EqualTo(1));
                    Assert.That(doc.RootElement.GetProperty("LeafCount").GetInt64(), Is.EqualTo(1));
                    Assert.That(doc.RootElement.GetProperty("Root").GetString()!.Length, Is.EqualTo(64));
                });
            }

            // Replay same producer + seq -> LeafIndex stays 0, LeafCount stays 1
            string out2 = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "append", logDir, "--data", "retry", "--producer", "cp-1", "--seq", "42"]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(out2))
            {
                Assert.That(doc.RootElement.GetProperty("LeafIndex").GetInt64(), Is.EqualTo(0));
                Assert.That(doc.RootElement.GetProperty("LeafCount").GetInt64(), Is.EqualTo(1));
            }
        }

        [Test]
        public async Task Cli_VerifyChain_Valid_And_Broken_And_Missing()
        {
            string rotDir = Path.Combine(_dir, "rot-chain");
            using (var rlog = RotatingSecureLog.Open(rotDir, new RotationPolicy(MaxEntriesPerSegment: 3)))
            {
                for (int i = 0; i < 8; i++)
                    rlog.Append($"item-{i}");
            }

            string okJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "verify-chain", rotDir]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(okJson))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(doc.RootElement.GetProperty("Command").GetString(), Is.EqualTo("verify-chain"));
                    Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.True);
                    Assert.That(doc.RootElement.GetProperty("SegmentCount").GetInt32(), Is.GreaterThanOrEqualTo(3));
                });
            }

            // Delete middle segment -> verify-chain must return 1 and Verified=false
            Directory.Delete(Path.Combine(rotDir, "seg-000001"), recursive: true);
            string failJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-chain", rotDir, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(failJson))
            {
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);
            }

            // Missing directory returns 1
            Assert.That(await Program.Main(["verify-chain", Path.Combine(_dir, "no-such-chain")]), Is.EqualTo(1));
        }

        [Test]
        public async Task Cli_Global_Json_Flag_Before_Ers_Verify_Works()
        {
            // Build a minimal snapshot + mock ERS file; --json before `ers verify` must dispatch properly
            // (even though mock token fails verification with exit code 1, it must emit valid JSON, not exit code 2!).
            string snapPath = Path.Combine(_dir, "snap.bin");
            string erPath   = Path.Combine(_dir, "er.der");

            using (var signer = EcdsaLocalSigner.Generate(SignatureAlgorithm.EcdsaP256Sha256))
            {
                var snap = new Snapshot(1, 1, new byte[32]);
                var signed = await new SnapshotSigner(signer).SignAsync(snap, "ers-cli-test");
                signed.WriteToFile(snapPath);
            }

            var fakeEr = new Vanaheimr.Mmr.Signing.Ers.EvidenceRecord(
                [new Vanaheimr.Mmr.Signing.Ers.ArchiveTimeStampChain([
                    new Vanaheimr.Mmr.Signing.Ers.ArchiveTimeStamp(new byte[] { 0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF })])],
                [Vanaheimr.Mmr.Signing.Ers.EvidenceRecord.OidForHashAlg(System.Security.Cryptography.HashAlgorithmName.SHA256)]);
            fakeEr.WriteToFile(erPath);

            string jsonOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "ers", "verify", erPath, "--data", snapPath]);
                Assert.That(rc, Is.EqualTo(1), "Should reach ers verify and return 1 (invalid mock TST), not 2 (unknown subcommand)");
            });
            using var doc = JsonDocument.Parse(jsonOut);
            Assert.Multiple(() =>
            {
                Assert.That(doc.RootElement.GetProperty("Command").GetString(), Is.EqualTo("ers verify"));
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);
            });
        }

        [Test]
        public async Task Cli_CheckVectors_Verifies_Synthetic_And_Hybrid_Vectors()
        {
            using var hybSigner = HybridLocalSigner.Generate(SignatureAlgorithm.HybridEd25519MlDsa44, PqcBackend.BouncyCastle);
            byte[] msg = "hybrid-vector-msg"u8.ToArray();
            byte[] pre = HybridLocalSigner.BuildPreImage(hybSigner.AlgorithmOid, msg);
            byte[] sig = hybSigner.Sign(msg);

            var hasher = new Sha256MmrHasher();
            var vectorDoc = new
            {
                positionMath = new
                {
                    heights = new[] { new { position = 1, height = 0 }, new { position = 3, height = 1 } },
                    leafCountToSize = new[] { new { leafCount = 3, mmrSize = 4, peaks = new[] { 3, 4 } } },
                    validSizes = new[] { new { size = 4, isValid = true, largestValidAtOrBelow = 4 }, new { size = 5, isValid = false, largestValidAtOrBelow = 4 } },
                },
                hashVectors = new
                {
                    leafPos1Hello = Convert.ToHexString(hasher.HashLeaf(1, "hello"u8)),
                    rootEmpty     = Convert.ToHexString(hasher.HashRoot(0, ReadOnlySpan<byte>.Empty)),
                },
                hybridVector = new
                {
                    algorithm     = "hybrid-ed25519-ml-dsa-44",
                    oid           = hybSigner.AlgorithmOid,
                    message       = "hybrid-vector-msg",
                    preImageHex   = Convert.ToHexString(pre),
                    publicKeyPem  = hybSigner.ExportPublicKeyPem(),
                    privateKeyPem = hybSigner.ExportPrivateKeyPem(),
                    signatureHex  = Convert.ToHexString(sig),
                },
            };

            string vecPath = Path.Combine(_dir, "vectors.json");
            File.WriteAllText(vecPath, JsonSerializer.Serialize(vectorDoc));

            string jsonOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "check-vectors", vecPath]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using var doc = JsonDocument.Parse(jsonOut);
            Assert.Multiple(() =>
            {
                Assert.That(doc.RootElement.GetProperty("Command").GetString(), Is.EqualTo("check-vectors"));
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.True);
                Assert.That(doc.RootElement.GetProperty("ChecksRun").GetInt32(), Is.GreaterThanOrEqualTo(10));
                Assert.That(doc.RootElement.GetProperty("Failures").GetArrayLength(), Is.EqualTo(0));
            });
        }

        [Test]
        public async Task Cli_Prove_And_VerifyProof_Inclusion_Current_Historical_WrongRoot_And_Tampered()
        {
            string logDir    = Path.Combine(_dir, "prove-inc-log");
            string proofFile = Path.Combine(_dir, "inc-proof.json");
            string histFile  = Path.Combine(_dir, "inc-hist-proof.json");

            byte[] rootAtSize4;
            byte[] finalRoot;
            using (var log = SecureLog.Open(logDir))
            {
                for (int i = 0; i < 3; i++)
                    log.Append($"entry-{i}");
                rootAtSize4 = log.ComputeRoot();
                Assert.That(log.MmrSize, Is.EqualTo(4));

                for (int i = 3; i < 10; i++)
                    log.Append($"entry-{i}");
                finalRoot = log.ComputeRoot();
            }

            string rootAtSize4Hex = Convert.ToHexString(rootAtSize4);
            string finalRootHex   = Convert.ToHexString(finalRoot);

            // 1) Current inclusion proof written to --out file
            Assert.That(await Program.Main(["prove", logDir, "--leaf", "3", "--out", proofFile]), Is.EqualTo(0));
            Assert.That(File.Exists(proofFile), Is.True);

            using (var proofDoc = JsonDocument.Parse(File.ReadAllText(proofFile)))
            {
                var r = proofDoc.RootElement;
                Assert.Multiple(() =>
                {
                    Assert.That(r.GetProperty("Format").GetString(), Is.EqualTo("VHRPRF01"));
                    Assert.That(r.GetProperty("Type").GetString(), Is.EqualTo("inclusion"));
                    Assert.That(r.GetProperty("LeafIndex").GetInt64(), Is.EqualTo(3));
                    Assert.That(r.GetProperty("LeafPosition").GetInt64(), Is.EqualTo(5));
                    Assert.That(r.GetProperty("Root").GetString(), Is.EqualTo(finalRootHex));
                    Assert.That(r.GetProperty("Path").GetArrayLength(), Is.GreaterThan(0));
                    Assert.That(r.GetProperty("Peaks").GetArrayLength(), Is.GreaterThan(0));
                });
            }

            // Verify offline with embedded root
            string verJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["--json", "verify-proof", proofFile]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(verJson))
            {
                var r = doc.RootElement;
                Assert.Multiple(() =>
                {
                    Assert.That(r.GetProperty("Command").GetString(), Is.EqualTo("verify-proof"));
                    Assert.That(r.GetProperty("Type").GetString(), Is.EqualTo("inclusion"));
                    Assert.That(r.GetProperty("Verified").GetBoolean(), Is.True);
                    Assert.That(r.GetProperty("LeafIndex").GetInt64(), Is.EqualTo(3));
                    Assert.That(r.GetProperty("LeafPosition").GetInt64(), Is.EqualTo(5));
                    Assert.That(r.GetProperty("ExpectedRoot").GetString(), Is.EqualTo(finalRootHex));
                });
            }

            // Wrong --root override -> exit 1, Verified=false
            string wrongRootJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", proofFile, "--root", rootAtSize4Hex, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(wrongRootJson))
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);

            // 2) Historical inclusion proof (--at-size 4) printed to stdout
            string histProofJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["prove", logDir, "--leaf", "1", "--at-size", "4"]);
                Assert.That(rc, Is.EqualTo(0));
            });
            File.WriteAllText(histFile, histProofJson);

            using (var doc = JsonDocument.Parse(histProofJson))
            {
                Assert.Multiple(() =>
                {
                    Assert.That(doc.RootElement.GetProperty("MmrSize").GetInt64(), Is.EqualTo(4));
                    Assert.That(doc.RootElement.GetProperty("Root").GetString(), Is.EqualTo(rootAtSize4Hex));
                });
            }
            Assert.That(await Program.Main(["verify-proof", histFile, "--root", rootAtSize4Hex, "--json"]), Is.EqualTo(0));

            // 3) Tampered LeafHash -> exit 1, Verified=false
            string tamperedLeafFile = Path.Combine(_dir, "inc-tampered-leaf.json");
            using (var doc = JsonDocument.Parse(File.ReadAllText(proofFile)))
            {
                string origLeaf = doc.RootElement.GetProperty("LeafHash").GetString()!;
                string badLeaf  = (origLeaf[0] == '0' ? "F" : "0") + origLeaf[1..];
                File.WriteAllText(tamperedLeafFile, File.ReadAllText(proofFile).Replace(origLeaf, badLeaf));
            }
            string tamperedLeafOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", tamperedLeafFile, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(tamperedLeafOut))
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);

            // 4) Tampered Path -> exit 1, Verified=false
            string tamperedPathFile = Path.Combine(_dir, "inc-tampered-path.json");
            using (var doc = JsonDocument.Parse(File.ReadAllText(proofFile)))
            {
                string origSib = doc.RootElement.GetProperty("Path")[0].GetString()!;
                string badSib  = (origSib[0] == '0' ? "F" : "0") + origSib[1..];
                File.WriteAllText(tamperedPathFile, File.ReadAllText(proofFile).Replace(origSib, badSib));
            }
            string tamperedPathOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", tamperedPathFile, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(tamperedPathOut))
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);

            // 5) Bad Format -> exit 1, Usage error -> exit 2
            string badFmtFile = Path.Combine(_dir, "bad-fmt.json");
            File.WriteAllText(badFmtFile, File.ReadAllText(proofFile).Replace("VHRPRF01", "WRONG001"));
            Assert.That(await Program.Main(["verify-proof", badFmtFile]), Is.EqualTo(1));
            Assert.That(await Program.Main(["verify-proof"]), Is.EqualTo(2));
            Assert.That(await Program.Main(["prove", logDir]), Is.EqualTo(2));
        }

        [Test]
        public async Task Cli_Prove_And_VerifyProof_Consistency_Valid_WrongRoots_And_Tampered()
        {
            string logDir     = Path.Combine(_dir, "prove-cons-log");
            string proofFile  = Path.Combine(_dir, "cons-proof.json");
            string rangedFile = Path.Combine(_dir, "cons-ranged.json");

            byte[] rootSize4;
            byte[] rootSize11;
            byte[] rootFinal;
            using (var log = SecureLog.Open(logDir))
            {
                for (int i = 0; i < 3; i++) log.Append($"c-{i}");
                rootSize4 = log.ComputeRoot();
                Assert.That(log.MmrSize, Is.EqualTo(4));

                for (int i = 3; i < 7; i++) log.Append($"c-{i}");
                rootSize11 = log.ComputeRoot();
                Assert.That(log.MmrSize, Is.EqualTo(11));

                for (int i = 7; i < 12; i++) log.Append($"c-{i}");
                rootFinal = log.ComputeRoot();
            }

            string root4Hex     = Convert.ToHexString(rootSize4);
            string root11Hex    = Convert.ToHexString(rootSize11);
            string rootFinalHex = Convert.ToHexString(rootFinal);

            // 1) Consistency proof from 4 to current size
            Assert.That(await Program.Main([
                "prove", logDir, "--consistency", "--from-size", "4", "--out", proofFile,
            ]), Is.EqualTo(0));

            using (var doc = JsonDocument.Parse(File.ReadAllText(proofFile)))
            {
                var r = doc.RootElement;
                Assert.Multiple(() =>
                {
                    Assert.That(r.GetProperty("Format").GetString(), Is.EqualTo("VHRPRF01"));
                    Assert.That(r.GetProperty("Type").GetString(), Is.EqualTo("consistency"));
                    Assert.That(r.GetProperty("OldSize").GetInt64(), Is.EqualTo(4));
                    Assert.That(r.GetProperty("OldRoot").GetString(), Is.EqualTo(root4Hex));
                    Assert.That(r.GetProperty("NewRoot").GetString(), Is.EqualTo(rootFinalHex));
                    Assert.That(r.GetProperty("ClimbHashes").GetArrayLength(), Is.GreaterThan(0));
                });
            }

            string okJson = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", proofFile, "--json"]);
                Assert.That(rc, Is.EqualTo(0));
            });
            using (var doc = JsonDocument.Parse(okJson))
            {
                var r = doc.RootElement;
                Assert.Multiple(() =>
                {
                    Assert.That(r.GetProperty("Command").GetString(), Is.EqualTo("verify-proof"));
                    Assert.That(r.GetProperty("Type").GetString(), Is.EqualTo("consistency"));
                    Assert.That(r.GetProperty("Verified").GetBoolean(), Is.True);
                    Assert.That(r.GetProperty("OldSize").GetInt64(), Is.EqualTo(4));
                    Assert.That(r.GetProperty("OldRoot").GetString(), Is.EqualTo(root4Hex));
                    Assert.That(r.GetProperty("NewRoot").GetString(), Is.EqualTo(rootFinalHex));
                });
            }

            // 2) Consistency proof with explicit --to-size 11 and leading --consistency flag
            Assert.That(await Program.Main([
                "prove", "--consistency", logDir, "--from-size", "4", "--to-size", "11", "--out", rangedFile,
            ]), Is.EqualTo(0));
            Assert.That(await Program.Main([
                "verify-proof", rangedFile, "--old-root", root4Hex, "--new-root", root11Hex, "--json",
            ]), Is.EqualTo(0));

            // 3) Wrong --old-root -> exit 1, Verified=false
            string wrongOldOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", rangedFile, "--old-root", root11Hex, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(wrongOldOut))
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);

            // 4) Wrong --new-root (and --root fallback) -> exit 1, Verified=false
            Assert.That(await Program.Main(["verify-proof", rangedFile, "--new-root", rootFinalHex, "--json"]), Is.EqualTo(1));
            Assert.That(await Program.Main(["verify-proof", rangedFile, "--root", rootFinalHex, "--json"]), Is.EqualTo(1));

            // 5) Tampered ClimbHashes -> exit 1, Verified=false
            string tamperedClimbFile = Path.Combine(_dir, "cons-tampered-climb.json");
            using (var doc = JsonDocument.Parse(File.ReadAllText(proofFile)))
            {
                string origHash = doc.RootElement.GetProperty("ClimbHashes")[0].GetString()!;
                string badHash  = (origHash[0] == '0' ? "F" : "0") + origHash[1..];
                File.WriteAllText(tamperedClimbFile, File.ReadAllText(proofFile).Replace(origHash, badHash));
            }
            string tamperedClimbOut = await CaptureStdoutAsync(async () =>
            {
                int rc = await Program.Main(["verify-proof", tamperedClimbFile, "--json"]);
                Assert.That(rc, Is.EqualTo(1));
            });
            using (var doc = JsonDocument.Parse(tamperedClimbOut))
                Assert.That(doc.RootElement.GetProperty("Verified").GetBoolean(), Is.False);
        }

        private static async Task<string> CaptureStdoutAsync(Func<Task> action)
        {
            var original = Console.Out;
            using var sw = new StringWriter();
            Console.SetOut(sw);
            try
            {
                await action();
                return sw.ToString();
            }
            finally
            {
                Console.SetOut(original);
            }
        }
    }

}
