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
