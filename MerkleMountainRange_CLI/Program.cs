using System.Text.Json;
using Vanaheimr.Mmr.Cli;

namespace Vanaheimr.Mmr
{

    public static class Program
    {
        /// <summary>
        /// Entry point for the Vanaheimr.Mmr CLI.
        /// </summary>
        /// <param name="args">Command-line arguments.</param>
        public static async Task<int> Main(string[] args)
        {
            bool verbose = CliArgs.HasFlag(args, "--verbose");
            try
            {
                if (args.Length == 0)
                    return PrintUsage();

                var (cmd, subArgs) = ExtractCommand(args);
                if (cmd is null)
                    return PrintUsage();

                return await DispatchAsync(cmd, subArgs).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or NotSupportedException or PlatformNotSupportedException)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                if (verbose) Console.Error.WriteLine(ex.StackTrace);
                return 2;
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or InvalidDataException or JsonException)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                if (verbose) Console.Error.WriteLine(ex.StackTrace);
                return 1;
            }
            finally
            {
                CliLogger.Shutdown();
            }
        }

        /// <summary>
        /// Extracts the first subcommand token even when global flags
        /// (--json, --quiet, --verbose) precede it, preserving those flags for the subcommand.
        /// </summary>
        internal static (string? Command, string[] SubArgs) ExtractCommand(string[] args)
        {
            int cmdIdx = -1;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] is "--json" or "--quiet" or "--verbose")
                    continue;
                cmdIdx = i;
                break;
            }
            if (cmdIdx < 0) return (null, Array.Empty<string>());

            string cmd = args[cmdIdx];
            var rest = new string[args.Length - 1];
            if (cmdIdx > 0)
                Array.Copy(args, 0, rest, 0, cmdIdx);
            if (cmdIdx + 1 < args.Length)
                Array.Copy(args, cmdIdx + 1, rest, cmdIdx, args.Length - cmdIdx - 1);
            return (cmd, rest);
        }

        private static Task<int> DispatchAsync(string cmd, string[] subArgs) => cmd switch
        {
            "selftest"                 => Task.FromResult(SelfTestCommand.Run(subArgs)),
            "info"                     => Task.FromResult(InfoCommand.Run(subArgs)),
            "verify"                   => Task.FromResult(VerifyCommand.Run(subArgs)),
            "append"                   => Task.FromResult(AppendCommand.Run(subArgs)),
            "prove"                    => Task.FromResult(ProveCommand.Run(subArgs)),
            "verify-proof"             => Task.FromResult(VerifyProofCommand.Run(subArgs)),
            "verify-chain"             => Task.FromResult(VerifyChainCommand.Run(subArgs)),
            "check-vectors"            => Task.FromResult(CheckVectorsCommand.Run(subArgs)),
            "sign"                     => SignCommand.RunAsync(subArgs),
            "verify-snapshot"          => Task.FromResult(VerifySnapshotCommand.Run(subArgs)),
            "keygen"                   => Task.FromResult(KeygenCommand.Run(subArgs)),
            "ers"                      => ErsCommand.RunAsync(subArgs),
            "help" or "--help" or "-h" => Task.FromResult(PrintUsage()),
            _                          => Task.FromResult(Unknown(cmd)),
        };

        private static int PrintUsage()
        {
            Console.WriteLine("""
                Vanaheimr.Mmr — secure log tool

                Global flags (passed anywhere):
                  --json                   structured JSON output on stdout
                  --quiet                  warnings and errors only
                  --verbose                debug-level logging

                Subcommands:
                  selftest                 run all built-in self tests

                  info DIR [--json]        print MMR size, leaf count, current root (read-only)

                  verify DIR [--recover] [--snapshot FILE] [--public-key PEM]
                             [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
                             [--pqc-backend auto|native|bouncycastle]
                                           verify entire log (read-only by default; --recover runs
                                           3-file crash recovery before verifying)

                  append DIR --data UTF8 [--producer ID --seq INT64] [--json]
                                           append an entry to a SecureLog

                  prove DIR --leaf INDEX [--at-size SIZE] [--out FILE] [--json]
                  prove DIR --consistency --from-size OLD_SIZE [--to-size NEW_SIZE]
                            [--out FILE] [--json]
                                           generate an inclusion or consistency proof (read-only)

                  verify-proof PROOF.json [--root HEX] [--old-root HEX] [--new-root HEX]
                               [--json]
                                           verify an inclusion or consistency proof offline

                  verify-chain ROOT_DIR [--json]
                                           verify a RotatingSecureLog segment chain (read-only)

                  check-vectors FILE [--json]
                                           verify frozen golden test vectors (golden-vectors.json)

                  sign DIR --key PEM [--cert PEM] [--signer-id ID]
                           [--algorithm NAME] [--pqc-backend auto|native|bouncycastle]
                           [--tsa URL] [--tsa-hash ALG] [--out FILE]
                           [--attr KEY=VALUE]*   audit-trail attributes
                                           create a signed snapshot of the log root

                  verify-snapshot FILE --public-key PEM
                                  [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation]
                                  [--pqc-backend auto|native|bouncycastle]
                                           verify a signed snapshot in isolation

                  keygen --algorithm NAME --out PRIV.pem [--pub PUB.pem]
                         [--pqc-backend auto|native|bouncycastle]
                           NAME: ecdsa-p256 | ecdsa-p384 | ecdsa-p521 |
                                 ed25519 | ed448 |
                                 ml-dsa-44 | ml-dsa-65 | ml-dsa-87 |
                                 slh-dsa-sha2-128s | slh-dsa-sha2-128f |
                                 slh-dsa-sha2-192s | slh-dsa-sha2-192f |
                                 slh-dsa-sha2-256s | slh-dsa-sha2-256f |
                                 hybrid-ed25519-ml-dsa-44 | hybrid-ecdsa-p256-ml-dsa-44 |
                                 hybrid-ed25519-ml-dsa-65 | hybrid-ecdsa-p384-ml-dsa-65 |
                                 hybrid-ed448-ml-dsa-87 | hybrid-ecdsa-p521-ml-dsa-87 |
                                 hybrid-ed25519-slh-dsa-sha2-128f | hybrid-ecdsa-p256-slh-dsa-sha2-128f

                  ers create   SNAPSHOT --tsa URL --out ER_FILE [--hash sha256]
                  ers renew-ts ER_FILE  --tsa URL --out ER_FILE
                  ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
                  ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation]
                                           RFC 4998 Evidence Record long-term validation

                """);
            return 0;
        }

        private static int Unknown(string cmd)
        {
            Console.Error.WriteLine($"Unknown command: {cmd}");
            return 2;
        }
    }

}
