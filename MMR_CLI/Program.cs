using Vanaheimr.Mmr.Cli;

namespace Vanaheimr.Mmr
{

    public static class Program
    {


        /// <summary>
        /// ChargeIT mobility Open Charging Cloud node.
        /// </summary>
        /// <param name="Arguments">Command line arguments.</param>
        public static async Task Main(String[] Arguments)
        {

            if (Arguments.Length == 0)
                PrintUsage();

            else
                Dispatch(Arguments);

            static int Dispatch(string[] Arguments) => Arguments[0] switch
            {
                "selftest"          => SelfTestCommand.Run(Arguments[1..]),
                "info"              => InfoCommand.Run(Arguments[1..]),
                "verify"            => VerifyCommand.Run(Arguments[1..]),
                "sign"              => SignCommand.RunAsync(Arguments[1..]).GetAwaiter().GetResult(),
                "verify-snapshot"   => VerifySnapshotCommand.Run(Arguments[1..]),
                "keygen"            => KeygenCommand.Run(Arguments[1..]),
                "ers"               => ErsCommand.RunAsync(Arguments[1..]).GetAwaiter().GetResult(),
                "help" or "--help" or "-h" => PrintUsage(),
                _                   => Unknown(Arguments[0]),
            };

            static int PrintUsage()
            {
                Console.WriteLine("""
                    Vanaheimr.Mmr — secure log tool

                    Global flags (passed anywhere):
                      --json                   structured JSON output on stdout (verify commands)
                      --quiet                  warnings and errors only
                      --verbose                debug-level logging

                    Subcommands:
                      selftest                 run all built-in self tests

                      info DIR                 print MMR size, leaf count, current root

                      verify DIR [--snapshot FILE] [--public-key PEM]
                                 [--tsa-trust PEM] [--check-revocation]
                                               verify entire log; optionally cross-check against
                                               a signed snapshot, with optional TSA trust anchors

                      sign DIR --key PEM [--cert PEM] [--signer-id ID]
                               [--algorithm NAME] [--tsa URL] [--out FILE]
                               [--attr KEY=VALUE]*   audit-trail attributes
                                               create a signed snapshot of the log root

                      verify-snapshot FILE --public-key PEM
                                      [--tsa-trust PEM] [--check-revocation]
                                               verify a signed snapshot in isolation

                      keygen --algorithm NAME --out PRIV.pem [--pub PUB.pem]
                               NAME: ecdsa-p256 | ecdsa-p384 | ecdsa-p521 |
                                     ed25519 | ed448 |
                                     ml-dsa-44 | ml-dsa-65 | ml-dsa-87 |
                                     slh-dsa-sha2-128s | slh-dsa-sha2-128f |
                                     slh-dsa-sha2-192s | slh-dsa-sha2-192f |
                                     slh-dsa-sha2-256s | slh-dsa-sha2-256f

                      ers create   SNAPSHOT --tsa URL --out ER_FILE [--hash sha256]
                      ers renew-ts ER_FILE  --tsa URL --out ER_FILE
                      ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
                      ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation]
                                               RFC 4998 Evidence Record long-term validation

                    """);
                return 0;
            }

            static int Unknown(string cmd)
            {
                Console.Error.WriteLine($"Unknown command: {cmd}");
                return 2;
            }

        }

    }

}
