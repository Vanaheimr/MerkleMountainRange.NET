using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr.Cli
{

    public static class VerifyChainCommand
    {
        public static int Run(string[] args)
        {
            string? rootDir = CliArgs.Positional(args, 0);
            if (rootDir is null)
            {
                Console.Error.WriteLine("Usage: mmr verify-chain ROOT_DIR [--json]");
                return 2;
            }

            bool json = CliArgs.HasFlag(args, "--json");
            var  log_ = CliLogger.Get(args, "verify-chain");

            bool verified = RotatingSecureLog.VerifyChainReadOnly(rootDir, out int segmentCount, logger: log_);

            if (json)
            {
                JsonOutput.Write(new VerifyChainJsonResult(
                    Command:      "verify-chain",
                    Directory:    rootDir,
                    Verified:     verified,
                    SegmentCount: segmentCount));
            }
            else
            {
                log_.LogInformation("Rotating log : {Dir} ({Count} segment(s))", rootDir, segmentCount);
                log_.LogInformation(verified ? "CHAIN VERIFIED OK" : "CHAIN VERIFICATION FAILED");
            }

            return verified ? 0 : 1;
        }
    }

}
