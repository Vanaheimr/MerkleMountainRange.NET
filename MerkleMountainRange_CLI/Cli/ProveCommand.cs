using System.Globalization;
using System.Text;

namespace Vanaheimr.Mmr.Cli
{

    public static class ProveCommand
    {
        public const string ProofFormat = "VHRPRF01";

        private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

        public static int Run(string[] args)
        {
            string? dir = CliArgs.Positional(args, 0);
            if (dir is null)
            {
                PrintUsage();
                return 2;
            }

            bool    isConsistency = CliArgs.HasFlag(args, "--consistency");
            string? leafStr       = CliArgs.GetOption(args, "--leaf");
            string? atSizeStr     = CliArgs.GetOption(args, "--at-size");
            string? fromSizeStr   = CliArgs.GetOption(args, "--from-size");
            string? toSizeStr     = CliArgs.GetOption(args, "--to-size");
            string? outFile       = CliArgs.GetOption(args, "--out");
            bool    json          = CliArgs.HasFlag(args, "--json");

            if (isConsistency && leafStr is not null)
                throw new ArgumentException("Cannot combine --consistency with --leaf.");

            if (!isConsistency && leafStr is null)
            {
                PrintUsage();
                return 2;
            }

            string payload;
            if (isConsistency)
            {
                if (atSizeStr is not null)
                    throw new ArgumentException("Cannot combine --consistency with --at-size; use --to-size instead.");

                string requiredFrom = fromSizeStr ?? throw new ArgumentException("Missing required --from-size.");
                long oldSize = long.Parse(requiredFrom, NumberStyles.Integer, CultureInfo.InvariantCulture);

                using var log = SecureLog.OpenReadOnly(dir);
                MmrConsistencyProof proof = toSizeStr is not null
                    ? log.CreateConsistencyProof(oldSize, long.Parse(toSizeStr, NumberStyles.Integer, CultureInfo.InvariantCulture))
                    : log.CreateConsistencyProof(oldSize);

                byte[] oldRoot = log.ComputeRoot(proof.OldSize);
                byte[] newRoot = log.ComputeRoot(proof.NewSize);

                payload = JsonOutput.Serialize(new ConsistencyProofJson(
                    Format:      ProofFormat,
                    Type:        "consistency",
                    OldSize:     proof.OldSize,
                    NewSize:     proof.NewSize,
                    OldRoot:     oldRoot,
                    NewRoot:     newRoot,
                    OldPeaks:    proof.OldPeaks,
                    NewPeaks:    proof.NewPeaks,
                    ClimbHashes: proof.ClimbHashes));
            }
            else
            {
                if (fromSizeStr is not null || toSizeStr is not null)
                    throw new ArgumentException("--from-size and --to-size require --consistency.");

                long leafIndex = long.Parse(leafStr!, NumberStyles.Integer, CultureInfo.InvariantCulture);

                using var log = SecureLog.OpenReadOnly(dir);
                MmrInclusionProof proof = atSizeStr is not null
                    ? log.CreateInclusionProof(leafIndex, long.Parse(atSizeStr, NumberStyles.Integer, CultureInfo.InvariantCulture))
                    : log.CreateInclusionProof(leafIndex);

                byte[] root = log.ComputeRoot(proof.MmrSize);

                payload = JsonOutput.Serialize(new InclusionProofJson(
                    Format:       ProofFormat,
                    Type:         "inclusion",
                    LeafIndex:    proof.LeafIndex,
                    LeafPosition: proof.LeafPosition,
                    MmrSize:      proof.MmrSize,
                    Root:         root,
                    LeafHash:     proof.LeafHash,
                    Path:         proof.Path,
                    Peaks:        proof.Peaks,
                    PeakIndex:    proof.PeakIndex));
            }

            if (outFile is not null)
                File.WriteAllText(outFile, payload + Environment.NewLine, Utf8NoBom);

            if (json || outFile is null)
            {
                Console.Out.Write(payload);
                Console.Out.WriteLine();
            }

            return 0;
        }

        private static void PrintUsage()
        {
            Console.Error.WriteLine("Usage:");
            Console.Error.WriteLine("  mmr prove DIR --leaf INDEX [--at-size SIZE] [--out FILE] [--json]");
            Console.Error.WriteLine("  mmr prove DIR --consistency --from-size OLD_SIZE [--to-size NEW_SIZE] [--out FILE] [--json]");
        }
    }

}
