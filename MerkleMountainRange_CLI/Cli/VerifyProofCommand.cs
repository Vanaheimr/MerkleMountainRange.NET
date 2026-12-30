using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Vanaheimr.Mmr.Cli
{

    public static class VerifyProofCommand
    {
        public static int Run(string[] args)
        {
            string? proofPath = CliArgs.Positional(args, 0);
            if (proofPath is null)
            {
                Console.Error.WriteLine("Usage: mmr verify-proof PROOF.json [--root HEX] [--old-root HEX] [--new-root HEX] [--json]");
                return 2;
            }

            string? rootHex    = CliArgs.GetOption(args, "--root");
            string? oldRootHex = CliArgs.GetOption(args, "--old-root");
            string? newRootHex = CliArgs.GetOption(args, "--new-root");
            bool    json       = CliArgs.HasFlag(args, "--json");
            var     log_       = CliLogger.Get(args, "verify-proof");

            byte[]? rootOverride    = ParseCliHex(rootHex, "--root");
            byte[]? oldRootOverride = ParseCliHex(oldRootHex, "--old-root");
            byte[]? newRootOverride = ParseCliHex(newRootHex, "--new-root");

            string rawJson = File.ReadAllText(proofPath);
            using var doc  = JsonDocument.Parse(rawJson);
            var rootEl     = doc.RootElement;
            if (rootEl.ValueKind != JsonValueKind.Object)
                throw new InvalidDataException("Proof JSON root must be an object.");

            string format = ReadRequiredString(rootEl, "Format");
            if (!string.Equals(format, ProveCommand.ProofFormat, StringComparison.Ordinal))
                throw new InvalidDataException($"Unsupported proof format '{format}' (expected '{ProveCommand.ProofFormat}').");

            string type = ReadRequiredString(rootEl, "Type");
            return type switch
            {
                "inclusion"   => VerifyInclusion(rootEl, rootOverride, json, log_),
                "consistency" => VerifyConsistency(rootEl, rootOverride, oldRootOverride, newRootOverride, json, log_),
                _ => throw new InvalidDataException($"Unsupported proof type '{type}' (expected 'inclusion' or 'consistency')."),
            };
        }

        private static int VerifyInclusion(
            JsonElement rootEl,
            byte[]?     rootOverride,
            bool        json,
            ILogger     log_)
        {
            long     leafIndex    = ReadRequiredInt64(rootEl, "LeafIndex");
            long     leafPosition = ReadRequiredInt64(rootEl, "LeafPosition");
            long     mmrSize      = ReadRequiredInt64(rootEl, "MmrSize");
            byte[]   leafHash     = ReadRequiredProofHex(rootEl, "LeafHash");
            byte[][] path         = ReadRequiredProofHexArray(rootEl, "Path");
            byte[][] peaks        = ReadRequiredProofHexArray(rootEl, "Peaks");
            int      peakIndex    = ReadRequiredInt32(rootEl, "PeakIndex");

            byte[] expectedRoot = rootOverride ?? ReadRequiredProofHex(rootEl, "Root");

            var proof = new MmrInclusionProof(
                LeafIndex:    leafIndex,
                LeafPosition: leafPosition,
                MmrSize:      mmrSize,
                LeafHash:     leafHash,
                Path:         path,
                Peaks:        peaks,
                PeakIndex:    peakIndex);

            bool verified = MerkleMountainRange.VerifyInclusionProof(
                Sha256MmrHasher.Instance, proof, expectedRoot);

            if (json)
            {
                JsonOutput.Write(new VerifyInclusionProofJsonResult(
                    Command:      "verify-proof",
                    Type:         "inclusion",
                    Verified:     verified,
                    LeafIndex:    leafIndex,
                    LeafPosition: leafPosition,
                    MmrSize:      mmrSize,
                    ExpectedRoot: expectedRoot));
            }
            else
            {
                log_.LogInformation(
                    "Inclusion proof (leaf={LeafIndex}, pos={LeafPos}, mmrSize={MmrSize}, root={Root})",
                    leafIndex, leafPosition, mmrSize, Convert.ToHexString(expectedRoot));
                log_.LogInformation(verified ? "PROOF VERIFIED OK" : "PROOF VERIFICATION FAILED");
            }

            return verified ? 0 : 1;
        }

        private static int VerifyConsistency(
            JsonElement rootEl,
            byte[]?     rootOverride,
            byte[]?     oldRootOverride,
            byte[]?     newRootOverride,
            bool        json,
            ILogger     log_)
        {
            long     oldSize     = ReadRequiredInt64(rootEl, "OldSize");
            long     newSize     = ReadRequiredInt64(rootEl, "NewSize");
            byte[][] oldPeaks    = ReadRequiredProofHexArray(rootEl, "OldPeaks");
            byte[][] newPeaks    = ReadRequiredProofHexArray(rootEl, "NewPeaks");
            byte[][] climbHashes = ReadRequiredProofHexArray(rootEl, "ClimbHashes");

            byte[] oldRoot = oldRootOverride ?? ReadRequiredProofHex(rootEl, "OldRoot");
            byte[] newRoot = newRootOverride ?? rootOverride ?? ReadRequiredProofHex(rootEl, "NewRoot");

            var proof = new MmrConsistencyProof(
                OldSize:     oldSize,
                NewSize:     newSize,
                OldPeaks:    oldPeaks,
                NewPeaks:    newPeaks,
                ClimbHashes: climbHashes);

            bool verified = MerkleMountainRange.VerifyConsistencyProof(
                Sha256MmrHasher.Instance, proof, oldRoot, newRoot);

            if (json)
            {
                JsonOutput.Write(new VerifyConsistencyProofJsonResult(
                    Command:  "verify-proof",
                    Type:     "consistency",
                    Verified: verified,
                    OldSize:  oldSize,
                    NewSize:  newSize,
                    OldRoot:  oldRoot,
                    NewRoot:  newRoot));
            }
            else
            {
                log_.LogInformation(
                    "Consistency proof ({OldSize} -> {NewSize}, oldRoot={OldRoot}, newRoot={NewRoot})",
                    oldSize, newSize, Convert.ToHexString(oldRoot), Convert.ToHexString(newRoot));
                log_.LogInformation(verified ? "PROOF VERIFIED OK" : "PROOF VERIFICATION FAILED");
            }

            return verified ? 0 : 1;
        }

        private static byte[]? ParseCliHex(string? value, string flagName)
        {
            if (value is null) return null;
            try
            {
                return Convert.FromHexString(value.Trim());
            }
            catch (FormatException ex)
            {
                throw new ArgumentException($"Invalid hex value for {flagName}: {ex.Message}", ex);
            }
        }

        private static string ReadRequiredString(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.String)
                throw new InvalidDataException($"Proof JSON missing required string field '{name}'.");
            return el.GetString()!;
        }

        private static long ReadRequiredInt64(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number || !el.TryGetInt64(out long val))
                throw new InvalidDataException($"Proof JSON missing required int64 field '{name}'.");
            return val;
        }

        private static int ReadRequiredInt32(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Number || !el.TryGetInt32(out int val))
                throw new InvalidDataException($"Proof JSON missing required int32 field '{name}'.");
            return val;
        }

        private static byte[] ReadRequiredProofHex(JsonElement obj, string name)
        {
            string hex = ReadRequiredString(obj, name);
            try
            {
                return Convert.FromHexString(hex);
            }
            catch (FormatException ex)
            {
                throw new InvalidDataException($"Proof JSON field '{name}' contains invalid hex: {ex.Message}", ex);
            }
        }

        private static byte[][] ReadRequiredProofHexArray(JsonElement obj, string name)
        {
            if (!obj.TryGetProperty(name, out var el) || el.ValueKind != JsonValueKind.Array)
                throw new InvalidDataException($"Proof JSON missing required array field '{name}'.");

            var list = new byte[el.GetArrayLength()][];
            int i = 0;
            foreach (var item in el.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String)
                    throw new InvalidDataException($"Proof JSON field '{name}[{i}]' must be a hex string.");
                try
                {
                    list[i++] = Convert.FromHexString(item.GetString()!);
                }
                catch (FormatException ex)
                {
                    throw new InvalidDataException($"Proof JSON field '{name}[{i}]' contains invalid hex: {ex.Message}", ex);
                }
            }
            return list;
        }
    }

}
