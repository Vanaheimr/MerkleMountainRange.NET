using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Vanaheimr.Mmr.Signing;
using Vanaheimr.Mmr.Signing.Ers;

namespace Vanaheimr.Mmr.Cli
{

    public static class ErsCommand
    {
        public static async Task<int> RunAsync(string[] args)
        {
            var (subCmd, subArgs) = Program.ExtractCommand(args);
            if (subCmd is null) { PrintUsage(); return 2; }
            return subCmd switch
            {
                "create"      => await CreateAsync(subArgs).ConfigureAwait(false),
                "renew-ts"    => await RenewTsAsync(subArgs).ConfigureAwait(false),
                "renew-hash"  => await RenewHashAsync(subArgs).ConfigureAwait(false),
                "verify"      => Verify(subArgs),
                _             => UnknownSub(subCmd),
            };
        }

        private static void PrintUsage()
        {
            Console.WriteLine("""
                ers create   SNAPSHOT [--tsa URL] --out ER_FILE [--hash sha256]
                ers renew-ts ER_FILE  --tsa URL --out ER_FILE
                ers renew-hash ER_FILE --tsa URL --hash sha512 --data SNAPSHOT --out ER_FILE
                ers verify   ER_FILE  --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]
                """);
        }

        private static int UnknownSub(string s)
        { Console.Error.WriteLine($"Unknown ers subcommand: {s}"); PrintUsage(); return 2; }

        private static async Task<int> CreateAsync(string[] args)
        {
            string? snapshotPath = CliArgs.Positional(args, 0);
            if (snapshotPath is null) { Console.Error.WriteLine("ers create SNAPSHOT --out ER_FILE [--tsa URL] [--hash sha256]"); return 2; }

            string  outPath = CliArgs.Required(args, "--out");
            string? tsaUrl  = CliArgs.GetOption(args, "--tsa");
            var     hashAlg = ParseHash(CliArgs.GetOption(args, "--hash") ?? "sha256");
            var log_ = CliLogger.Get(args, "ers");

            var signed = SignedSnapshot.ReadFromFile(snapshotPath);
            EvidenceRecord er;
            if (signed.Rfc3161Token is not null && tsaUrl is null)
            {
                er = EvidenceRecord.FromSignedSnapshot(signed, hashAlg);
                log_.LogInformation("Promoted existing RFC 3161 token to EvidenceRecord (no new TSA call).");
            }
            else
            {
                if (tsaUrl is null) { Console.Error.WriteLine("Snapshot has no embedded RFC 3161 token; pass --tsa URL."); return 2; }
                using var tsa = new Rfc3161TimestampClient(new Uri(tsaUrl));
                byte[] canonical = signed.RawRecordBytes;
                er = await EvidenceRecord.CreateAsync(canonical, tsa, hashAlg).ConfigureAwait(false);
                log_.LogInformation("Requested fresh RFC 3161 token from TSA.");
            }
            er.WriteToFile(outPath);
            log_.LogInformation("Wrote EvidenceRecord to {Path} ({Bytes} bytes)", outPath, new FileInfo(outPath).Length);
            return 0;
        }

        private static async Task<int> RenewTsAsync(string[] args)
        {
            string? erPath = CliArgs.Positional(args, 0);
            if (erPath is null) { Console.Error.WriteLine("ers renew-ts ER_FILE --tsa URL --out ER_FILE"); return 2; }

            string tsaUrl  = CliArgs.Required(args, "--tsa");
            string outPath = CliArgs.Required(args, "--out");
            var log_ = CliLogger.Get(args, "ers");

            var er = EvidenceRecord.ReadFromFile(erPath);
            log_.LogInformation("Loaded EvidenceRecord with {N} chain(s).", er.Chains.Count);
            using var tsa = new Rfc3161TimestampClient(new Uri(tsaUrl));
            var renewed = await er.RenewTimestampAsync(tsa).ConfigureAwait(false);
            renewed.WriteToFile(outPath);
            log_.LogInformation("Appended timestamp renewal — last chain now has {N} ATS.",
                renewed.Chains[^1].ArchiveTimeStamps.Count);
            return 0;
        }

        private static async Task<int> RenewHashAsync(string[] args)
        {
            string? erPath = CliArgs.Positional(args, 0);
            if (erPath is null) { Console.Error.WriteLine("ers renew-hash ER_FILE --tsa URL --hash NAME --data SNAPSHOT --out ER_FILE"); return 2; }

            string tsaUrl   = CliArgs.Required(args, "--tsa");
            string hashName = CliArgs.Required(args, "--hash");
            string dataPath = CliArgs.Required(args, "--data");
            string outPath  = CliArgs.Required(args, "--out");
            var log_ = CliLogger.Get(args, "ers");

            var hashAlg = ParseHash(hashName);
            var er      = EvidenceRecord.ReadFromFile(erPath);
            var signed  = SignedSnapshot.ReadFromFile(dataPath);
            byte[] originalData = signed.RawRecordBytes;

            using var tsa = new Rfc3161TimestampClient(new Uri(tsaUrl));
            var renewed = await er.RenewHashAlgorithmAsync(originalData, hashAlg, tsa).ConfigureAwait(false);
            renewed.WriteToFile(outPath);
            log_.LogInformation("Started new chain with {Hash} — total chains: {N}", hashAlg, renewed.Chains.Count);
            return 0;
        }

        private static int Verify(string[] args)
        {
            string? erPath = CliArgs.Positional(args, 0);
            if (erPath is null) { Console.Error.WriteLine("ers verify ER_FILE --data SNAPSHOT [--tsa-trust PEM] [--check-revocation] [--json]"); return 2; }

            string  dataPath     = CliArgs.Required(args, "--data");
            string? tsaTrustPath = CliArgs.GetOption(args, "--tsa-trust");
            bool    checkRev     = CliArgs.HasFlag(args, "--check-revocation");
            bool    json         = CliArgs.HasFlag(args, "--json");
            var log_ = CliLogger.Get(args, "ers");

            var er = EvidenceRecord.ReadFromFile(erPath);
            var signed = SignedSnapshot.ReadFromFile(dataPath);
            byte[] originalData = signed.RawRecordBytes;

            var tsaTrust = tsaTrustPath is null ? null : Rfc3161TimestampClient.LoadTrustAnchorsFromPem(tsaTrustPath);
            bool ok;
            List<EvidenceRecord.VerificationDetail> details;
            try
            {
                var opts = new ErsVerifyOptions
                {
                    TrustAnchors    = tsaTrust,
                    CheckRevocation = checkRev,
                };
                ok = er.Verify(originalData, out details, opts);
            }
            finally
            {
                Rfc3161TimestampClient.DisposeCertificates(tsaTrust);
            }

            if (json)
            {
                JsonOutput.Write(new ErsVerifyJsonResult(
                    Command:             "ers verify",
                    File:                erPath,
                    Data:                dataPath,
                    ChainCount:          er.Chains.Count,
                    DigestAlgorithmOids: er.DigestAlgorithmOids.Select(o => o.Id ?? "").ToList(),
                    ArchiveTimeStamps:   details.Select(d =>
                        new ErsAtsJson(d.ChainIndex, d.AtsIndex, d.Timestamp, d.Valid, d.Warnings)).ToList(),
                    Verified:            ok));
            }
            else
            {
                log_.LogInformation("EvidenceRecord: {N} chain(s), digest algorithms: {Oids}",
                    er.Chains.Count, string.Join(", ", er.DigestAlgorithmOids.Select(o => o.Id)));
                foreach (var d in details)
                {
                    log_.LogInformation("  chain {C} ATS {A}: {S} @ {T:O}",
                        d.ChainIndex, d.AtsIndex, d.Valid ? "ok" : "FAIL", d.Timestamp);
                    foreach (var w in d.Warnings) log_.LogWarning("    {W}", w);
                }
                log_.LogInformation(ok ? "VERIFIED OK" : "VERIFICATION FAILED");
            }
            return ok ? 0 : 1;
        }

        private static HashAlgorithmName ParseHash(string name) => name.ToLowerInvariant() switch
        {
            "sha256" or "sha-256"   => HashAlgorithmName.SHA256,
            "sha384" or "sha-384"   => HashAlgorithmName.SHA384,
            "sha512" or "sha-512"   => HashAlgorithmName.SHA512,
            "sha3-256" or "sha3256" => HashAlgorithmName.SHA3_256,
            "sha3-384" or "sha3384" => HashAlgorithmName.SHA3_384,
            "sha3-512" or "sha3512" => HashAlgorithmName.SHA3_512,
            _ => throw new ArgumentException($"Unsupported hash: {name}"),
        };
    }

}
