using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Cli
{

    public static class VerifyCommand
    {
        public static int Run(string[] args)
        {
            string? dir = CliArgs.Positional(args, 0);
            if (dir is null)
            {
                Console.Error.WriteLine(
                    "Usage: mmr verify DIR [--recover] [--snapshot FILE] [--public-key PEM] [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]");
                return 2;
            }

            string? snapshotPath    = CliArgs.GetOption(args, "--snapshot");
            string? pubKeyPath      = CliArgs.GetOption(args, "--public-key");
            string? tsaTrustPath    = CliArgs.GetOption(args, "--tsa-trust");
            string? signerTrustPath = CliArgs.GetOption(args, "--signer-trust");
            var     pqcBackend      = SignatureAlgorithmInfo.ParsePqcBackend(CliArgs.GetOption(args, "--pqc-backend") ?? "auto");
            bool    checkRev        = CliArgs.HasFlag(args, "--check-revocation");
            bool    recover         = CliArgs.HasFlag(args, "--recover");
            bool    json            = CliArgs.HasFlag(args, "--json");

            var log_ = CliLogger.Get(args, "verify");
            if (recover && !Directory.Exists(dir))
                throw new DirectoryNotFoundException($"SecureLog directory '{dir}' does not exist.");

            using var log = recover
                ? SecureLog.Open(dir, logger: log_)
                : SecureLog.OpenReadOnly(dir, logger: log_);
            log_.LogInformation("Verifying {Dir} ({Entries} entries, MMR size {Size})", dir, log.EntryCount, log.MmrSize);

            var warnings = new List<string>();

            // 1) Per-Leaf hash check
            long bad = 0, checkedEntries = 0;
            long totalEntries = log.EntryCount;
            for (long i = 0; i < totalEntries; i++)
            {
                if (!log.VerifyEntry(i))
                {
                    log_.LogError("Leaf {Index} hash mismatch", i);
                    warnings.Add($"leaf {i}: hash mismatch");
                    bad++;
                }
                checkedEntries++;
                if (checkedEntries % 1000 == 0)
                    log_.LogInformation("... {Count} entries checked", checkedEntries);
            }

            // 2) Internal-node consistency
            bool internalOk = log.VerifyInternalConsistency();
            if (!internalOk) warnings.Add("internal node hash mismatch in mmr.dat");

            // 3) Recompute root
            var localRoot = log.ComputeRoot();

            // 4) Optional snapshot cross-check
            SnapshotCheckJson? snapJson = null;
            bool snapOk = true;
            if (snapshotPath is not null)
            {
                var signed     = SignedSnapshot.ReadFromFile(snapshotPath);
                bool rootMatch = signed.Record.MmrSize == log.MmrSize
                              && CryptographicOperations.FixedTimeEquals(signed.Record.Root, localRoot);
                if (!rootMatch) { warnings.Add("snapshot root/size mismatch"); snapOk = false; }

                SnapshotVerifier.VerificationResult? v = null;
                if (pubKeyPath is not null)
                {
                    var verifier    = LocalVerifierFactory.LoadFromPem(pubKeyPath, signed.LocalSignatureAlgorithmOid, pqcBackend);
                    var tsaTrust    = tsaTrustPath is null ? null : Rfc3161TimestampClient.LoadTrustAnchorsFromPem(tsaTrustPath);
                    var signerTrust = signerTrustPath is null ? null : Rfc3161TimestampClient.LoadTrustAnchorsFromPem(signerTrustPath);
                    try
                    {
                        var opts = new VerifyOptions
                        {
                            TsaTrustAnchors       = tsaTrust,
                            CheckTsaRevocation    = checkRev,
                            SignerTrustAnchors    = signerTrust,
                            CheckSignerRevocation = checkRev,
                        };
                        v = SnapshotVerifier.Verify(signed, verifier, opts);
                        warnings.AddRange(v.Warnings);
                        snapOk &= v.OverallValid;
                    }
                    finally
                    {
                        Rfc3161TimestampClient.DisposeCertificates(tsaTrust);
                        Rfc3161TimestampClient.DisposeCertificates(signerTrust);
                        (verifier as IDisposable)?.Dispose();
                    }
                }
                else
                {
                    warnings.Add("no --public-key given; signature not checked");
                }

                using (v)
                {
                    snapJson = new SnapshotCheckJson(
                        File:                             snapshotPath,
                        RootMatches:                      rootMatch,
                        LocalSignatureValid:              v?.LocalSignatureValid ?? false,
                        LocalSignatureAlgorithmOid:       signed.LocalSignatureAlgorithmOid,
                        Rfc3161TokenPresent:              v?.Rfc3161TokenPresent ?? (signed.Rfc3161Token is not null),
                        Rfc3161TokenValid:                v?.Rfc3161TokenValid   ?? false,
                        Rfc3161Timestamp:                 v?.Rfc3161Timestamp,
                        Rfc3161SignerSubject:             v?.Rfc3161Signer?.Subject,
                        SignerCertificatePresent:         v?.SignerCertificatePresent ?? false,
                        SignerCertificateValidAtSignTime: v?.SignerCertificateValidAtSignTime ?? true,
                        SignerCertificateTrusted:         v?.SignerCertificateTrusted ?? true,
                        SignerCertificateNotBefore:       v?.SignerCertificateNotBefore,
                        SignerCertificateNotAfter:        v?.SignerCertificateNotAfter);
                }
            }

            bool overallOk = bad == 0 && internalOk && snapOk;

            if (json)
            {
                JsonOutput.Write(new VerifyJsonResult(
                    Command:             "verify",
                    Directory:           dir,
                    EntriesChecked:      checkedEntries,
                    EntriesFailed:       bad,
                    InternalConsistency: internalOk,
                    RecomputedRoot:      localRoot,
                    SnapshotCheck:       snapJson,
                    Verified:            overallOk,
                    Warnings:            warnings));
            }
            else
            {
                log_.LogInformation("Per-leaf check: {Ok}/{Total} ok", checkedEntries - bad, checkedEntries);
                log_.LogInformation("Internal node check: {Status}", internalOk ? "ok" : "FAIL");
                log_.LogInformation("Recomputed root: {Root}", Convert.ToHexString(localRoot));
                if (snapJson is not null)
                {
                    log_.LogInformation("Snapshot root match : {Status}", snapJson.RootMatches ? "ok" : "FAIL");
                    if (pubKeyPath is not null)
                    {
                        log_.LogInformation("Local signature     : {Status}", snapJson.LocalSignatureValid ? "ok" : "FAIL");
                        if (snapJson.Rfc3161TokenPresent)
                            log_.LogInformation("RFC 3161 token      : {Status} @ {Ts}",
                                snapJson.Rfc3161TokenValid ? "ok" : "FAIL",
                                snapJson.Rfc3161Timestamp);
                        if (snapJson.SignerCertificatePresent)
                            log_.LogInformation("Signer cert lifetime: {Status} ({NB} … {NA})",
                                snapJson.SignerCertificateValidAtSignTime ? "ok" : "FAIL",
                                snapJson.SignerCertificateNotBefore,
                                snapJson.SignerCertificateNotAfter);
                    }
                }
                foreach (var w in warnings) log_.LogWarning("{W}", w);
                log_.LogInformation(overallOk ? "VERIFIED OK" : "VERIFICATION FAILED");
            }

            return overallOk ? 0 : 1;
        }
    }

}
