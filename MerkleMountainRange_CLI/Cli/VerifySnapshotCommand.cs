using Microsoft.Extensions.Logging;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Cli
{

    public static class VerifySnapshotCommand
    {
        public static int Run(string[] args)
        {
            string? path = CliArgs.Positional(args, 0);
            if (path is null)
            {
                Console.Error.WriteLine(
                    "Usage: mmr verify-snapshot FILE --public-key PEM [--tsa-trust PEM] [--signer-trust PEM] [--check-revocation] [--json]");
                return 2;
            }

            string  pubKeyPath      = CliArgs.Required(args, "--public-key");
            string? tsaTrustPath    = CliArgs.GetOption(args, "--tsa-trust");
            string? signerTrustPath = CliArgs.GetOption(args, "--signer-trust");
            var     pqcBackend      = SignatureAlgorithmInfo.ParsePqcBackend(CliArgs.GetOption(args, "--pqc-backend") ?? "auto");
            bool    checkRev        = CliArgs.HasFlag(args, "--check-revocation");
            bool    json            = CliArgs.HasFlag(args, "--json");

            var log_ = CliLogger.Get(args, "verify-snapshot");
            var signed = SignedSnapshot.ReadFromFile(path);

            var verifier    = LocalVerifierFactory.LoadFromPem(pubKeyPath, signed.LocalSignatureAlgorithmOid, pqcBackend);
            var tsaTrust    = tsaTrustPath is null ? null : Rfc3161TimestampClient.LoadTrustAnchorsFromPem(tsaTrustPath);
            var signerTrust = signerTrustPath is null ? null : Rfc3161TimestampClient.LoadTrustAnchorsFromPem(signerTrustPath);
            SnapshotVerifier.VerificationResult v;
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
            }
            finally
            {
                Rfc3161TimestampClient.DisposeCertificates(tsaTrust);
                Rfc3161TimestampClient.DisposeCertificates(signerTrust);
                (verifier as IDisposable)?.Dispose();
            }

            using (v)
            {
                var algName = SignatureAlgorithmInfo.FromOid(signed.LocalSignatureAlgorithmOid)?.ToString();

                if (json)
                {
                    JsonOutput.Write(new VerifySnapshotJsonResult(
                        Command:                          "verify-snapshot",
                        File:                             path,
                        SignerId:                         signed.Record.SignerId,
                        CreatedAt:                        signed.Record.CreatedAt,
                        MmrSize:                          signed.Record.MmrSize,
                        LeafCount:                        signed.Record.LeafCount,
                        Root:                             signed.Record.Root,
                        LocalSignatureAlgorithmOid:       signed.LocalSignatureAlgorithmOid,
                        LocalSignatureAlgorithmName:      algName,
                        LocalSignatureValid:              v.LocalSignatureValid,
                        Rfc3161TokenPresent:              v.Rfc3161TokenPresent,
                        Rfc3161TokenValid:                v.Rfc3161TokenValid,
                        Rfc3161Timestamp:                 v.Rfc3161Timestamp,
                        Rfc3161SignerSubject:             v.Rfc3161Signer?.Subject,
                        SignerCertificatePresent:         v.SignerCertificatePresent,
                        SignerCertificateValidAtSignTime: v.SignerCertificateValidAtSignTime,
                        SignerCertificateTrusted:         v.SignerCertificateTrusted,
                        SignerCertificateNotBefore:       v.SignerCertificateNotBefore,
                        SignerCertificateNotAfter:        v.SignerCertificateNotAfter,
                        Attributes:                       signed.Record.Attributes,
                        Verified:                         v.OverallValid,
                        Warnings:                         v.Warnings));
                }
                else
                {
                    log_.LogInformation("Snapshot signer  : {Id}",        signed.Record.SignerId);
                    log_.LogInformation("Created at       : {Ts:O}",      signed.Record.CreatedAt);
                    log_.LogInformation("MMR size / leaves: {Sz} / {Lc}", signed.Record.MmrSize, signed.Record.LeafCount);
                    log_.LogInformation("Root             : {Root}",      Convert.ToHexString(signed.Record.Root));
                    log_.LogInformation("Local sig alg    : {Alg} ({Oid})", algName, signed.LocalSignatureAlgorithmOid);
                    log_.LogInformation("Local signature  : {Status}",    v.LocalSignatureValid ? "OK" : "FAIL");

                    if (v.Rfc3161TokenPresent)
                    {
                        log_.LogInformation("RFC 3161 token   : {Status}", v.Rfc3161TokenValid ? "OK" : "FAIL");
                        if (v.Rfc3161TokenValid)
                        {
                            log_.LogInformation("  TSA timestamp  : {Ts:O}", v.Rfc3161Timestamp);
                            log_.LogInformation("  TSA signer     : {S}",   v.Rfc3161Signer?.Subject);
                        }
                    }
                    else
                    {
                        log_.LogInformation("RFC 3161 token   : (none)");
                    }

                    if (v.SignerCertificatePresent)
                    {
                        log_.LogInformation("Signer cert      : valid {NB:O} … {NA:O} — lifetime/key {Status}, trust {Trust}",
                            v.SignerCertificateNotBefore, v.SignerCertificateNotAfter,
                            v.SignerCertificateValidAtSignTime ? "OK" : "FAIL",
                            v.SignerCertificateTrusted ? "OK" : "FAIL");
                    }

                    if (signed.Record.Attributes is { Count: > 0 } attrs)
                    {
                        log_.LogInformation("Audit attributes:");
                        foreach (var (k, val) in attrs.OrderBy(kv => kv.Key, StringComparer.Ordinal))
                            log_.LogInformation("  {Key} = {Value}", k, val);
                    }

                    foreach (var w in v.Warnings) log_.LogWarning("{W}", w);
                    log_.LogInformation(v.OverallValid ? "VERIFIED OK" : "VERIFICATION FAILED");
                }

                return v.OverallValid ? 0 : 1;
            }
        }
    }

}
