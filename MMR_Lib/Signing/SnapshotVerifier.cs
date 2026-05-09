using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;

namespace Vanaheimr.Mmr.Signing;

public static class SnapshotVerifier
{
    /// <summary>Vollständiges Ergebnis einer Snapshot-Verifikation.</summary>
    public sealed record VerificationResult(
        bool                LocalSignatureValid,
        bool                Rfc3161TokenPresent,
        bool                Rfc3161TokenValid,
        DateTimeOffset?     Rfc3161Timestamp,
        X509Certificate2?   Rfc3161Signer,
        bool                SignerCertificatePresent,
        bool                SignerCertificateValidAtSignTime,
        DateTimeOffset?     SignerCertificateNotBefore,
        DateTimeOffset?     SignerCertificateNotAfter,
        IReadOnlyList<string> Warnings)
    {
        public bool OverallValid =>
            LocalSignatureValid
            && (!Rfc3161TokenPresent || Rfc3161TokenValid)
            && (!SignerCertificatePresent || SignerCertificateValidAtSignTime);
    }

    /// <summary>
    /// Verifiziert die lokale Signatur, optional das RFC 3161 Token, und prüft den
    /// Lifetime des Signer-Certs gegen den Stempel-Zeitpunkt.
    /// </summary>
    public static VerificationResult Verify(
        SignedSnapshot              signed,
        ILocalVerifier              verifier,
        VerifyOptions?              options = null)
    {
        ArgumentNullException.ThrowIfNull(signed);
        ArgumentNullException.ThrowIfNull(verifier);
        options ??= new VerifyOptions();

        var warnings = new List<string>();

        if (verifier.AlgorithmOid != signed.LocalSignatureAlgorithmOid)
            warnings.Add(
                $"Verifier OID {verifier.AlgorithmOid} weicht von Snapshot OID " +
                $"{signed.LocalSignatureAlgorithmOid} ab.");

        var canonical = signed.Record.ToCanonicalBytes();
        bool localOk  = verifier.Verify(canonical, signed.LocalSignature);

        // RFC 3161
        bool tsaPresent           = signed.Rfc3161Token is { Length: > 0 };
        bool tsaOk                = false;
        DateTimeOffset?  tsaTime  = null;
        X509Certificate2? tsaSigner = null;

        if (tsaPresent)
        {
            tsaOk = Rfc3161TimestampClient.VerifyToken(
                tokenDer:           signed.Rfc3161Token!,
                originalData:       canonical,
                hashAlgorithm:      options.TsaHashAlgorithm,
                timestamp:          out var t,
                signerCertificate:  out tsaSigner,
                trustAnchors:       options.TsaTrustAnchors,
                extraCandidates:    options.TsaExtraCandidates,
                checkRevocation:    options.CheckTsaRevocation,
                warnings:           warnings);
            if (tsaOk) tsaTime = t;
        }

        // Signer-Cert Lifetime
        bool certPresent       = signed.SignerCertificateDer is { Length: > 0 };
        bool certValidAtSign   = true;
        DateTimeOffset? notBefore = null;
        DateTimeOffset? notAfter  = null;

        if (certPresent)
        {
            try
            {
                using var cert = X509CertificateLoader.LoadCertificate(signed.SignerCertificateDer!);
                notBefore = cert.NotBefore;
                notAfter  = cert.NotAfter;

                // Wir prüfen gegen TSA-Zeitpunkt wenn vorhanden, sonst gegen Record.CreatedAt.
                var signTime = tsaTime ?? signed.Record.CreatedAt;
                certValidAtSign = signTime >= cert.NotBefore && signTime <= cert.NotAfter;
                if (!certValidAtSign)
                    warnings.Add(
                        $"Signer cert NotBefore={cert.NotBefore:O} NotAfter={cert.NotAfter:O} " +
                        $"deckt Stempelzeit {signTime:O} nicht ab.");
            }
            catch (Exception ex)
            {
                warnings.Add($"Signer-Cert konnte nicht geparst werden: {ex.Message}");
                certValidAtSign = false;
            }
        }

        return new VerificationResult(
            LocalSignatureValid:             localOk,
            Rfc3161TokenPresent:             tsaPresent,
            Rfc3161TokenValid:               tsaOk,
            Rfc3161Timestamp:                tsaTime,
            Rfc3161Signer:                   tsaSigner,
            SignerCertificatePresent:        certPresent,
            SignerCertificateValidAtSignTime: certValidAtSign,
            SignerCertificateNotBefore:      notBefore,
            SignerCertificateNotAfter:       notAfter,
            Warnings:                        warnings);
    }

    // ---- Backward-Compat-Forwarders ----

    public static VerificationResult VerifyEcdsa(
        SignedSnapshot              signed,
        ECDsa                       publicKey,
        HashAlgorithmName?          tsaHashAlgorithm   = null,
        X509Certificate2Collection? tsaExtraCandidates = null)
    {
        var hashAlg = signed.LocalSignatureAlgorithmOid switch
        {
            SignatureAlgorithmInfo.OidEcdsaWithSha256 => HashAlgorithmName.SHA256,
            SignatureAlgorithmInfo.OidEcdsaWithSha384 => HashAlgorithmName.SHA384,
            SignatureAlgorithmInfo.OidEcdsaWithSha512 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,
        };
        return Verify(signed, new EcdsaLocalVerifier(publicKey, hashAlg), new VerifyOptions
        {
            TsaHashAlgorithm   = tsaHashAlgorithm ?? HashAlgorithmName.SHA256,
            TsaExtraCandidates = tsaExtraCandidates,
        });
    }

    public static VerificationResult VerifyBouncyCastle(
        SignedSnapshot              signed,
        AsymmetricKeyParameter      publicKey,
        HashAlgorithmName?          tsaHashAlgorithm   = null,
        X509Certificate2Collection? tsaExtraCandidates = null)
    {
        var alg = SignatureAlgorithmInfo.FromOid(signed.LocalSignatureAlgorithmOid)
            ?? throw new NotSupportedException(
                $"Unknown local signature OID: {signed.LocalSignatureAlgorithmOid}");
        return Verify(signed, new BouncyCastleLocalVerifier(publicKey, alg), new VerifyOptions
        {
            TsaHashAlgorithm   = tsaHashAlgorithm ?? HashAlgorithmName.SHA256,
            TsaExtraCandidates = tsaExtraCandidates,
        });
    }
}

/// <summary>Optionen für die Verifikation eines Signed Snapshot.</summary>
public sealed class VerifyOptions
{
    public HashAlgorithmName            TsaHashAlgorithm   { get; set; } = HashAlgorithmName.SHA256;
    public X509Certificate2Collection?  TsaTrustAnchors    { get; set; }
    public X509Certificate2Collection?  TsaExtraCandidates { get; set; }
    public bool                         CheckTsaRevocation { get; set; } = false;
}
