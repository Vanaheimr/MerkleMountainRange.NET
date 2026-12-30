using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;

namespace Vanaheimr.Mmr.Signing
{

    public static class SnapshotVerifier
    {
        /// <summary>Complete result of a snapshot verification.</summary>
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
            IReadOnlyList<string> Warnings,
            bool                SignerCertificateTrusted = true) : IDisposable
        {
            public bool OverallValid =>
                LocalSignatureValid
                && (!Rfc3161TokenPresent || Rfc3161TokenValid)
                && (!SignerCertificatePresent || SignerCertificateValidAtSignTime)
                && SignerCertificateTrusted;

            public void Dispose() => Rfc3161Signer?.Dispose();
        }

        /// <summary>
        /// Verifies the local signature, optional RFC 3161 token, and signer certificate
        /// lifetime, public-key binding, and optional trust chain at the signing time.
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

            bool oidMatches = string.Equals(verifier.AlgorithmOid, signed.LocalSignatureAlgorithmOid, StringComparison.Ordinal);
            if (!oidMatches)
                warnings.Add(
                    $"Verifier OID {verifier.AlgorithmOid} differs from snapshot OID " +
                    $"{signed.LocalSignatureAlgorithmOid}.");

            var canonical = signed.RawRecordBytes;
            bool localOk  = oidMatches && verifier.Verify(canonical, signed.LocalSignature);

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

            // Signer certificate lifetime, public-key binding & optional trust-anchor chain
            bool certPresent       = signed.SignerCertificateDer is { Length: > 0 };
            bool certValidAtSign   = true;
            bool certTrusted       = true;
            DateTimeOffset? notBefore = null;
            DateTimeOffset? notAfter  = null;

            bool requireSignerTrust = options.SignerTrustAnchors is { Count: > 0 };

            if (certPresent)
            {
                try
                {
                    using var cert = X509CertificateLoader.LoadCertificate(signed.SignerCertificateDer!);
                    var certNotBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
                    var certNotAfter  = new DateTimeOffset(cert.NotAfter.ToUniversalTime(),  TimeSpan.Zero);
                    notBefore = certNotBefore;
                    notAfter  = certNotAfter;

                    // Validate against the TSA timestamp if present, otherwise against Record.CreatedAt.
                    var signTime = tsaTime ?? signed.Record.CreatedAt;
                    bool lifetimeOk = signTime >= certNotBefore && signTime <= certNotAfter;
                    if (!lifetimeOk)
                        warnings.Add(
                            $"Signer cert NotBefore={certNotBefore:O} NotAfter={certNotAfter:O} " +
                            $"does not cover signing time {signTime:O}.");

                    bool keyMatchesSig = VerifySignatureWithCertificate(
                        signed.SignerCertificateDer!,
                        cert,
                        signed.LocalSignatureAlgorithmOid,
                        canonical,
                        signed.LocalSignature,
                        warnings);

                    certValidAtSign = lifetimeOk && keyMatchesSig;

                    if (requireSignerTrust)
                    {
                        certTrusted = ValidateCertificateChain(
                            cert,
                            signTime,
                            options.SignerTrustAnchors!,
                            options.SignerExtraCandidates,
                            options.CheckSignerRevocation,
                            warnings);
                    }
                }
                catch (Exception ex)
                {
                    warnings.Add($"Failed to parse signer certificate: {ex.Message}");
                    certValidAtSign = false;
                    if (requireSignerTrust) certTrusted = false;
                }
            }
            else if (requireSignerTrust)
            {
                warnings.Add("Signer trust anchors were provided, but snapshot contains no signer certificate.");
                certTrusted = false;
            }

            return new VerificationResult(
                LocalSignatureValid:              localOk,
                Rfc3161TokenPresent:              tsaPresent,
                Rfc3161TokenValid:                tsaOk,
                Rfc3161Timestamp:                 tsaTime,
                Rfc3161Signer:                    tsaSigner,
                SignerCertificatePresent:         certPresent,
                SignerCertificateValidAtSignTime: certValidAtSign,
                SignerCertificateNotBefore:       notBefore,
                SignerCertificateNotAfter:        notAfter,
                Warnings:                         warnings,
                SignerCertificateTrusted:         certTrusted);
        }

        private static bool ValidateCertificateChain(
            X509Certificate2            cert,
            DateTimeOffset              verificationTime,
            X509Certificate2Collection  trustAnchors,
            X509Certificate2Collection? extraCandidates,
            bool                        checkRevocation,
            List<string>                warnings)
        {
            using var chain = new X509Chain
            {
                ChainPolicy =
                {
                    RevocationMode    = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck,
                    RevocationFlag    = X509RevocationFlag.EntireChain,
                    TrustMode         = X509ChainTrustMode.CustomRootTrust,
                    VerificationFlags = X509VerificationFlags.NoFlag,
                    VerificationTime  = verificationTime.UtcDateTime,
                },
            };

            foreach (X509Certificate2 anchor in trustAnchors)
                chain.ChainPolicy.CustomTrustStore.Add(anchor);
            if (extraCandidates is not null)
                foreach (X509Certificate2 c in extraCandidates)
                    chain.ChainPolicy.ExtraStore.Add(c);

            if (!chain.Build(cert))
            {
                foreach (var status in chain.ChainStatus)
                    warnings.Add($"Signer chain status: {status.Status} — {status.StatusInformation?.Trim()}");
                return false;
            }
            return true;
        }

        private static bool VerifySignatureWithCertificate(
            byte[]             certDer,
            X509Certificate2   cert,
            string             algorithmOid,
            ReadOnlySpan<byte> canonicalData,
            ReadOnlySpan<byte> signature,
            List<string>       warnings)
        {
            var alg = SignatureAlgorithmInfo.FromOid(algorithmOid);
            if (alg is null)
            {
                warnings.Add($"Unknown signature OID {algorithmOid}; cannot verify signer certificate binding.");
                return false;
            }

            if (SignatureAlgorithmInfo.IsHybrid(alg.Value))
            {
                try
                {
                    var bcCert  = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(certDer);
                    byte[] spki = bcCert.CertificateStructure.SubjectPublicKeyInfo.GetEncoded();
                    using var hybVerifier = HybridLocalVerifier.FromSpkiDer(spki, alg.Value);
                    if (!hybVerifier.Verify(canonicalData, signature))
                    {
                        warnings.Add("Embedded signer certificate public key does not match the hybrid local signature.");
                        return false;
                    }
                    return true;
                }
                catch (Exception ex)
                {
                    warnings.Add($"Failed to verify hybrid signer certificate binding: {ex.Message}");
                    return false;
                }
            }

            if (SignatureAlgorithmInfo.IsEcdsa(alg.Value))
            {
                using var certEc = cert.GetECDsaPublicKey();
                if (certEc is null)
                {
                    warnings.Add("Signer certificate does not contain an ECDSA public key matching the signature OID.");
                    return false;
                }

                var hashAlg = alg.Value switch
                {
                    SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                    SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                    SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
                    _ => HashAlgorithmName.SHA256,
                };

                if (!certEc.VerifyData(canonicalData, signature, hashAlg, DSASignatureFormat.Rfc3279DerSequence))
                {
                    warnings.Add("Embedded signer certificate public key does not match the local signature.");
                    return false;
                }
                return true;
            }

            try
            {
                var bcCert = new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(certDer);
                var bcPub  = bcCert.GetPublicKey();
                if (!BouncyCastleLocalSigner.Verify(alg.Value, bcPub, canonicalData, signature))
                {
                    warnings.Add("Embedded signer certificate public key does not match the local signature.");
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                warnings.Add($"Failed to verify signer certificate binding: {ex.Message}");
                return false;
            }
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
                TsaHashAlgorithm   = tsaHashAlgorithm,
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
                TsaHashAlgorithm   = tsaHashAlgorithm,
                TsaExtraCandidates = tsaExtraCandidates,
            });
        }
    }

    /// <summary>Options for verifying a signed snapshot.</summary>
    public sealed class VerifyOptions
    {
        /// <summary>Optional explicit hash algorithm for the TSA token; <c>null</c> auto-detects from the token OID.</summary>
        public HashAlgorithmName?           TsaHashAlgorithm      { get; set; }
        public X509Certificate2Collection?  TsaTrustAnchors       { get; set; }
        public X509Certificate2Collection?  TsaExtraCandidates    { get; set; }
        public bool                         CheckTsaRevocation    { get; set; } = false;

        /// <summary>Optional trust anchors for validating the signer certificate chain.</summary>
        public X509Certificate2Collection?  SignerTrustAnchors    { get; set; }
        public X509Certificate2Collection?  SignerExtraCandidates { get; set; }
        public bool                         CheckSignerRevocation { get; set; } = false;
    }

}
