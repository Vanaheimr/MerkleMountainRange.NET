using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Factory that selects the appropriate verifier implementation for a given OID
    /// (including native .NET PQC with automatic BouncyCastle fallback).
    /// </summary>
    public static class LocalVerifierFactory
    {
        /// <summary>
        /// Creates a verifier matching <paramref name="signatureAlgorithmOid"/>
        /// from a PEM-encoded public key file.
        /// </summary>
        public static ILocalVerifier LoadFromPem(
            string     pubKeyPemPath,
            string     signatureAlgorithmOid,
            PqcBackend pqcBackend = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pubKeyPemPath);
            ArgumentNullException.ThrowIfNull(signatureAlgorithmOid);

            string pem = File.ReadAllText(pubKeyPemPath);
            return FromPem(pem, signatureAlgorithmOid, pqcBackend);
        }

        /// <summary>Creates a verifier matching <paramref name="signatureAlgorithmOid"/> from a PEM string.</summary>
        public static ILocalVerifier FromPem(
            string     pem,
            string     signatureAlgorithmOid,
            PqcBackend pqcBackend = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pem);
            ArgumentNullException.ThrowIfNull(signatureAlgorithmOid);

            var alg = SignatureAlgorithmInfo.FromOid(signatureAlgorithmOid)
                ?? throw new NotSupportedException($"Unknown signature algorithm OID: {signatureAlgorithmOid}");

            if (SignatureAlgorithmInfo.IsHybrid(alg))
                return HybridLocalVerifier.FromPem(pem, alg, pqcBackend);

            if (SignatureAlgorithmInfo.IsEcdsa(alg))
            {
                var hashAlg = alg switch
                {
                    SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                    SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                    SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
                    _ => throw new NotSupportedException($"No hash mapping for {alg}"),
                };
                return EcdsaLocalVerifier.FromPem(pem, hashAlg);
            }

            if (SignatureAlgorithmInfo.IsPqc(alg))
            {
                if (pqcBackend == PqcBackend.Native)
                    return NativePqcLocalVerifier.FromPem(pem, alg);

                if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                {
                    try { return NativePqcLocalVerifier.FromPem(pem, alg); }
                    catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                    catch (CryptographicException) { /* fallback to BouncyCastle */ }
                }
            }

            return BouncyCastleLocalVerifier.FromPem(pem);
        }

        /// <summary>Overload without explicit OID: detects Hybrid OID, then tries native PQC (if enabled), BouncyCastle, then ECDSA.</summary>
        public static ILocalVerifier LoadFromPem(string pubKeyPemPath, PqcBackend pqcBackend = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pubKeyPemPath);
            string pem = File.ReadAllText(pubKeyPemPath);
            return FromPem(pem, pqcBackend);
        }

        /// <summary>Creates a verifier from a PEM string without an explicit OID.</summary>
        public static ILocalVerifier FromPem(string pem, PqcBackend pqcBackend = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pem);

            if (HybridLocalVerifier.TryReadSpkiOuterOid(pem, out string? outerOid)
                && outerOid is not null
                && SignatureAlgorithmInfo.FromOid(outerOid) is { } detectedAlg
                && SignatureAlgorithmInfo.IsHybrid(detectedAlg))
            {
                return HybridLocalVerifier.FromPem(pem, detectedAlg, pqcBackend);
            }

            if (pqcBackend == PqcBackend.Native)
                return NativePqcLocalVerifier.FromPem(pem);

            if (pqcBackend == PqcBackend.Auto)
            {
                try { return NativePqcLocalVerifier.FromPem(pem); }
                catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or PlatformNotSupportedException)
                {
                    /* fallback */
                }
            }

            try { return BouncyCastleLocalVerifier.FromPem(pem); }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or FormatException or ArgumentException or IOException)
            {
                return EcdsaLocalVerifier.FromPem(pem);
            }
        }

        /// <summary>Creates a verifier from a DER-encoded SubjectPublicKeyInfo (SPKI).</summary>
        public static ILocalVerifier FromSpkiDer(
            ReadOnlySpan<byte> spkiDer,
            string?            signatureAlgorithmOid = null,
            PqcBackend         pqcBackend            = PqcBackend.Auto)
        {
            if (signatureAlgorithmOid is not null)
            {
                var alg = SignatureAlgorithmInfo.FromOid(signatureAlgorithmOid)
                    ?? throw new NotSupportedException($"Unknown signature algorithm OID: {signatureAlgorithmOid}");

                if (SignatureAlgorithmInfo.IsHybrid(alg))
                    return HybridLocalVerifier.FromSpkiDer(spkiDer, alg, pqcBackend);

                if (SignatureAlgorithmInfo.IsEcdsa(alg))
                {
                    var hashAlg = alg switch
                    {
                        SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                        SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                        SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
                        _ => throw new NotSupportedException($"No hash mapping for {alg}"),
                    };
                    return EcdsaLocalVerifier.FromSpkiDer(spkiDer, hashAlg);
                }

                if (SignatureAlgorithmInfo.IsPqc(alg))
                {
                    if (pqcBackend == PqcBackend.Native)
                        return NativePqcLocalVerifier.FromSpkiDer(spkiDer, alg);

                    if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                    {
                        try { return NativePqcLocalVerifier.FromSpkiDer(spkiDer, alg); }
                        catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                        catch (CryptographicException) { /* fallback to BouncyCastle */ }
                    }
                }

                return BouncyCastleLocalVerifier.FromSpkiDer(spkiDer);
            }

            if (HybridLocalVerifier.TryReadSpkiOuterOid(spkiDer, out string? outerOid)
                && outerOid is not null
                && SignatureAlgorithmInfo.FromOid(outerOid) is { } detectedAlg
                && SignatureAlgorithmInfo.IsHybrid(detectedAlg))
            {
                return HybridLocalVerifier.FromSpkiDer(spkiDer, detectedAlg, pqcBackend);
            }

            if (pqcBackend == PqcBackend.Native)
                return NativePqcLocalVerifier.FromSpkiDer(spkiDer);

            if (pqcBackend == PqcBackend.Auto)
            {
                try { return NativePqcLocalVerifier.FromSpkiDer(spkiDer); }
                catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or PlatformNotSupportedException)
                {
                    /* fallback */
                }
            }

            try { return BouncyCastleLocalVerifier.FromSpkiDer(spkiDer); }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or FormatException or ArgumentException or IOException)
            {
                return EcdsaLocalVerifier.FromSpkiDer(spkiDer);
            }
        }
    }

}
