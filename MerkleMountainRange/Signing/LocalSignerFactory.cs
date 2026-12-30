using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Factory for generating and loading local signers (ECDSA, EdDSA, PQC) with a
    /// configurable <see cref="PqcBackend"/> (native .NET with BouncyCastle fallback).
    /// </summary>
    public static class LocalSignerFactory
    {
        /// <summary>
        /// Generates a new keypair for <paramref name="algorithm"/>.
        /// For PQC algorithms, selects native .NET (<see cref="NativePqcLocalSigner"/>) or
        /// <see cref="BouncyCastleLocalSigner"/> according to <paramref name="pqcBackend"/>.
        /// </summary>
        public static ILocalSigner Generate(
            SignatureAlgorithm algorithm,
            PqcBackend         pqcBackend = PqcBackend.Auto)
        {
            if (SignatureAlgorithmInfo.IsHybrid(algorithm))
                return HybridLocalSigner.Generate(algorithm, pqcBackend);

            if (SignatureAlgorithmInfo.IsEcdsa(algorithm))
                return EcdsaLocalSigner.Generate(algorithm);

            if (SignatureAlgorithmInfo.IsPqc(algorithm))
            {
                if (pqcBackend == PqcBackend.Native)
                    return NativePqcLocalSigner.Generate(algorithm);

                if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(algorithm))
                    return NativePqcLocalSigner.Generate(algorithm);
            }

            return BouncyCastleLocalSigner.Generate(algorithm);
        }

        /// <summary>
        /// Loads a signer from a PEM private key file (ECDSA, EdDSA, PQC, or Hybrid).
        /// For PQC and Hybrid algorithms, tries the native .NET path first according to <paramref name="pqcBackend"/>
        /// and transparently falls back to BouncyCastle in <see cref="PqcBackend.Auto"/> mode.
        /// </summary>
        public static ILocalSigner LoadFromPem(
            string              privatePemPath,
            string?             publicPemPath = null,
            string?             certPemPath   = null,
            SignatureAlgorithm? algorithm     = null,
            PqcBackend          pqcBackend    = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(privatePemPath);

            // Read files up front so FileNotFoundException / DirectoryNotFoundException
            // always propagate cleanly and are never swallowed by fallback catch blocks.
            string  privatePem = File.ReadAllText(privatePemPath);
            string? publicPem  = publicPemPath is null ? null : File.ReadAllText(publicPemPath);

            byte[]? certDer = null;
            if (certPemPath is not null)
            {
                using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPemPath));
                certDer = cert.Export(X509ContentType.Cert);
            }

            if (algorithm is { } alg)
            {
                if (SignatureAlgorithmInfo.IsHybrid(alg))
                    return HybridLocalSigner.FromPem(privatePem, alg, certDer, pqcBackend);

                if (SignatureAlgorithmInfo.IsEcdsa(alg))
                    return EcdsaLocalSigner.FromPem(privatePem, HashForEcdsa(alg), certDer);

                if (SignatureAlgorithmInfo.IsPqc(alg))
                {
                    if (pqcBackend == PqcBackend.Native)
                        return NativePqcLocalSigner.FromPem(privatePem, alg, certDer);

                    if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                    {
                        try { return NativePqcLocalSigner.FromPem(privatePem, alg, certDer); }
                        catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                        catch (CryptographicException) { /* fallback to BouncyCastle */ }
                    }
                }

                return BouncyCastleLocalSigner.FromPem(privatePem, publicPem, certDer);
            }

            // Auto-detect hybrid PKCS#8 outer OID first
            if (HybridLocalSigner.TryReadPkcs8OuterOid(privatePem, out string? outerOid)
                && outerOid is not null
                && SignatureAlgorithmInfo.FromOid(outerOid) is { } detectedAlg
                && SignatureAlgorithmInfo.IsHybrid(detectedAlg))
            {
                return HybridLocalSigner.FromPem(privatePem, detectedAlg, certDer, pqcBackend);
            }

            // Without explicit algorithm: native PQC (if requested/supported) -> BouncyCastle -> ECDSA
            if (pqcBackend == PqcBackend.Native)
                return NativePqcLocalSigner.FromPem(privatePem, null, certDer);

            if (pqcBackend == PqcBackend.Auto)
            {
                try { return NativePqcLocalSigner.FromPem(privatePem, null, certDer); }
                catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or PlatformNotSupportedException)
                {
                    /* not a native PQC key or unsupported */
                }
            }

            try { return BouncyCastleLocalSigner.FromPem(privatePem, publicPem, certDer); }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException or NotSupportedException or FormatException or ArgumentException or IOException)
            {
                return EcdsaLocalSigner.FromPem(privatePem, hashAlgorithm: null, certDer: certDer);
            }
        }

        /// <summary>Exports the PKCS#8 private key of a local signer as PEM.</summary>
        public static string ExportPrivateKeyPem(ILocalSigner signer) => signer switch
        {
            HybridLocalSigner       hyb  => hyb.ExportPrivateKeyPem(),
            EcdsaLocalSigner        ec   => ec.ExportPrivateKeyPem(),
            NativePqcLocalSigner    nat  => nat.ExportPrivateKeyPem(),
            BouncyCastleLocalSigner bc   => bc.ExportPrivateKeyPem(),
            _ => throw new NotSupportedException($"Signer type {signer.GetType().Name} does not support PEM export."),
        };

        /// <summary>Exports the SPKI public key of a local signer as PEM.</summary>
        public static string ExportPublicKeyPem(ILocalSigner signer) => signer switch
        {
            HybridLocalSigner       hyb  => hyb.ExportPublicKeyPem(),
            EcdsaLocalSigner        ec   => ec.ExportPublicKeyPem(),
            NativePqcLocalSigner    nat  => nat.ExportPublicKeyPem(),
            BouncyCastleLocalSigner bc   => bc.ExportPublicKeyPem(),
            _ => throw new NotSupportedException($"Signer type {signer.GetType().Name} does not support PEM export."),
        };

        private static HashAlgorithmName HashForEcdsa(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
            SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
            SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
            _ => throw new ArgumentException($"{alg} is not an ECDSA algorithm.", nameof(alg)),
        };
    }

}
