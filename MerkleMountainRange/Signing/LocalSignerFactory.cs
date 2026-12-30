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
            if (!SignatureAlgorithmInfo.IsBouncyCastle(algorithm))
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
        /// Loads a signer from a PEM private key file.
        /// For PQC algorithms, tries the native .NET path first according to <paramref name="pqcBackend"/>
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

            byte[]? certDer = null;
            if (certPemPath is not null)
            {
                using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPemPath));
                certDer = cert.Export(X509ContentType.Cert);
            }

            if (algorithm is { } alg)
            {
                if (!SignatureAlgorithmInfo.IsBouncyCastle(alg))
                    return EcdsaLocalSigner.LoadFromPem(privatePemPath, HashForEcdsa(alg), certPemPath);

                if (SignatureAlgorithmInfo.IsPqc(alg))
                {
                    if (pqcBackend == PqcBackend.Native)
                        return NativePqcLocalSigner.LoadFromPem(privatePemPath, alg, certDer);

                    if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                    {
                        try { return NativePqcLocalSigner.LoadFromPem(privatePemPath, alg, certDer); }
                        catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                        catch (CryptographicException) { /* fallback to BouncyCastle */ }
                    }
                }

                return BouncyCastleLocalSigner.LoadFromPem(privatePemPath, publicPemPath, certDer);
            }

            // Without explicit algorithm: native PQC (if requested/supported) -> BouncyCastle -> ECDSA
            if (pqcBackend == PqcBackend.Native)
                return NativePqcLocalSigner.LoadFromPem(privatePemPath, null, certDer);

            if (pqcBackend == PqcBackend.Auto)
            {
                try { return NativePqcLocalSigner.LoadFromPem(privatePemPath, null, certDer); }
                catch { /* not a native PQC key or unsupported */ }
            }

            try { return BouncyCastleLocalSigner.LoadFromPem(privatePemPath, publicPemPath, certDer); }
            catch { return EcdsaLocalSigner.LoadFromPem(privatePemPath, certPemPath: certPemPath); }
        }

        /// <summary>Exports the PKCS#8 private key of a local signer as PEM.</summary>
        public static string ExportPrivateKeyPem(ILocalSigner signer) => signer switch
        {
            EcdsaLocalSigner        ec   => ec.ExportPrivateKeyPem(),
            NativePqcLocalSigner    nat  => nat.ExportPrivateKeyPem(),
            BouncyCastleLocalSigner bc   => bc.ExportPrivateKeyPem(),
            _ => throw new NotSupportedException($"Signer type {signer.GetType().Name} does not support PEM export."),
        };

        /// <summary>Exports the SPKI public key of a local signer as PEM.</summary>
        public static string ExportPublicKeyPem(ILocalSigner signer) => signer switch
        {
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
