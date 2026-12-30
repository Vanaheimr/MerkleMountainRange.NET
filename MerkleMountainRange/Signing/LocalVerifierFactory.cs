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

            var alg = SignatureAlgorithmInfo.FromOid(signatureAlgorithmOid)
                ?? throw new NotSupportedException($"Unknown signature algorithm OID: {signatureAlgorithmOid}");

            if (!SignatureAlgorithmInfo.IsBouncyCastle(alg))
            {
                var hashAlg = alg switch
                {
                    SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                    SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                    SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
                    _ => throw new NotSupportedException($"No hash mapping for {alg}"),
                };
                return EcdsaLocalVerifier.LoadFromPem(pubKeyPemPath, hashAlg);
            }

            if (SignatureAlgorithmInfo.IsPqc(alg))
            {
                if (pqcBackend == PqcBackend.Native)
                    return NativePqcLocalVerifier.LoadFromPem(pubKeyPemPath, alg);

                if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(alg))
                {
                    try { return NativePqcLocalVerifier.LoadFromPem(pubKeyPemPath, alg); }
                    catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                    catch (CryptographicException) { /* fallback to BouncyCastle */ }
                }
            }

            return BouncyCastleLocalVerifier.LoadFromPem(pubKeyPemPath);
        }

        /// <summary>Overload without explicit OID: tries native PQC (if enabled), BouncyCastle, then ECDSA.</summary>
        public static ILocalVerifier LoadFromPem(string pubKeyPemPath, PqcBackend pqcBackend = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pubKeyPemPath);

            if (pqcBackend == PqcBackend.Native)
                return NativePqcLocalVerifier.LoadFromPem(pubKeyPemPath);

            if (pqcBackend == PqcBackend.Auto)
            {
                try { return NativePqcLocalVerifier.LoadFromPem(pubKeyPemPath); }
                catch { /* fallback */ }
            }

            try { return BouncyCastleLocalVerifier.LoadFromPem(pubKeyPemPath); }
            catch
            {
                var ec = ECDsa.Create();
                try
                {
                    ec.ImportFromPem(File.ReadAllText(pubKeyPemPath));
                    return new EcdsaLocalVerifier(ec);
                }
                catch
                {
                    ec.Dispose();
                    throw;
                }
            }
        }
    }

}
