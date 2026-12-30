using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// Factory zum Erzeugen und Laden lokaler Signer (ECDSA, EdDSA, PQC) mit
/// konfigurierbarem <see cref="PqcBackend"/> (nativ .NET mit BouncyCastle-Fallback).
/// </summary>
public static class LocalSignerFactory
{
    /// <summary>
    /// Erzeugt ein neues Schlüsselpaar für <paramref name="algorithm"/>.
    /// Bei PQC-Algorithmen wird entsprechend <paramref name="pqcBackend"/>
    /// nativ .NET (<see cref="NativePqcLocalSigner"/>) oder <see cref="BouncyCastleLocalSigner"/> verwendet.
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
    /// Lädt einen Signer aus einer PEM-Private-Key-Datei.
    /// Bei PQC-Algorithmen wird gemäß <paramref name="pqcBackend"/> zuerst der native .NET-Pfad
    /// versucht und im Modus <see cref="PqcBackend.Auto"/> transparent auf BouncyCastle zurückgefallen.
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
            using var cert = X509Certificate2.CreateFromPemFile(certPemPath);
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

        // Ohne expliziten Algorithmus: nativ PQC (falls gewünscht/unterstützt) -> BouncyCastle -> ECDSA
        if (pqcBackend == PqcBackend.Native)
            return NativePqcLocalSigner.LoadFromPem(privatePemPath, null, certDer);

        if (pqcBackend == PqcBackend.Auto)
        {
            try { return NativePqcLocalSigner.LoadFromPem(privatePemPath, null, certDer); }
            catch { /* kein nativer PQC-Key oder nicht unterstützt */ }
        }

        try { return BouncyCastleLocalSigner.LoadFromPem(privatePemPath, publicPemPath, certDer); }
        catch { return EcdsaLocalSigner.LoadFromPem(privatePemPath, certPemPath: certPemPath); }
    }

    /// <summary>Exportiert den PKCS#8 Private Key eines erzeugten lokalen Signers als PEM.</summary>
    public static string ExportPrivateKeyPem(ILocalSigner signer) => signer switch
    {
        EcdsaLocalSigner        ec   => ec.ExportPrivateKeyPem(),
        NativePqcLocalSigner    nat  => nat.ExportPrivateKeyPem(),
        BouncyCastleLocalSigner bc   => bc.ExportPrivateKeyPem(),
        _ => throw new NotSupportedException($"Signer type {signer.GetType().Name} does not support PEM export."),
    };

    /// <summary>Exportiert den SPKI Public Key eines erzeugten lokalen Signers als PEM.</summary>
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
