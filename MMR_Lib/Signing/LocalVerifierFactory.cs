using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// Factory die anhand der gewünschten OID den richtigen Verifier-Pfad wählt.
/// </summary>
public static class LocalVerifierFactory
{
    /// <summary>
    /// Baut einen Verifier passend zur OID <paramref name="signatureAlgorithmOid"/>
    /// aus einer PEM-codierten Public-Key-Datei.
    /// </summary>
    public static ILocalVerifier LoadFromPem(string pubKeyPemPath, string signatureAlgorithmOid)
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

        return BouncyCastleLocalVerifier.LoadFromPem(pubKeyPemPath);
    }

    /// <summary>Variante ohne explizite OID — versucht BouncyCastle zuerst, dann ECDSA.</summary>
    public static ILocalVerifier LoadFromPem(string pubKeyPemPath)
    {
        try { return BouncyCastleLocalVerifier.LoadFromPem(pubKeyPemPath); }
        catch
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(File.ReadAllText(pubKeyPemPath));
            return new EcdsaLocalVerifier(ec);
        }
    }
}
