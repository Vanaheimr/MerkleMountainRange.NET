using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Supported signature algorithms with canonical names and OIDs.
    /// </summary>
    public enum SignatureAlgorithm
    {
        EcdsaP256Sha256,
        EcdsaP384Sha384,
        EcdsaP521Sha512,

        Ed25519,
        Ed448,

        // ML-DSA (Dilithium), FIPS 204 — NIST Levels 2 / 3 / 5
        MlDsa44,
        MlDsa65,
        MlDsa87,

        // SLH-DSA (SPHINCS+), FIPS 205 — hash-based, high security, larger signatures
        SlhDsaSha2_128s,
        SlhDsaSha2_128f,
        SlhDsaSha2_192s,
        SlhDsaSha2_192f,
        SlhDsaSha2_256s,
        SlhDsaSha2_256f,
    }

    public static class SignatureAlgorithmInfo
    {
        // Classical
        public const string OidEcdsaWithSha256 = "1.2.840.10045.4.3.2";
        public const string OidEcdsaWithSha384 = "1.2.840.10045.4.3.3";
        public const string OidEcdsaWithSha512 = "1.2.840.10045.4.3.4";

        // EdDSA — RFC 8410
        public const string OidEd25519 = "1.3.101.112";
        public const string OidEd448   = "1.3.101.113";

        // FIPS 204 — ML-DSA (Module-Lattice DSA)
        public const string OidMlDsa44 = "2.16.840.1.101.3.4.3.17";
        public const string OidMlDsa65 = "2.16.840.1.101.3.4.3.18";
        public const string OidMlDsa87 = "2.16.840.1.101.3.4.3.19";

        // FIPS 205 — SLH-DSA (Stateless-Hash DSA, formerly SPHINCS+)
        public const string OidSlhDsaSha2_128s = "2.16.840.1.101.3.4.3.20";
        public const string OidSlhDsaSha2_128f = "2.16.840.1.101.3.4.3.21";
        public const string OidSlhDsaSha2_192s = "2.16.840.1.101.3.4.3.22";
        public const string OidSlhDsaSha2_192f = "2.16.840.1.101.3.4.3.23";
        public const string OidSlhDsaSha2_256s = "2.16.840.1.101.3.4.3.24";
        public const string OidSlhDsaSha2_256f = "2.16.840.1.101.3.4.3.25";

        public static string GetOid(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.EcdsaP256Sha256  => OidEcdsaWithSha256,
            SignatureAlgorithm.EcdsaP384Sha384  => OidEcdsaWithSha384,
            SignatureAlgorithm.EcdsaP521Sha512  => OidEcdsaWithSha512,
            SignatureAlgorithm.Ed25519          => OidEd25519,
            SignatureAlgorithm.Ed448            => OidEd448,
            SignatureAlgorithm.MlDsa44          => OidMlDsa44,
            SignatureAlgorithm.MlDsa65          => OidMlDsa65,
            SignatureAlgorithm.MlDsa87          => OidMlDsa87,
            SignatureAlgorithm.SlhDsaSha2_128s  => OidSlhDsaSha2_128s,
            SignatureAlgorithm.SlhDsaSha2_128f  => OidSlhDsaSha2_128f,
            SignatureAlgorithm.SlhDsaSha2_192s  => OidSlhDsaSha2_192s,
            SignatureAlgorithm.SlhDsaSha2_192f  => OidSlhDsaSha2_192f,
            SignatureAlgorithm.SlhDsaSha2_256s  => OidSlhDsaSha2_256s,
            SignatureAlgorithm.SlhDsaSha2_256f  => OidSlhDsaSha2_256f,
            _ => throw new ArgumentOutOfRangeException(nameof(alg)),
        };

        public static SignatureAlgorithm? FromOid(string oid) => oid switch
        {
            OidEcdsaWithSha256  => SignatureAlgorithm.EcdsaP256Sha256,
            OidEcdsaWithSha384  => SignatureAlgorithm.EcdsaP384Sha384,
            OidEcdsaWithSha512  => SignatureAlgorithm.EcdsaP521Sha512,
            OidEd25519          => SignatureAlgorithm.Ed25519,
            OidEd448            => SignatureAlgorithm.Ed448,
            OidMlDsa44          => SignatureAlgorithm.MlDsa44,
            OidMlDsa65          => SignatureAlgorithm.MlDsa65,
            OidMlDsa87          => SignatureAlgorithm.MlDsa87,
            OidSlhDsaSha2_128s  => SignatureAlgorithm.SlhDsaSha2_128s,
            OidSlhDsaSha2_128f  => SignatureAlgorithm.SlhDsaSha2_128f,
            OidSlhDsaSha2_192s  => SignatureAlgorithm.SlhDsaSha2_192s,
            OidSlhDsaSha2_192f  => SignatureAlgorithm.SlhDsaSha2_192f,
            OidSlhDsaSha2_256s  => SignatureAlgorithm.SlhDsaSha2_256s,
            OidSlhDsaSha2_256f  => SignatureAlgorithm.SlhDsaSha2_256f,
            _ => null,
        };

        public static bool IsBouncyCastle(SignatureAlgorithm alg) => alg is not (
            SignatureAlgorithm.EcdsaP256Sha256 or
            SignatureAlgorithm.EcdsaP384Sha384 or
            SignatureAlgorithm.EcdsaP521Sha512);

        public static bool IsMlDsa(SignatureAlgorithm alg) => alg is
            SignatureAlgorithm.MlDsa44 or
            SignatureAlgorithm.MlDsa65 or
            SignatureAlgorithm.MlDsa87;

        public static bool IsSlhDsa(SignatureAlgorithm alg) => alg is
            SignatureAlgorithm.SlhDsaSha2_128s or
            SignatureAlgorithm.SlhDsaSha2_128f or
            SignatureAlgorithm.SlhDsaSha2_192s or
            SignatureAlgorithm.SlhDsaSha2_192f or
            SignatureAlgorithm.SlhDsaSha2_256s or
            SignatureAlgorithm.SlhDsaSha2_256f;

        public static bool IsPqc(SignatureAlgorithm alg) => IsMlDsa(alg) || IsSlhDsa(alg);

        /// <summary>
        /// Returns true if the operating system natively supports the PQC algorithm via .NET
        /// (<see cref="MLDsa"/> / <see cref="SlhDsa"/>).
        /// </summary>
        public static bool IsNativePqcSupported(SignatureAlgorithm alg)
        {
#pragma warning disable SYSLIB5006
            if (IsMlDsa(alg))  return MLDsa.IsSupported;
            if (IsSlhDsa(alg)) return SlhDsa.IsSupported;
            return false;
#pragma warning restore SYSLIB5006
        }

        public static PqcBackend ParsePqcBackend(string name) => name.Trim().ToLowerInvariant() switch
        {
            "auto"                    => PqcBackend.Auto,
            "native" or "dotnet"      => PqcBackend.Native,
            "bc" or "bouncycastle"    => PqcBackend.BouncyCastle,
            _ => throw new ArgumentException($"Unknown PQC backend: {name} (expected: auto | native | bouncycastle)"),
        };

        public static SignatureAlgorithm ParseName(string name) => name.Replace("_", "-").ToLowerInvariant() switch
        {
            "ecdsa-p256" or "ecdsa-p256-sha256" => SignatureAlgorithm.EcdsaP256Sha256,
            "ecdsa-p384" or "ecdsa-p384-sha384" => SignatureAlgorithm.EcdsaP384Sha384,
            "ecdsa-p521" or "ecdsa-p521-sha512" => SignatureAlgorithm.EcdsaP521Sha512,
            "ed25519"                            => SignatureAlgorithm.Ed25519,
            "ed448"                              => SignatureAlgorithm.Ed448,
            "ml-dsa-44" or "mldsa44" or "dilithium2" => SignatureAlgorithm.MlDsa44,
            "ml-dsa-65" or "mldsa65" or "dilithium3" => SignatureAlgorithm.MlDsa65,
            "ml-dsa-87" or "mldsa87" or "dilithium5" => SignatureAlgorithm.MlDsa87,
            "slh-dsa-sha2-128s" or "sphincs-sha2-128s" => SignatureAlgorithm.SlhDsaSha2_128s,
            "slh-dsa-sha2-128f" or "sphincs-sha2-128f" => SignatureAlgorithm.SlhDsaSha2_128f,
            "slh-dsa-sha2-192s" or "sphincs-sha2-192s" => SignatureAlgorithm.SlhDsaSha2_192s,
            "slh-dsa-sha2-192f" or "sphincs-sha2-192f" => SignatureAlgorithm.SlhDsaSha2_192f,
            "slh-dsa-sha2-256s" or "sphincs-sha2-256s" => SignatureAlgorithm.SlhDsaSha2_256s,
            "slh-dsa-sha2-256f" or "sphincs-sha2-256f" => SignatureAlgorithm.SlhDsaSha2_256f,
            _ => throw new ArgumentException($"Unknown signature algorithm: {name}"),
        };
    }

}
