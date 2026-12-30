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

        // Hybrid (Classical + Post-Quantum) composite algorithms (VHRHYB01)
        HybridEd25519MlDsa44,
        HybridEcdsaP256MlDsa44,
        HybridEd25519MlDsa65,
        HybridEcdsaP384MlDsa65,
        HybridEd448MlDsa87,
        HybridEcdsaP521MlDsa87,
        HybridEd25519SlhDsaSha2_128f,
        HybridEcdsaP256SlhDsaSha2_128f,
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

        // Hybrid (Classical + Post-Quantum) — Vanaheimr enterprise arc (VHRHYB01)
        public const string OidHybridEd25519MlDsa44          = "1.3.6.1.4.1.62850.1.1";
        public const string OidHybridEcdsaP256MlDsa44        = "1.3.6.1.4.1.62850.1.2";
        public const string OidHybridEd25519MlDsa65          = "1.3.6.1.4.1.62850.1.3";
        public const string OidHybridEcdsaP384MlDsa65        = "1.3.6.1.4.1.62850.1.4";
        public const string OidHybridEd448MlDsa87            = "1.3.6.1.4.1.62850.1.5";
        public const string OidHybridEcdsaP521MlDsa87        = "1.3.6.1.4.1.62850.1.6";
        public const string OidHybridEd25519SlhDsaSha2_128f  = "1.3.6.1.4.1.62850.1.7";
        public const string OidHybridEcdsaP256SlhDsaSha2_128f = "1.3.6.1.4.1.62850.1.8";

        public static string GetOid(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.EcdsaP256Sha256               => OidEcdsaWithSha256,
            SignatureAlgorithm.EcdsaP384Sha384               => OidEcdsaWithSha384,
            SignatureAlgorithm.EcdsaP521Sha512               => OidEcdsaWithSha512,
            SignatureAlgorithm.Ed25519                       => OidEd25519,
            SignatureAlgorithm.Ed448                         => OidEd448,
            SignatureAlgorithm.MlDsa44                       => OidMlDsa44,
            SignatureAlgorithm.MlDsa65                       => OidMlDsa65,
            SignatureAlgorithm.MlDsa87                       => OidMlDsa87,
            SignatureAlgorithm.SlhDsaSha2_128s               => OidSlhDsaSha2_128s,
            SignatureAlgorithm.SlhDsaSha2_128f               => OidSlhDsaSha2_128f,
            SignatureAlgorithm.SlhDsaSha2_192s               => OidSlhDsaSha2_192s,
            SignatureAlgorithm.SlhDsaSha2_192f               => OidSlhDsaSha2_192f,
            SignatureAlgorithm.SlhDsaSha2_256s               => OidSlhDsaSha2_256s,
            SignatureAlgorithm.SlhDsaSha2_256f               => OidSlhDsaSha2_256f,
            SignatureAlgorithm.HybridEd25519MlDsa44          => OidHybridEd25519MlDsa44,
            SignatureAlgorithm.HybridEcdsaP256MlDsa44        => OidHybridEcdsaP256MlDsa44,
            SignatureAlgorithm.HybridEd25519MlDsa65          => OidHybridEd25519MlDsa65,
            SignatureAlgorithm.HybridEcdsaP384MlDsa65        => OidHybridEcdsaP384MlDsa65,
            SignatureAlgorithm.HybridEd448MlDsa87            => OidHybridEd448MlDsa87,
            SignatureAlgorithm.HybridEcdsaP521MlDsa87        => OidHybridEcdsaP521MlDsa87,
            SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f  => OidHybridEd25519SlhDsaSha2_128f,
            SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f => OidHybridEcdsaP256SlhDsaSha2_128f,
            _ => throw new ArgumentOutOfRangeException(nameof(alg)),
        };

        public static SignatureAlgorithm? FromOid(string oid) => oid switch
        {
            OidEcdsaWithSha256               => SignatureAlgorithm.EcdsaP256Sha256,
            OidEcdsaWithSha384               => SignatureAlgorithm.EcdsaP384Sha384,
            OidEcdsaWithSha512               => SignatureAlgorithm.EcdsaP521Sha512,
            OidEd25519                       => SignatureAlgorithm.Ed25519,
            OidEd448                         => SignatureAlgorithm.Ed448,
            OidMlDsa44                       => SignatureAlgorithm.MlDsa44,
            OidMlDsa65                       => SignatureAlgorithm.MlDsa65,
            OidMlDsa87                       => SignatureAlgorithm.MlDsa87,
            OidSlhDsaSha2_128s               => SignatureAlgorithm.SlhDsaSha2_128s,
            OidSlhDsaSha2_128f               => SignatureAlgorithm.SlhDsaSha2_128f,
            OidSlhDsaSha2_192s               => SignatureAlgorithm.SlhDsaSha2_192s,
            OidSlhDsaSha2_192f               => SignatureAlgorithm.SlhDsaSha2_192f,
            OidSlhDsaSha2_256s               => SignatureAlgorithm.SlhDsaSha2_256s,
            OidSlhDsaSha2_256f               => SignatureAlgorithm.SlhDsaSha2_256f,
            OidHybridEd25519MlDsa44          => SignatureAlgorithm.HybridEd25519MlDsa44,
            OidHybridEcdsaP256MlDsa44        => SignatureAlgorithm.HybridEcdsaP256MlDsa44,
            OidHybridEd25519MlDsa65          => SignatureAlgorithm.HybridEd25519MlDsa65,
            OidHybridEcdsaP384MlDsa65        => SignatureAlgorithm.HybridEcdsaP384MlDsa65,
            OidHybridEd448MlDsa87            => SignatureAlgorithm.HybridEd448MlDsa87,
            OidHybridEcdsaP521MlDsa87        => SignatureAlgorithm.HybridEcdsaP521MlDsa87,
            OidHybridEd25519SlhDsaSha2_128f  => SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f,
            OidHybridEcdsaP256SlhDsaSha2_128f => SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f,
            _ => null,
        };

        public static bool IsEcdsa(SignatureAlgorithm alg) => alg is
            SignatureAlgorithm.EcdsaP256Sha256 or
            SignatureAlgorithm.EcdsaP384Sha384 or
            SignatureAlgorithm.EcdsaP521Sha512;

        public static bool IsHybrid(SignatureAlgorithm alg) => alg is
            SignatureAlgorithm.HybridEd25519MlDsa44 or
            SignatureAlgorithm.HybridEcdsaP256MlDsa44 or
            SignatureAlgorithm.HybridEd25519MlDsa65 or
            SignatureAlgorithm.HybridEcdsaP384MlDsa65 or
            SignatureAlgorithm.HybridEd448MlDsa87 or
            SignatureAlgorithm.HybridEcdsaP521MlDsa87 or
            SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f or
            SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f;

        public static (SignatureAlgorithm Classical, SignatureAlgorithm Pqc) GetHybridComponents(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.HybridEd25519MlDsa44          => (SignatureAlgorithm.Ed25519,         SignatureAlgorithm.MlDsa44),
            SignatureAlgorithm.HybridEcdsaP256MlDsa44        => (SignatureAlgorithm.EcdsaP256Sha256, SignatureAlgorithm.MlDsa44),
            SignatureAlgorithm.HybridEd25519MlDsa65          => (SignatureAlgorithm.Ed25519,         SignatureAlgorithm.MlDsa65),
            SignatureAlgorithm.HybridEcdsaP384MlDsa65        => (SignatureAlgorithm.EcdsaP384Sha384, SignatureAlgorithm.MlDsa65),
            SignatureAlgorithm.HybridEd448MlDsa87            => (SignatureAlgorithm.Ed448,           SignatureAlgorithm.MlDsa87),
            SignatureAlgorithm.HybridEcdsaP521MlDsa87        => (SignatureAlgorithm.EcdsaP521Sha512, SignatureAlgorithm.MlDsa87),
            SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f  => (SignatureAlgorithm.Ed25519,         SignatureAlgorithm.SlhDsaSha2_128f),
            SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f => (SignatureAlgorithm.EcdsaP256Sha256, SignatureAlgorithm.SlhDsaSha2_128f),
            _ => throw new ArgumentException($"{alg} is not a hybrid signature algorithm.", nameof(alg)),
        };

        public static bool IsBouncyCastle(SignatureAlgorithm alg) => !IsEcdsa(alg) && !IsHybrid(alg);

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
            if (IsHybrid(alg))
                return IsNativePqcSupported(GetHybridComponents(alg).Pqc);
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
            "ecdsa-p256" or "ecdsa-p256-sha256"        => SignatureAlgorithm.EcdsaP256Sha256,
            "ecdsa-p384" or "ecdsa-p384-sha384"        => SignatureAlgorithm.EcdsaP384Sha384,
            "ecdsa-p521" or "ecdsa-p521-sha512"        => SignatureAlgorithm.EcdsaP521Sha512,
            "ed25519"                                   => SignatureAlgorithm.Ed25519,
            "ed448"                                     => SignatureAlgorithm.Ed448,
            "ml-dsa-44" or "mldsa44" or "dilithium2"    => SignatureAlgorithm.MlDsa44,
            "ml-dsa-65" or "mldsa65" or "dilithium3"    => SignatureAlgorithm.MlDsa65,
            "ml-dsa-87" or "mldsa87" or "dilithium5"    => SignatureAlgorithm.MlDsa87,
            "slh-dsa-sha2-128s" or "sphincs-sha2-128s"  => SignatureAlgorithm.SlhDsaSha2_128s,
            "slh-dsa-sha2-128f" or "sphincs-sha2-128f"  => SignatureAlgorithm.SlhDsaSha2_128f,
            "slh-dsa-sha2-192s" or "sphincs-sha2-192s"  => SignatureAlgorithm.SlhDsaSha2_192s,
            "slh-dsa-sha2-192f" or "sphincs-sha2-192f"  => SignatureAlgorithm.SlhDsaSha2_192f,
            "slh-dsa-sha2-256s" or "sphincs-sha2-256s"  => SignatureAlgorithm.SlhDsaSha2_256s,
            "slh-dsa-sha2-256f" or "sphincs-sha2-256f"  => SignatureAlgorithm.SlhDsaSha2_256f,
            "hybrid-ed25519-ml-dsa-44"                  => SignatureAlgorithm.HybridEd25519MlDsa44,
            "hybrid-ecdsa-p256-ml-dsa-44"               => SignatureAlgorithm.HybridEcdsaP256MlDsa44,
            "hybrid-ed25519-ml-dsa-65"                  => SignatureAlgorithm.HybridEd25519MlDsa65,
            "hybrid-ecdsa-p384-ml-dsa-65"               => SignatureAlgorithm.HybridEcdsaP384MlDsa65,
            "hybrid-ed448-ml-dsa-87"                    => SignatureAlgorithm.HybridEd448MlDsa87,
            "hybrid-ecdsa-p521-ml-dsa-87"               => SignatureAlgorithm.HybridEcdsaP521MlDsa87,
            "hybrid-ed25519-slh-dsa-sha2-128f"          => SignatureAlgorithm.HybridEd25519SlhDsaSha2_128f,
            "hybrid-ecdsa-p256-slh-dsa-sha2-128f"       => SignatureAlgorithm.HybridEcdsaP256SlhDsaSha2_128f,
            _ => throw new ArgumentException($"Unknown signature algorithm: {name}"),
        };
    }

}
