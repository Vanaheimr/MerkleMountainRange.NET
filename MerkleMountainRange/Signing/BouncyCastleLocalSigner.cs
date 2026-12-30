using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Signer backed by BouncyCastle.NET.
    /// Supports EdDSA (Ed25519, Ed448) and PQC algorithms from FIPS 204 (ML-DSA)
    /// and FIPS 205 (SLH-DSA / formerly SPHINCS+).
    /// </summary>
    public sealed class BouncyCastleLocalSigner : ILocalSigner
    {
        private readonly AsymmetricCipherKeyPair _keyPair;
        private readonly SignatureAlgorithm      _algorithm;

        public BouncyCastleLocalSigner(
            AsymmetricCipherKeyPair  keyPair,
            SignatureAlgorithm       algorithm,
            byte[]?                  certDer = null)
        {
            ArgumentNullException.ThrowIfNull(keyPair);
            if (!SignatureAlgorithmInfo.IsBouncyCastle(algorithm))
                throw new ArgumentException($"{algorithm} is not supported by the BouncyCastle signer.", nameof(algorithm));

            _keyPair       = keyPair;
            _algorithm     = algorithm;
            CertificateDer = certDer;
        }

        public string                 AlgorithmOid    => SignatureAlgorithmInfo.GetOid(_algorithm);
        public byte[]?                CertificateDer  { get; }
        public SignatureAlgorithm     Algorithm       => _algorithm;
        public AsymmetricKeyParameter PublicKey       => _keyPair.Public;
        public AsymmetricKeyParameter PrivateKeyParam => _keyPair.Private;

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            ISigner signer = CreateSigner(_algorithm);
            signer.Init(true, _keyPair.Private);
            signer.BlockUpdate(data);
            return signer.GenerateSignature();
        }

        public ILocalVerifier ToVerifier() => new BouncyCastleLocalVerifier(_keyPair.Public, _algorithm);

        public static bool Verify(
            SignatureAlgorithm     algorithm,
            AsymmetricKeyParameter publicKey,
            ReadOnlySpan<byte>     data,
            ReadOnlySpan<byte>     signature)
        {
            ISigner verifier = CreateSigner(algorithm);
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(data);
            return verifier.VerifySignature(signature.ToArray());
        }

        private static ISigner CreateSigner(SignatureAlgorithm algorithm) => algorithm switch
        {
            SignatureAlgorithm.Ed25519 => new Ed25519Signer(),
            SignatureAlgorithm.Ed448   => new Ed448Signer(Array.Empty<byte>()),

            SignatureAlgorithm.MlDsa44 or
            SignatureAlgorithm.MlDsa65 or
            SignatureAlgorithm.MlDsa87 => new MLDsaSigner(MlDsaParamsFor(algorithm), deterministic: false),

            SignatureAlgorithm.SlhDsaSha2_128s or
            SignatureAlgorithm.SlhDsaSha2_128f or
            SignatureAlgorithm.SlhDsaSha2_192s or
            SignatureAlgorithm.SlhDsaSha2_192f or
            SignatureAlgorithm.SlhDsaSha2_256s or
            SignatureAlgorithm.SlhDsaSha2_256f => new SlhDsaSigner(SlhDsaParamsFor(algorithm), deterministic: false),

            _ => throw new NotSupportedException($"Algorithm {algorithm} not supported by BouncyCastle path."),
        };

        private static MLDsaParameters MlDsaParamsFor(SignatureAlgorithm algorithm) => algorithm switch
        {
            SignatureAlgorithm.MlDsa44 => MLDsaParameters.ml_dsa_44,
            SignatureAlgorithm.MlDsa65 => MLDsaParameters.ml_dsa_65,
            SignatureAlgorithm.MlDsa87 => MLDsaParameters.ml_dsa_87,
            _ => throw new ArgumentException($"{algorithm} is not ML-DSA."),
        };

        private static SlhDsaParameters SlhDsaParamsFor(SignatureAlgorithm algorithm) => algorithm switch
        {
            SignatureAlgorithm.SlhDsaSha2_128s => SlhDsaParameters.slh_dsa_sha2_128s,
            SignatureAlgorithm.SlhDsaSha2_128f => SlhDsaParameters.slh_dsa_sha2_128f,
            SignatureAlgorithm.SlhDsaSha2_192s => SlhDsaParameters.slh_dsa_sha2_192s,
            SignatureAlgorithm.SlhDsaSha2_192f => SlhDsaParameters.slh_dsa_sha2_192f,
            SignatureAlgorithm.SlhDsaSha2_256s => SlhDsaParameters.slh_dsa_sha2_256s,
            SignatureAlgorithm.SlhDsaSha2_256f => SlhDsaParameters.slh_dsa_sha2_256f,
            _ => throw new ArgumentException($"{algorithm} is not SLH-DSA."),
        };

        // ---------------- Keypair Generation ----------------

        public static BouncyCastleLocalSigner Generate(
            SignatureAlgorithm algorithm,
            SecureRandom?      random = null)
        {
            random ??= new SecureRandom();
            AsymmetricCipherKeyPair kp = algorithm switch
            {
                SignatureAlgorithm.Ed25519 => GenerateEd25519(random),
                SignatureAlgorithm.Ed448   => GenerateEd448(random),

                SignatureAlgorithm.MlDsa44 or
                SignatureAlgorithm.MlDsa65 or
                SignatureAlgorithm.MlDsa87 => GenerateMlDsa(algorithm, random),

                SignatureAlgorithm.SlhDsaSha2_128s or
                SignatureAlgorithm.SlhDsaSha2_128f or
                SignatureAlgorithm.SlhDsaSha2_192s or
                SignatureAlgorithm.SlhDsaSha2_192f or
                SignatureAlgorithm.SlhDsaSha2_256s or
                SignatureAlgorithm.SlhDsaSha2_256f => GenerateSlhDsa(algorithm, random),

                _ => throw new NotSupportedException($"{algorithm} is not generatable here."),
            };
            return new BouncyCastleLocalSigner(kp, algorithm);
        }

        private static AsymmetricCipherKeyPair GenerateEd25519(SecureRandom rnd)
        {
            var gen = new Ed25519KeyPairGenerator();
            gen.Init(new Ed25519KeyGenerationParameters(rnd));
            return gen.GenerateKeyPair();
        }

        private static AsymmetricCipherKeyPair GenerateEd448(SecureRandom rnd)
        {
            var gen = new Ed448KeyPairGenerator();
            gen.Init(new Ed448KeyGenerationParameters(rnd));
            return gen.GenerateKeyPair();
        }

        private static AsymmetricCipherKeyPair GenerateMlDsa(SignatureAlgorithm algorithm, SecureRandom rnd)
        {
            var gen = new MLDsaKeyPairGenerator();
            gen.Init(new MLDsaKeyGenerationParameters(rnd, MlDsaParamsFor(algorithm)));
            return gen.GenerateKeyPair();
        }

        private static AsymmetricCipherKeyPair GenerateSlhDsa(SignatureAlgorithm algorithm, SecureRandom rnd)
        {
            var gen = new SlhDsaKeyPairGenerator();
            gen.Init(new SlhDsaKeyGenerationParameters(rnd, SlhDsaParamsFor(algorithm)));
            return gen.GenerateKeyPair();
        }

        // ---------------- PEM / DER I/O ----------------

        public byte[] ExportPkcs8PrivateKey()
            => PrivateKeyInfoFactory.CreatePrivateKeyInfo(_keyPair.Private).GetEncoded();

        public byte[] ExportSubjectPublicKeyInfo()
            => SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(_keyPair.Public).GetEncoded();

        public string ExportPrivateKeyPem()
        {
            byte[] der = ExportPkcs8PrivateKey();
            try
            {
                using var sw = new StringWriter();
                new PemWriter(sw).WriteObject(new PemObject("PRIVATE KEY", der));
                return sw.ToString();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        public string ExportPublicKeyPem()
        {
            byte[] der = ExportSubjectPublicKeyInfo();
            using var sw = new StringWriter();
            new PemWriter(sw).WriteObject(new PemObject("PUBLIC KEY", der));
            return sw.ToString();
        }

        /// <summary>
        /// Loads a private key (PKCS#8 / "PRIVATE KEY" PEM) and attempts to derive the public key
        /// from it. If derivation is not supported for the algorithm, a public-key PEM must be passed.
        /// </summary>
        public static BouncyCastleLocalSigner LoadFromPem(string privatePemPath, string? publicPemPath = null,
                                                          byte[]? certDer = null)
            => FromPem(
                File.ReadAllText(privatePemPath),
                publicPemPath is null ? null : File.ReadAllText(publicPemPath),
                certDer);

        internal static BouncyCastleLocalSigner FromPem(
            string  privatePem,
            string? publicPem = null,
            byte[]? certDer   = null)
        {
            var privateKey = ReadPrivateKeyPemString(privatePem);
            var algorithm  = DetectAlgorithm(privateKey);

            AsymmetricKeyParameter publicKey = publicPem is not null
                ? ReadPublicKeyPemString(publicPem)
                : DerivePublicKey(privateKey)
                  ?? throw new InvalidOperationException(
                      $"Public key cannot be derived from private key for {algorithm}; pass publicPemPath.");

            return new BouncyCastleLocalSigner(
                new AsymmetricCipherKeyPair(publicKey, privateKey),
                algorithm,
                certDer);
        }

        public static BouncyCastleLocalSigner FromPkcs8Der(
            ReadOnlySpan<byte>  pkcs8Der,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null)
        {
            byte[] copy = pkcs8Der.ToArray();
            AsymmetricKeyParameter privateKey;
            try
            {
                privateKey = PrivateKeyFactory.CreateKey(copy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(copy);
            }

            var algorithm = DetectAlgorithm(privateKey);
            if (expectedAlgorithm is { } expected && algorithm != expected)
                throw new InvalidDataException($"PKCS#8 key algorithm {algorithm} does not match expected {expected}.");

            AsymmetricKeyParameter publicKey = DerivePublicKey(privateKey)
                ?? throw new InvalidOperationException(
                    $"Public key cannot be derived from private key for {algorithm}.");

            return new BouncyCastleLocalSigner(
                new AsymmetricCipherKeyPair(publicKey, privateKey),
                algorithm,
                certDer);
        }

        private static AsymmetricKeyParameter ReadPrivateKeyPemString(string pem)
        {
            using var sr = new StringReader(pem);
            var pemReader = new PemReader(sr);
            var pemObj    = pemReader.ReadPemObject() ?? throw new InvalidDataException("No PEM object found.");
            if (pemObj.Type != "PRIVATE KEY")
                throw new InvalidDataException($"Expected PRIVATE KEY PEM, got {pemObj.Type}.");
            try
            {
                return PrivateKeyFactory.CreateKey(pemObj.Content);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pemObj.Content);
            }
        }

        private static AsymmetricKeyParameter ReadPublicKeyPemString(string pem)
        {
            using var sr = new StringReader(pem);
            var pemReader = new PemReader(sr);
            var pemObj    = pemReader.ReadPemObject() ?? throw new InvalidDataException("No PEM object found.");
            if (pemObj.Type != "PUBLIC KEY")
                throw new InvalidDataException($"Expected PUBLIC KEY PEM, got {pemObj.Type}.");
            return PublicKeyFactory.CreateKey(pemObj.Content);
        }

        public static SignatureAlgorithm DetectAlgorithm(AsymmetricKeyParameter key) => key switch
        {
            Ed25519PrivateKeyParameters or Ed25519PublicKeyParameters => SignatureAlgorithm.Ed25519,
            Ed448PrivateKeyParameters   or Ed448PublicKeyParameters   => SignatureAlgorithm.Ed448,

            MLDsaPrivateKeyParameters mlPriv => MlDsaToAlg(mlPriv.Parameters),
            MLDsaPublicKeyParameters  mlPub  => MlDsaToAlg(mlPub.Parameters),

            SlhDsaPrivateKeyParameters slhPriv => SlhDsaToAlg(slhPriv.Parameters),
            SlhDsaPublicKeyParameters  slhPub  => SlhDsaToAlg(slhPub.Parameters),

            _ => throw new NotSupportedException($"Unknown key type {key.GetType().FullName}"),
        };

        private static SignatureAlgorithm MlDsaToAlg(MLDsaParameters p)
        {
            if (p == MLDsaParameters.ml_dsa_44) return SignatureAlgorithm.MlDsa44;
            if (p == MLDsaParameters.ml_dsa_65) return SignatureAlgorithm.MlDsa65;
            if (p == MLDsaParameters.ml_dsa_87) return SignatureAlgorithm.MlDsa87;
            throw new NotSupportedException($"Unknown ML-DSA parameter set {p}");
        }

        private static SignatureAlgorithm SlhDsaToAlg(SlhDsaParameters p)
        {
            if (p == SlhDsaParameters.slh_dsa_sha2_128s) return SignatureAlgorithm.SlhDsaSha2_128s;
            if (p == SlhDsaParameters.slh_dsa_sha2_128f) return SignatureAlgorithm.SlhDsaSha2_128f;
            if (p == SlhDsaParameters.slh_dsa_sha2_192s) return SignatureAlgorithm.SlhDsaSha2_192s;
            if (p == SlhDsaParameters.slh_dsa_sha2_192f) return SignatureAlgorithm.SlhDsaSha2_192f;
            if (p == SlhDsaParameters.slh_dsa_sha2_256s) return SignatureAlgorithm.SlhDsaSha2_256s;
            if (p == SlhDsaParameters.slh_dsa_sha2_256f) return SignatureAlgorithm.SlhDsaSha2_256f;
            throw new NotSupportedException($"Unknown SLH-DSA parameter set {p}");
        }

        private static AsymmetricKeyParameter? DerivePublicKey(AsymmetricKeyParameter privateKey)
        {
            return privateKey switch
            {
                Ed25519PrivateKeyParameters ed  => ed.GeneratePublicKey(),
                Ed448PrivateKeyParameters   ed4 => ed4.GeneratePublicKey(),
                MLDsaPrivateKeyParameters   ml  => ml.GetPublicKey(),
                SlhDsaPrivateKeyParameters  slh => slh.GetPublicKey(),
                _ => null,
            };
        }
    }

}
