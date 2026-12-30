using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// ECDSA signer built on .NET <see cref="ECDsa"/>.
    /// For Ed25519/Ed448/PQC see <see cref="BouncyCastleLocalSigner"/> and <see cref="NativePqcLocalSigner"/>.
    /// </summary>
    public sealed class EcdsaLocalSigner : ILocalSigner, IDisposable
    {
        private readonly ECDsa             _key;
        private readonly HashAlgorithmName  _hashAlg;
        private readonly byte[]?            _certDer;

        public EcdsaLocalSigner(ECDsa key, HashAlgorithmName? hashAlgorithm = null, byte[]? certDer = null)
        {
            ArgumentNullException.ThrowIfNull(key);
            _key     = key;
            _hashAlg = hashAlgorithm ?? DefaultHashForKey(key);
            _certDer = certDer;

            AlgorithmOid = _hashAlg.Name switch
            {
                "SHA256" => SignatureAlgorithmInfo.OidEcdsaWithSha256,
                "SHA384" => SignatureAlgorithmInfo.OidEcdsaWithSha384,
                "SHA512" => SignatureAlgorithmInfo.OidEcdsaWithSha512,
                _        => throw new ArgumentException($"Unsupported hash {_hashAlg}."),
            };
        }

        internal static HashAlgorithmName DefaultHashForKey(ECDsa key) =>
            key.KeySize <= 256 ? HashAlgorithmName.SHA256
            : key.KeySize <= 384 ? HashAlgorithmName.SHA384
            : HashAlgorithmName.SHA512;

        public string  AlgorithmOid    { get; }
        public byte[]? CertificateDer  => _certDer;

        public byte[] Sign(ReadOnlySpan<byte> data)
            => _key.SignData(data, _hashAlg, DSASignatureFormat.Rfc3279DerSequence);

        public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => _key.VerifyData(data, signature, _hashAlg, DSASignatureFormat.Rfc3279DerSequence);

        public ILocalVerifier ToVerifier() => new EcdsaLocalVerifier(PublicKey, _hashAlg);

        public void Dispose() => _key.Dispose();

        public static EcdsaLocalSigner LoadFromPem(
            string             pemPath,
            HashAlgorithmName? hashAlgorithm = null,
            string?            certPemPath   = null)
        {
            string pem = File.ReadAllText(pemPath);
            byte[]? certDer = null;
            if (certPemPath is not null)
            {
                using var cert = X509Certificate2.CreateFromPem(File.ReadAllText(certPemPath));
                certDer = cert.Export(X509ContentType.Cert);
            }
            return FromPem(pem, hashAlgorithm, certDer);
        }

        internal static EcdsaLocalSigner FromPem(
            string             pem,
            HashAlgorithmName? hashAlgorithm = null,
            byte[]?            certDer       = null)
        {
            var ec = ECDsa.Create();
            try
            {
                ec.ImportFromPem(pem);
                return new EcdsaLocalSigner(ec, hashAlgorithm, certDer);
            }
            catch
            {
                ec.Dispose();
                throw;
            }
        }

        public static EcdsaLocalSigner FromPkcs8Der(
            ReadOnlySpan<byte> pkcs8Der,
            HashAlgorithmName? hashAlgorithm = null,
            byte[]?            certDer       = null)
        {
            var ec = ECDsa.Create();
            try
            {
                ec.ImportPkcs8PrivateKey(pkcs8Der, out int bytesRead);
                if (bytesRead != pkcs8Der.Length)
                    throw new InvalidDataException("Unexpected trailing bytes in ECDSA PKCS#8 private key.");
                return new EcdsaLocalSigner(ec, hashAlgorithm, certDer);
            }
            catch
            {
                ec.Dispose();
                throw;
            }
        }

        public static EcdsaLocalSigner Generate(SignatureAlgorithm algorithm = SignatureAlgorithm.EcdsaP256Sha256)
        {
            (ECCurve curve, HashAlgorithmName hash) = algorithm switch
            {
                SignatureAlgorithm.EcdsaP256Sha256 => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
                SignatureAlgorithm.EcdsaP384Sha384 => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
                SignatureAlgorithm.EcdsaP521Sha512 => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
                _ => throw new ArgumentException($"{algorithm} is not an ECDSA algorithm."),
            };
            return new EcdsaLocalSigner(ECDsa.Create(curve), hash);
        }

        public ECDsa PublicKey
        {
            get
            {
                var pub = ECDsa.Create();
                pub.ImportSubjectPublicKeyInfo(_key.ExportSubjectPublicKeyInfo(), out _);
                return pub;
            }
        }

        public byte[] ExportPkcs8PrivateKey()    => _key.ExportPkcs8PrivateKey();
        public byte[] ExportSubjectPublicKeyInfo() => _key.ExportSubjectPublicKeyInfo();
        public string ExportPrivateKeyPem()      => _key.ExportPkcs8PrivateKeyPem();
        public string ExportPublicKeyPem()       => _key.ExportSubjectPublicKeyInfoPem();
    }

}
