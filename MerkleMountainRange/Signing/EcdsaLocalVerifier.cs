using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    public sealed class EcdsaLocalVerifier : ILocalVerifier, IDisposable
    {
        private readonly ECDsa             _publicKey;
        private readonly HashAlgorithmName _hashAlg;

        public EcdsaLocalVerifier(ECDsa publicKey, HashAlgorithmName? hashAlgorithm = null)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            _publicKey = publicKey;
            _hashAlg   = hashAlgorithm ?? EcdsaLocalSigner.DefaultHashForKey(publicKey);

            AlgorithmOid = _hashAlg.Name switch
            {
                "SHA256" => SignatureAlgorithmInfo.OidEcdsaWithSha256,
                "SHA384" => SignatureAlgorithmInfo.OidEcdsaWithSha384,
                "SHA512" => SignatureAlgorithmInfo.OidEcdsaWithSha512,
                _        => throw new ArgumentException($"Unsupported hash {_hashAlg}."),
            };
        }

        public string AlgorithmOid { get; }

        public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => _publicKey.VerifyData(data, signature, _hashAlg, DSASignatureFormat.Rfc3279DerSequence);

        public static EcdsaLocalVerifier LoadFromPem(string pemPath, HashAlgorithmName? hashAlgorithm = null)
            => FromPem(File.ReadAllText(pemPath), hashAlgorithm);

        internal static EcdsaLocalVerifier FromPem(string pem, HashAlgorithmName? hashAlgorithm = null)
        {
            var ec = ECDsa.Create();
            try
            {
                ec.ImportFromPem(pem);
                return new EcdsaLocalVerifier(ec, hashAlgorithm);
            }
            catch
            {
                ec.Dispose();
                throw;
            }
        }

        public static EcdsaLocalVerifier FromSpkiDer(ReadOnlySpan<byte> spkiDer, HashAlgorithmName? hashAlgorithm = null)
        {
            var ec = ECDsa.Create();
            try
            {
                ec.ImportSubjectPublicKeyInfo(spkiDer, out int bytesRead);
                if (bytesRead != spkiDer.Length)
                    throw new InvalidDataException("Unexpected trailing bytes in ECDSA SPKI public key.");
                return new EcdsaLocalVerifier(ec, hashAlgorithm);
            }
            catch
            {
                ec.Dispose();
                throw;
            }
        }

        public void Dispose() => _publicKey.Dispose();
    }

}
