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
            _hashAlg   = hashAlgorithm ?? HashAlgorithmName.SHA256;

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
        {
            var ec = ECDsa.Create();
            ec.ImportFromPem(File.ReadAllText(pemPath));
            return new EcdsaLocalVerifier(ec, hashAlgorithm);
        }

        public void Dispose() => _publicKey.Dispose();
    }

}
