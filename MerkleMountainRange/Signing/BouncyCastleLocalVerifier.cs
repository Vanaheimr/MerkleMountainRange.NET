using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace Vanaheimr.Mmr.Signing
{

    public sealed class BouncyCastleLocalVerifier : ILocalVerifier
    {
        private readonly AsymmetricKeyParameter _publicKey;
        private readonly SignatureAlgorithm     _algorithm;

        public BouncyCastleLocalVerifier(AsymmetricKeyParameter publicKey, SignatureAlgorithm algorithm)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            if (!SignatureAlgorithmInfo.IsBouncyCastle(algorithm))
                throw new ArgumentException($"{algorithm} is not supported by the BouncyCastle verifier.", nameof(algorithm));

            _publicKey = publicKey;
            _algorithm = algorithm;
        }

        public string AlgorithmOid => SignatureAlgorithmInfo.GetOid(_algorithm);

        public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
            => BouncyCastleLocalSigner.Verify(_algorithm, _publicKey, data, signature);

        public static BouncyCastleLocalVerifier LoadFromPem(string pemPath)
        {
            using var sr = new StreamReader(pemPath);
            var pemReader = new PemReader(sr);
            var pemObj    = pemReader.ReadPemObject() ?? throw new InvalidDataException($"No PEM in {pemPath}.");
            if (pemObj.Type != "PUBLIC KEY")
                throw new InvalidDataException($"Expected PUBLIC KEY in {pemPath}, got {pemObj.Type}.");

            var key = PublicKeyFactory.CreateKey(pemObj.Content);
            var alg = BouncyCastleLocalSigner.DetectAlgorithm(key);
            return new BouncyCastleLocalVerifier(key, alg);
        }
    }

}
