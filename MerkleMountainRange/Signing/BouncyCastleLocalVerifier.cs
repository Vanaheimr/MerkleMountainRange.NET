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
            => FromPem(File.ReadAllText(pemPath));

        internal static BouncyCastleLocalVerifier FromPem(string pem)
        {
            using var sr = new StringReader(pem);
            var pemReader = new PemReader(sr);
            var pemObj    = pemReader.ReadPemObject() ?? throw new InvalidDataException("No PEM object found.");
            if (pemObj.Type != "PUBLIC KEY")
                throw new InvalidDataException($"Expected PUBLIC KEY PEM, got {pemObj.Type}.");

            return FromSpkiDer(pemObj.Content);
        }

        public static BouncyCastleLocalVerifier FromSpkiDer(ReadOnlySpan<byte> spkiDer)
        {
            var key = PublicKeyFactory.CreateKey(spkiDer.ToArray());
            var alg = BouncyCastleLocalSigner.DetectAlgorithm(key);
            return new BouncyCastleLocalVerifier(key, alg);
        }
    }

}
