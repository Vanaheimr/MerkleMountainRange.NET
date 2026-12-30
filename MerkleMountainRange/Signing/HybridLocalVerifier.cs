using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Hybrid (Classical + Post-Quantum) composite verifier implementing the Vanaheimr
    /// <c>VHRHYB01</c> profile (SPEC §5.2–5.4).
    /// Both component verifiers MUST accept the signature over the domain-separated pre-image <c>M'</c>.
    /// </summary>
    public sealed class HybridLocalVerifier : ILocalVerifier, IDisposable
    {
        private readonly ILocalVerifier     _classical;
        private readonly ILocalVerifier     _pqc;
        private readonly SignatureAlgorithm _algorithm;
        private          bool               _disposed;

        public HybridLocalVerifier(
            SignatureAlgorithm algorithm,
            ILocalVerifier     classicalVerifier,
            ILocalVerifier     pqcVerifier)
        {
            ArgumentNullException.ThrowIfNull(classicalVerifier);
            ArgumentNullException.ThrowIfNull(pqcVerifier);
            if (!SignatureAlgorithmInfo.IsHybrid(algorithm))
                throw new ArgumentException($"{algorithm} is not a hybrid signature algorithm.", nameof(algorithm));

            var (expectedClassical, expectedPqc) = SignatureAlgorithmInfo.GetHybridComponents(algorithm);
            string expectedClassicalOid = SignatureAlgorithmInfo.GetOid(expectedClassical);
            string expectedPqcOid       = SignatureAlgorithmInfo.GetOid(expectedPqc);

            if (!string.Equals(classicalVerifier.AlgorithmOid, expectedClassicalOid, StringComparison.Ordinal))
                throw new ArgumentException(
                    $"Classical verifier OID {classicalVerifier.AlgorithmOid} does not match expected {expectedClassicalOid} for {algorithm}.",
                    nameof(classicalVerifier));

            if (!string.Equals(pqcVerifier.AlgorithmOid, expectedPqcOid, StringComparison.Ordinal))
                throw new ArgumentException(
                    $"PQC verifier OID {pqcVerifier.AlgorithmOid} does not match expected {expectedPqcOid} for {algorithm}.",
                    nameof(pqcVerifier));

            _algorithm = algorithm;
            _classical = classicalVerifier;
            _pqc       = pqcVerifier;
        }

        public SignatureAlgorithm Algorithm         => _algorithm;
        public string             AlgorithmOid      => SignatureAlgorithmInfo.GetOid(_algorithm);
        public ILocalVerifier     ClassicalVerifier => _classical;
        public ILocalVerifier     PqcVerifier       => _pqc;

        public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            if (!TryDecodeSignature(signature, out ReadOnlySpan<byte> sigClassical, out ReadOnlySpan<byte> sigPqc))
                return false;

            byte[] mPrime = HybridLocalSigner.BuildPreImage(AlgorithmOid, data);
            bool classicalOk = _classical.Verify(mPrime, sigClassical);
            bool pqcOk       = _pqc.Verify(mPrime, sigPqc);
            return classicalOk && pqcOk;
        }

        internal static bool TryDecodeSignature(
            ReadOnlySpan<byte>     signature,
            out ReadOnlySpan<byte> sigClassical,
            out ReadOnlySpan<byte> sigPqc)
        {
            sigClassical = default;
            sigPqc       = default;

            ReadOnlySpan<byte> magic = HybridLocalSigner.Magic;
            if (signature.Length < magic.Length + 8 || !signature[..magic.Length].SequenceEqual(magic))
                return false;

            var s = signature[magic.Length..];
            if (s.Length < 4) return false;
            uint cLenU = BinaryPrimitives.ReadUInt32BigEndian(s);
            s = s[4..];
            if (cLenU > (uint)s.Length) return false;
            int cLen = (int)cLenU;
            var cSig = s[..cLen];
            s = s[cLen..];

            if (s.Length < 4) return false;
            uint pLenU = BinaryPrimitives.ReadUInt32BigEndian(s);
            s = s[4..];
            if (pLenU != (uint)s.Length) return false; // rejects truncated OR trailing bytes
            var pSig = s;

            sigClassical = cSig;
            sigPqc       = pSig;
            return true;
        }

        public static HybridLocalVerifier LoadFromPem(
            string              publicPemPath,
            SignatureAlgorithm? expectedAlgorithm = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(publicPemPath);
            return FromPem(File.ReadAllText(publicPemPath), expectedAlgorithm, pqcBackend);
        }

        public static HybridLocalVerifier FromPem(
            string              pem,
            SignatureAlgorithm? expectedAlgorithm = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pem);
            byte[] spkiDer = HybridLocalSigner.DecodePemBlock(pem, "PUBLIC KEY");
            return FromSpkiDer(spkiDer, expectedAlgorithm, pqcBackend);
        }

        public static HybridLocalVerifier FromSpkiDer(
            ReadOnlySpan<byte>  spkiDer,
            SignatureAlgorithm? expectedAlgorithm = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            string oid;
            byte[] compositeDer;
            try
            {
                var reader = new AsnReader(spkiDer.ToArray(), AsnEncodingRules.DER);
                var seq    = reader.ReadSequence();
                reader.ThrowIfNotEmpty();

                var algSeq = seq.ReadSequence();
                oid = algSeq.ReadObjectIdentifier();
                while (algSeq.HasData)
                    algSeq.ReadEncodedValue();

                compositeDer = seq.ReadBitString(out int unusedBitCount);
                if (unusedBitCount != 0)
                    throw new InvalidDataException($"Hybrid SPKI BIT STRING must have 0 unused bits (got {unusedBitCount}).");
                seq.ThrowIfNotEmpty();
            }
            catch (AsnContentException ex)
            {
                throw new InvalidDataException($"Malformed hybrid SubjectPublicKeyInfo: {ex.Message}", ex);
            }

            var alg = SignatureAlgorithmInfo.FromOid(oid);
            if (alg is null || !SignatureAlgorithmInfo.IsHybrid(alg.Value))
                throw new InvalidDataException($"OID '{oid}' is not a supported hybrid signature algorithm.");

            if (expectedAlgorithm is { } expected && alg.Value != expected)
                throw new InvalidDataException($"Hybrid public key algorithm {alg.Value} does not match expected {expected}.");

            byte[] classicalSpki;
            byte[] pqcSpki;
            try
            {
                var compReader = new AsnReader(compositeDer, AsnEncodingRules.DER);
                var compSeq    = compReader.ReadSequence();
                compReader.ThrowIfNotEmpty();

                classicalSpki = compSeq.ReadOctetString();
                pqcSpki       = compSeq.ReadOctetString();
                compSeq.ThrowIfNotEmpty();
            }
            catch (AsnContentException ex)
            {
                throw new InvalidDataException($"Malformed CompositePublicKey: {ex.Message}", ex);
            }

            var (classicalAlg, pqcAlg) = SignatureAlgorithmInfo.GetHybridComponents(alg.Value);
            ILocalVerifier classicalVerifier = ImportComponentVerifier(classicalSpki, classicalAlg, pqcBackend);
            try
            {
                ILocalVerifier pqcVerifier = ImportComponentVerifier(pqcSpki, pqcAlg, pqcBackend);
                return new HybridLocalVerifier(alg.Value, classicalVerifier, pqcVerifier);
            }
            catch
            {
                (classicalVerifier as IDisposable)?.Dispose();
                throw;
            }
        }

        internal static bool TryReadSpkiOuterOid(ReadOnlySpan<byte> spkiDer, out string? oid)
        {
            oid = null;
            try
            {
                var reader = new AsnReader(spkiDer.ToArray(), AsnEncodingRules.DER);
                var seq    = reader.ReadSequence();
                var algSeq = seq.ReadSequence();
                oid = algSeq.ReadObjectIdentifier();
                return true;
            }
            catch (AsnContentException)
            {
                return false;
            }
        }

        internal static bool TryReadSpkiOuterOid(string pem, out string? oid)
        {
            oid = null;
            if (!HybridLocalSigner.TryDecodePemBlock(pem, "PUBLIC KEY", out byte[]? der) || der is null)
                return false;
            return TryReadSpkiOuterOid(der, out oid);
        }

        private static ILocalVerifier ImportComponentVerifier(
            ReadOnlySpan<byte> spkiDer,
            SignatureAlgorithm algorithm,
            PqcBackend         pqcBackend)
        {
            if (SignatureAlgorithmInfo.IsEcdsa(algorithm))
            {
                var hash = algorithm switch
                {
                    SignatureAlgorithm.EcdsaP256Sha256 => HashAlgorithmName.SHA256,
                    SignatureAlgorithm.EcdsaP384Sha384 => HashAlgorithmName.SHA384,
                    SignatureAlgorithm.EcdsaP521Sha512 => HashAlgorithmName.SHA512,
                    _ => throw new ArgumentException($"{algorithm} is not an ECDSA algorithm."),
                };
                return EcdsaLocalVerifier.FromSpkiDer(spkiDer, hash);
            }

            if (SignatureAlgorithmInfo.IsPqc(algorithm))
            {
                if (pqcBackend == PqcBackend.Native)
                    return NativePqcLocalVerifier.FromSpkiDer(spkiDer, algorithm);

                if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(algorithm))
                {
                    try { return NativePqcLocalVerifier.FromSpkiDer(spkiDer, algorithm); }
                    catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                    catch (CryptographicException) { /* fallback to BouncyCastle */ }
                }
            }

            var verifier = BouncyCastleLocalVerifier.FromSpkiDer(spkiDer);
            string expectedOid = SignatureAlgorithmInfo.GetOid(algorithm);
            if (!string.Equals(verifier.AlgorithmOid, expectedOid, StringComparison.Ordinal))
                throw new InvalidDataException(
                    $"Component SPKI OID {verifier.AlgorithmOid} does not match expected {expectedOid} ({algorithm}).");
            return verifier;
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            (_classical as IDisposable)?.Dispose();
            (_pqc as IDisposable)?.Dispose();
        }
    }

}
