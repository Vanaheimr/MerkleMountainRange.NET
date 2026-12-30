using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Hybrid (Classical + Post-Quantum) composite signer implementing the Vanaheimr
    /// <c>VHRHYB01</c> profile (SPEC §5.2–5.4).
    ///
    /// Both component signers sign the domain-separated pre-image:
    /// <code>
    ///   M' = ASCII("VHRHYB01") || uint16_be(len(hybridOid)) || ASCII(hybridOid) || SHA-512(message)
    /// </code>
    /// Wire signature layout:
    /// <code>
    ///   [8B "VHRHYB01"][4B BE classicalSigLen][sigClassical][4B BE pqcSigLen][sigPqc]
    /// </code>
    /// </summary>
    public sealed class HybridLocalSigner : ILocalSigner, IDisposable
    {
        internal static ReadOnlySpan<byte> Magic => "VHRHYB01"u8;

        private readonly ILocalSigner       _classical;
        private readonly ILocalSigner       _pqc;
        private readonly SignatureAlgorithm _algorithm;
        private          bool               _disposed;

        public HybridLocalSigner(
            SignatureAlgorithm algorithm,
            ILocalSigner       classicalSigner,
            ILocalSigner       pqcSigner,
            byte[]?            certDer = null)
        {
            ArgumentNullException.ThrowIfNull(classicalSigner);
            ArgumentNullException.ThrowIfNull(pqcSigner);
            if (!SignatureAlgorithmInfo.IsHybrid(algorithm))
                throw new ArgumentException($"{algorithm} is not a hybrid signature algorithm.", nameof(algorithm));

            var (expectedClassical, expectedPqc) = SignatureAlgorithmInfo.GetHybridComponents(algorithm);
            string expectedClassicalOid = SignatureAlgorithmInfo.GetOid(expectedClassical);
            string expectedPqcOid       = SignatureAlgorithmInfo.GetOid(expectedPqc);

            if (!string.Equals(classicalSigner.AlgorithmOid, expectedClassicalOid, StringComparison.Ordinal))
                throw new ArgumentException(
                    $"Classical signer OID {classicalSigner.AlgorithmOid} does not match expected {expectedClassicalOid} for {algorithm}.",
                    nameof(classicalSigner));

            if (!string.Equals(pqcSigner.AlgorithmOid, expectedPqcOid, StringComparison.Ordinal))
                throw new ArgumentException(
                    $"PQC signer OID {pqcSigner.AlgorithmOid} does not match expected {expectedPqcOid} for {algorithm}.",
                    nameof(pqcSigner));

            _algorithm     = algorithm;
            _classical     = classicalSigner;
            _pqc           = pqcSigner;
            CertificateDer = certDer;
        }

        public SignatureAlgorithm Algorithm       => _algorithm;
        public string             AlgorithmOid    => SignatureAlgorithmInfo.GetOid(_algorithm);
        public byte[]?            CertificateDer  { get; }
        public ILocalSigner       ClassicalSigner => _classical;
        public ILocalSigner       PqcSigner       => _pqc;

        /// <summary>
        /// Computes the VHRHYB01 domain-separated pre-image:
        /// <c>ASCII("VHRHYB01") || uint16_be(len(hybridOid)) || ASCII(hybridOid) || SHA-512(message)</c>.
        /// </summary>
        public static byte[] BuildPreImage(string hybridOid, ReadOnlySpan<byte> message)
        {
            ArgumentNullException.ThrowIfNull(hybridOid);
            byte[] oidAscii = Encoding.ASCII.GetBytes(hybridOid);
            if (oidAscii.Length > ushort.MaxValue)
                throw new ArgumentException("Hybrid OID too long.", nameof(hybridOid));

            byte[] preImage = new byte[Magic.Length + 2 + oidAscii.Length + SHA512.HashSizeInBytes];
            Span<byte> s = preImage;

            Magic.CopyTo(s);
            s = s[Magic.Length..];

            BinaryPrimitives.WriteUInt16BigEndian(s, (ushort)oidAscii.Length);
            s = s[2..];

            oidAscii.CopyTo(s);
            s = s[oidAscii.Length..];

            SHA512.HashData(message, s);
            return preImage;
        }

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] mPrime       = BuildPreImage(AlgorithmOid, data);
            byte[] sigClassical = _classical.Sign(mPrime);
            byte[] sigPqc       = _pqc.Sign(mPrime);
            return EncodeSignature(sigClassical, sigPqc);
        }

        public async ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            cancellationToken.ThrowIfCancellationRequested();

            byte[] mPrime       = BuildPreImage(AlgorithmOid, data.Span);
            byte[] sigClassical = await _classical.SignAsync(mPrime, cancellationToken).ConfigureAwait(false);
            byte[] sigPqc       = await _pqc.SignAsync(mPrime, cancellationToken).ConfigureAwait(false);
            return EncodeSignature(sigClassical, sigPqc);
        }

        public ILocalVerifier ToVerifier()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var classicalVerifier = _classical.ToVerifier();
            try
            {
                var pqcVerifier = _pqc.ToVerifier();
                return new HybridLocalVerifier(_algorithm, classicalVerifier, pqcVerifier);
            }
            catch
            {
                (classicalVerifier as IDisposable)?.Dispose();
                throw;
            }
        }

        public static HybridLocalSigner Generate(
            SignatureAlgorithm algorithm,
            PqcBackend         pqcBackend = PqcBackend.Auto)
        {
            if (!SignatureAlgorithmInfo.IsHybrid(algorithm))
                throw new ArgumentException($"{algorithm} is not a hybrid signature algorithm.", nameof(algorithm));

            var (classicalAlg, pqcAlg) = SignatureAlgorithmInfo.GetHybridComponents(algorithm);
            var classicalSigner = LocalSignerFactory.Generate(classicalAlg, pqcBackend);
            try
            {
                var pqcSigner = LocalSignerFactory.Generate(pqcAlg, pqcBackend);
                return new HybridLocalSigner(algorithm, classicalSigner, pqcSigner);
            }
            catch
            {
                (classicalSigner as IDisposable)?.Dispose();
                throw;
            }
        }

        // ---------------- PKCS#8 / SPKI Encoding (SPEC §5.4) ----------------

        public byte[] ExportPkcs8PrivateKey()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] classicalPkcs8 = ExportComponentPkcs8(_classical);
            byte[] pqcPkcs8       = Array.Empty<byte>();
            byte[] compositeDer   = Array.Empty<byte>();
            try
            {
                pqcPkcs8 = ExportComponentPkcs8(_pqc);

                var innerWriter = new AsnWriter(AsnEncodingRules.DER);
                using (innerWriter.PushSequence())
                {
                    innerWriter.WriteOctetString(classicalPkcs8);
                    innerWriter.WriteOctetString(pqcPkcs8);
                }
                compositeDer = innerWriter.Encode();

                var outerWriter = new AsnWriter(AsnEncodingRules.DER);
                using (outerWriter.PushSequence())
                {
                    outerWriter.WriteInteger(0); // PKCS#8 version v1 (0)
                    using (outerWriter.PushSequence()) // AlgorithmIdentifier
                    {
                        outerWriter.WriteObjectIdentifier(AlgorithmOid);
                    }
                    outerWriter.WriteOctetString(compositeDer);
                }
                return outerWriter.Encode();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(classicalPkcs8);
                CryptographicOperations.ZeroMemory(pqcPkcs8);
                CryptographicOperations.ZeroMemory(compositeDer);
            }
        }

        public byte[] ExportSubjectPublicKeyInfo()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] classicalSpki = ExportComponentSpki(_classical);
            byte[] pqcSpki       = ExportComponentSpki(_pqc);

            var innerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (innerWriter.PushSequence())
            {
                innerWriter.WriteOctetString(classicalSpki);
                innerWriter.WriteOctetString(pqcSpki);
            }
            byte[] compositeDer = innerWriter.Encode();

            var outerWriter = new AsnWriter(AsnEncodingRules.DER);
            using (outerWriter.PushSequence())
            {
                using (outerWriter.PushSequence()) // AlgorithmIdentifier
                {
                    outerWriter.WriteObjectIdentifier(AlgorithmOid);
                }
                outerWriter.WriteBitString(compositeDer, unusedBitCount: 0);
            }
            return outerWriter.Encode();
        }

        public string ExportPrivateKeyPem()
        {
            byte[] der = ExportPkcs8PrivateKey();
            try
            {
                return PemEncoding.WriteString("PRIVATE KEY", der);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        public string ExportPublicKeyPem()
        {
            byte[] der = ExportSubjectPublicKeyInfo();
            return PemEncoding.WriteString("PUBLIC KEY", der);
        }

        public static HybridLocalSigner LoadFromPem(
            string              privatePemPath,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(privatePemPath);
            return FromPem(File.ReadAllText(privatePemPath), expectedAlgorithm, certDer, pqcBackend);
        }

        public static HybridLocalSigner FromPem(
            string              pem,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            ArgumentNullException.ThrowIfNull(pem);
            byte[] pkcs8Der = DecodePemBlock(pem, "PRIVATE KEY");
            try
            {
                return FromPkcs8Der(pkcs8Der, expectedAlgorithm, certDer, pqcBackend);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8Der);
            }
        }

        public static HybridLocalSigner FromPkcs8Der(
            ReadOnlySpan<byte>  pkcs8Der,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null,
            PqcBackend          pqcBackend        = PqcBackend.Auto)
        {
            string oid;
            byte[] compositeDer;
            try
            {
                var reader = new AsnReader(pkcs8Der.ToArray(), AsnEncodingRules.DER);
                var seq    = reader.ReadSequence();
                reader.ThrowIfNotEmpty();

                if (!seq.TryReadInt32(out int version) || version != 0)
                    throw new InvalidDataException($"Unsupported PKCS#8 PrivateKeyInfo version {version}.");

                var algSeq = seq.ReadSequence();
                oid = algSeq.ReadObjectIdentifier();
                // Skip optional AlgorithmIdentifier parameters if present
                while (algSeq.HasData)
                    algSeq.ReadEncodedValue();

                compositeDer = seq.ReadOctetString();
                // Optional PKCS#8 trailing fields ([0] attributes, [1] publicKey) are ignored if present
            }
            catch (AsnContentException ex)
            {
                throw new InvalidDataException($"Malformed hybrid PKCS#8 PrivateKeyInfo: {ex.Message}", ex);
            }

            byte[] classicalPkcs8 = Array.Empty<byte>();
            byte[] pqcPkcs8       = Array.Empty<byte>();
            try
            {
                var alg = SignatureAlgorithmInfo.FromOid(oid);
                if (alg is null || !SignatureAlgorithmInfo.IsHybrid(alg.Value))
                    throw new InvalidDataException($"OID '{oid}' is not a supported hybrid signature algorithm.");

                if (expectedAlgorithm is { } expected && alg.Value != expected)
                    throw new InvalidDataException($"Hybrid key algorithm {alg.Value} does not match expected {expected}.");

                try
                {
                    var compReader = new AsnReader(compositeDer, AsnEncodingRules.DER);
                    var compSeq    = compReader.ReadSequence();
                    compReader.ThrowIfNotEmpty();

                    classicalPkcs8 = compSeq.ReadOctetString();
                    pqcPkcs8       = compSeq.ReadOctetString();
                    compSeq.ThrowIfNotEmpty();
                }
                catch (AsnContentException ex)
                {
                    throw new InvalidDataException($"Malformed CompositePrivateKey: {ex.Message}", ex);
                }

                var (classicalAlg, pqcAlg) = SignatureAlgorithmInfo.GetHybridComponents(alg.Value);
                ILocalSigner classicalSigner = ImportComponentSigner(classicalPkcs8, classicalAlg, pqcBackend);
                try
                {
                    ILocalSigner pqcSigner = ImportComponentSigner(pqcPkcs8, pqcAlg, pqcBackend);
                    return new HybridLocalSigner(alg.Value, classicalSigner, pqcSigner, certDer);
                }
                catch
                {
                    (classicalSigner as IDisposable)?.Dispose();
                    throw;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(compositeDer);
                CryptographicOperations.ZeroMemory(classicalPkcs8);
                CryptographicOperations.ZeroMemory(pqcPkcs8);
            }
        }

        internal static bool TryReadPkcs8OuterOid(string pem, out string? oid)
        {
            oid = null;
            if (!TryDecodePemBlock(pem, "PRIVATE KEY", out byte[]? der) || der is null)
                return false;

            try
            {
                var reader = new AsnReader(der, AsnEncodingRules.DER);
                var seq    = reader.ReadSequence();
                if (!seq.TryReadInt32(out int version) || version != 0)
                    return false;
                var algSeq = seq.ReadSequence();
                oid = algSeq.ReadObjectIdentifier();
                return true;
            }
            catch (AsnContentException)
            {
                return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        internal static byte[] DecodePemBlock(string pem, string expectedLabel)
        {
            if (!TryDecodePemBlock(pem, expectedLabel, out byte[]? der) || der is null)
                throw new InvalidDataException($"Expected PEM block '{expectedLabel}'.");
            return der;
        }

        internal static bool TryDecodePemBlock(string pem, string expectedLabel, out byte[]? der)
        {
            der = null;
            ReadOnlySpan<char> span = pem.AsSpan();
            while (PemEncoding.TryFind(span, out PemFields fields))
            {
                if (span[fields.Label].SequenceEqual(expectedLabel.AsSpan()))
                {
                    byte[] buf = new byte[fields.DecodedDataLength];
                    if (Convert.TryFromBase64Chars(span[fields.Base64Data], buf, out int written)
                        && written == fields.DecodedDataLength)
                    {
                        der = buf;
                        return true;
                    }
                    return false;
                }
                span = span[fields.Location.End..];
            }
            return false;
        }

        internal static byte[] EncodeSignature(ReadOnlySpan<byte> classicalSig, ReadOnlySpan<byte> pqcSig)
        {
            int total = checked(Magic.Length + 4 + classicalSig.Length + 4 + pqcSig.Length);
            byte[] buf = new byte[total];
            Span<byte> s = buf;

            Magic.CopyTo(s);
            s = s[Magic.Length..];

            BinaryPrimitives.WriteUInt32BigEndian(s, (uint)classicalSig.Length);
            s = s[4..];
            classicalSig.CopyTo(s);
            s = s[classicalSig.Length..];

            BinaryPrimitives.WriteUInt32BigEndian(s, (uint)pqcSig.Length);
            s = s[4..];
            pqcSig.CopyTo(s);

            return buf;
        }

        private static byte[] ExportComponentPkcs8(ILocalSigner signer) => signer switch
        {
            EcdsaLocalSigner        ec  => ec.ExportPkcs8PrivateKey(),
            NativePqcLocalSigner    nat => nat.ExportPkcs8PrivateKey(),
            BouncyCastleLocalSigner bc  => bc.ExportPkcs8PrivateKey(),
            _ => throw new NotSupportedException($"Component signer type {signer.GetType().Name} does not support PKCS#8 export."),
        };

        private static byte[] ExportComponentSpki(ILocalSigner signer) => signer switch
        {
            EcdsaLocalSigner        ec  => ec.ExportSubjectPublicKeyInfo(),
            NativePqcLocalSigner    nat => nat.ExportSubjectPublicKeyInfo(),
            BouncyCastleLocalSigner bc  => bc.ExportSubjectPublicKeyInfo(),
            _ => throw new NotSupportedException($"Component signer type {signer.GetType().Name} does not support SPKI export."),
        };

        private static ILocalSigner ImportComponentSigner(
            ReadOnlySpan<byte> pkcs8Der,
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
                return EcdsaLocalSigner.FromPkcs8Der(pkcs8Der, hash);
            }

            if (SignatureAlgorithmInfo.IsPqc(algorithm))
            {
                if (pqcBackend == PqcBackend.Native)
                    return NativePqcLocalSigner.FromPkcs8Der(pkcs8Der, algorithm);

                if (pqcBackend == PqcBackend.Auto && SignatureAlgorithmInfo.IsNativePqcSupported(algorithm))
                {
                    try { return NativePqcLocalSigner.FromPkcs8Der(pkcs8Der, algorithm); }
                    catch (PlatformNotSupportedException) { /* fallback to BouncyCastle */ }
                    catch (CryptographicException) { /* fallback to BouncyCastle */ }
                }
            }

            return BouncyCastleLocalSigner.FromPkcs8Der(pkcs8Der, algorithm);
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
