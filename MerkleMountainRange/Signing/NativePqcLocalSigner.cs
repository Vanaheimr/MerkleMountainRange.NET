#pragma warning disable SYSLIB5006

using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Native .NET 11 signer for Post-Quantum algorithms backed by
    /// <see cref="MLDsa"/> (FIPS 204) and <see cref="SlhDsa"/> (FIPS 205).
    /// For cross-platform fallback see <see cref="LocalSignerFactory"/> and <see cref="BouncyCastleLocalSigner"/>.
    /// </summary>
    public sealed class NativePqcLocalSigner : ILocalSigner, IDisposable
    {
        private readonly MLDsa?             _mlDsa;
        private readonly SlhDsa?            _slhDsa;
        private readonly SignatureAlgorithm _algorithm;

        public NativePqcLocalSigner(MLDsa key, byte[]? certDer = null)
        {
            ArgumentNullException.ThrowIfNull(key);
            _mlDsa         = key;
            _algorithm     = FromMlDsaAlgorithm(key.Algorithm);
            CertificateDer = certDer;
        }

        public NativePqcLocalSigner(SlhDsa key, byte[]? certDer = null)
        {
            ArgumentNullException.ThrowIfNull(key);
            _slhDsa        = key;
            _algorithm     = FromSlhDsaAlgorithm(key.Algorithm);
            CertificateDer = certDer;
        }

        public string             AlgorithmOid   => SignatureAlgorithmInfo.GetOid(_algorithm);
        public byte[]?            CertificateDer { get; }
        public SignatureAlgorithm Algorithm      => _algorithm;

        public byte[] Sign(ReadOnlySpan<byte> data)
        {
            if (_mlDsa is not null)
            {
                var sig = new byte[_mlDsa.Algorithm.SignatureSizeInBytes];
                _mlDsa.SignData(data, sig);
                return sig;
            }

            if (_slhDsa is not null)
            {
                var sig = new byte[_slhDsa.Algorithm.SignatureSizeInBytes];
                _slhDsa.SignData(data, sig);
                return sig;
            }

            throw new InvalidOperationException("Signer has no initialized key.");
        }

        public ILocalVerifier ToVerifier()
        {
            if (_mlDsa is not null)
            {
                byte[] spki = _mlDsa.ExportSubjectPublicKeyInfo();
                return new NativePqcLocalVerifier(MLDsa.ImportSubjectPublicKeyInfo(spki));
            }

            if (_slhDsa is not null)
            {
                byte[] spki = _slhDsa.ExportSubjectPublicKeyInfo();
                return new NativePqcLocalVerifier(SlhDsa.ImportSubjectPublicKeyInfo(spki));
            }

            throw new InvalidOperationException("Signer has no initialized key.");
        }

        public byte[] ExportPkcs8PrivateKey()
            => _mlDsa is not null  ? _mlDsa.ExportPkcs8PrivateKey()
             : _slhDsa is not null ? _slhDsa.ExportPkcs8PrivateKey()
             : throw new InvalidOperationException("Signer has no initialized key.");

        public byte[] ExportSubjectPublicKeyInfo()
            => _mlDsa is not null  ? _mlDsa.ExportSubjectPublicKeyInfo()
             : _slhDsa is not null ? _slhDsa.ExportSubjectPublicKeyInfo()
             : throw new InvalidOperationException("Signer has no initialized key.");

        public string ExportPrivateKeyPem()
            => _mlDsa is not null  ? _mlDsa.ExportPkcs8PrivateKeyPem()
             : _slhDsa is not null ? _slhDsa.ExportPkcs8PrivateKeyPem()
             : throw new InvalidOperationException("Signer has no initialized key.");

        public string ExportPublicKeyPem()
            => _mlDsa is not null  ? _mlDsa.ExportSubjectPublicKeyInfoPem()
             : _slhDsa is not null ? _slhDsa.ExportSubjectPublicKeyInfoPem()
             : throw new InvalidOperationException("Signer has no initialized key.");

        public static NativePqcLocalSigner FromPkcs8Der(
            ReadOnlySpan<byte>  pkcs8Der,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null)
        {
            if (expectedAlgorithm is { } alg)
            {
                if (SignatureAlgorithmInfo.IsMlDsa(alg))
                {
                    if (!MLDsa.IsSupported)
                        throw new PlatformNotSupportedException($"Native .NET MLDsa is not supported on this platform ({alg}).");
                    var key = MLDsa.ImportPkcs8PrivateKey(pkcs8Der);
                    try
                    {
                        if (FromMlDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PKCS#8 key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalSigner(key, certDer);
                    }
                    catch
                    {
                        key.Dispose();
                        throw;
                    }
                }

                if (SignatureAlgorithmInfo.IsSlhDsa(alg))
                {
                    if (!SlhDsa.IsSupported)
                        throw new PlatformNotSupportedException($"Native .NET SlhDsa is not supported on this platform ({alg}).");
                    var key = SlhDsa.ImportPkcs8PrivateKey(pkcs8Der);
                    try
                    {
                        if (FromSlhDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PKCS#8 key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalSigner(key, certDer);
                    }
                    catch
                    {
                        key.Dispose();
                        throw;
                    }
                }

                throw new ArgumentException($"{alg} is not a PQC algorithm.", nameof(expectedAlgorithm));
            }

            if (MLDsa.IsSupported)
            {
                try { return new NativePqcLocalSigner(MLDsa.ImportPkcs8PrivateKey(pkcs8Der), certDer); }
                catch (CryptographicException) { /* try SLH-DSA */ }
            }

            if (SlhDsa.IsSupported)
            {
                try { return new NativePqcLocalSigner(SlhDsa.ImportPkcs8PrivateKey(pkcs8Der), certDer); }
                catch (CryptographicException) { /* not SLH-DSA */ }
            }

            if (!MLDsa.IsSupported && !SlhDsa.IsSupported)
                throw new PlatformNotSupportedException("Native .NET PQC (MLDsa/SlhDsa) is not supported on this platform.");

            throw new InvalidDataException("Could not import PQC private key from PKCS#8 DER.");
        }

        public static NativePqcLocalSigner Generate(SignatureAlgorithm algorithm)
        {
            if (SignatureAlgorithmInfo.IsMlDsa(algorithm))
            {
                if (!MLDsa.IsSupported)
                    throw new PlatformNotSupportedException($"Native .NET MLDsa is not supported on this platform ({algorithm}).");
                return new NativePqcLocalSigner(MLDsa.GenerateKey(ToMlDsaAlgorithm(algorithm)));
            }

            if (SignatureAlgorithmInfo.IsSlhDsa(algorithm))
            {
                if (!SlhDsa.IsSupported)
                    throw new PlatformNotSupportedException($"Native .NET SlhDsa is not supported on this platform ({algorithm}).");
                return new NativePqcLocalSigner(SlhDsa.GenerateKey(ToSlhDsaAlgorithm(algorithm)));
            }

            throw new ArgumentException($"{algorithm} is not a PQC algorithm.", nameof(algorithm));
        }

        public static NativePqcLocalSigner LoadFromPem(
            string              privatePemPath,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null)
        {
            ArgumentNullException.ThrowIfNull(privatePemPath);
            return FromPem(File.ReadAllText(privatePemPath), expectedAlgorithm, certDer);
        }

        internal static NativePqcLocalSigner FromPem(
            string              pem,
            SignatureAlgorithm? expectedAlgorithm = null,
            byte[]?             certDer           = null)
        {
            if (expectedAlgorithm is { } alg)
            {
                if (SignatureAlgorithmInfo.IsMlDsa(alg))
                {
                    if (!MLDsa.IsSupported)
                        throw new PlatformNotSupportedException($"Native .NET MLDsa is not supported on this platform ({alg}).");
                    var key = MLDsa.ImportFromPem(pem);
                    try
                    {
                        if (FromMlDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PEM key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalSigner(key, certDer);
                    }
                    catch
                    {
                        key.Dispose();
                        throw;
                    }
                }

                if (SignatureAlgorithmInfo.IsSlhDsa(alg))
                {
                    if (!SlhDsa.IsSupported)
                        throw new PlatformNotSupportedException($"Native .NET SlhDsa is not supported on this platform ({alg}).");
                    var key = SlhDsa.ImportFromPem(pem);
                    try
                    {
                        if (FromSlhDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PEM key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalSigner(key, certDer);
                    }
                    catch
                    {
                        key.Dispose();
                        throw;
                    }
                }

                throw new ArgumentException($"{alg} is not a PQC algorithm.", nameof(expectedAlgorithm));
            }

            if (MLDsa.IsSupported)
            {
                try { return new NativePqcLocalSigner(MLDsa.ImportFromPem(pem), certDer); }
                catch (CryptographicException) { /* try SLH-DSA */ }
            }

            if (SlhDsa.IsSupported)
            {
                try { return new NativePqcLocalSigner(SlhDsa.ImportFromPem(pem), certDer); }
                catch (CryptographicException) { /* not SLH-DSA */ }
            }

            if (!MLDsa.IsSupported && !SlhDsa.IsSupported)
                throw new PlatformNotSupportedException("Native .NET PQC (MLDsa/SlhDsa) is not supported on this platform.");

            throw new InvalidDataException("Could not import PQC private key from PEM.");
        }

        public void Dispose()
        {
            _mlDsa?.Dispose();
            _slhDsa?.Dispose();
        }

        internal static MLDsaAlgorithm ToMlDsaAlgorithm(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.MlDsa44 => MLDsaAlgorithm.MLDsa44,
            SignatureAlgorithm.MlDsa65 => MLDsaAlgorithm.MLDsa65,
            SignatureAlgorithm.MlDsa87 => MLDsaAlgorithm.MLDsa87,
            _ => throw new ArgumentException($"{alg} is not an ML-DSA algorithm.", nameof(alg)),
        };

        internal static SignatureAlgorithm FromMlDsaAlgorithm(MLDsaAlgorithm alg)
        {
            if (alg == MLDsaAlgorithm.MLDsa44) return SignatureAlgorithm.MlDsa44;
            if (alg == MLDsaAlgorithm.MLDsa65) return SignatureAlgorithm.MlDsa65;
            if (alg == MLDsaAlgorithm.MLDsa87) return SignatureAlgorithm.MlDsa87;
            throw new NotSupportedException($"Unsupported MLDsaAlgorithm: {alg.Name}");
        }

        internal static SlhDsaAlgorithm ToSlhDsaAlgorithm(SignatureAlgorithm alg) => alg switch
        {
            SignatureAlgorithm.SlhDsaSha2_128s => SlhDsaAlgorithm.SlhDsaSha2_128s,
            SignatureAlgorithm.SlhDsaSha2_128f => SlhDsaAlgorithm.SlhDsaSha2_128f,
            SignatureAlgorithm.SlhDsaSha2_192s => SlhDsaAlgorithm.SlhDsaSha2_192s,
            SignatureAlgorithm.SlhDsaSha2_192f => SlhDsaAlgorithm.SlhDsaSha2_192f,
            SignatureAlgorithm.SlhDsaSha2_256s => SlhDsaAlgorithm.SlhDsaSha2_256s,
            SignatureAlgorithm.SlhDsaSha2_256f => SlhDsaAlgorithm.SlhDsaSha2_256f,
            _ => throw new ArgumentException($"{alg} is not an SLH-DSA algorithm.", nameof(alg)),
        };

        internal static SignatureAlgorithm FromSlhDsaAlgorithm(SlhDsaAlgorithm alg)
        {
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_128s) return SignatureAlgorithm.SlhDsaSha2_128s;
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_128f) return SignatureAlgorithm.SlhDsaSha2_128f;
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_192s) return SignatureAlgorithm.SlhDsaSha2_192s;
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_192f) return SignatureAlgorithm.SlhDsaSha2_192f;
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_256s) return SignatureAlgorithm.SlhDsaSha2_256s;
            if (alg == SlhDsaAlgorithm.SlhDsaSha2_256f) return SignatureAlgorithm.SlhDsaSha2_256f;
            throw new NotSupportedException($"Unsupported SlhDsaAlgorithm: {alg.Name}");
        }
    }

    #pragma warning restore SYSLIB5006

}
