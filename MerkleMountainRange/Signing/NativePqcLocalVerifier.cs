#pragma warning disable SYSLIB5006

using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Native .NET 11 verifier for Post-Quantum algorithms backed by
    /// <see cref="MLDsa"/> (FIPS 204) and <see cref="SlhDsa"/> (FIPS 205).
    /// </summary>
    public sealed class NativePqcLocalVerifier : ILocalVerifier, IDisposable
    {
        private readonly MLDsa?             _mlDsa;
        private readonly SlhDsa?            _slhDsa;
        private readonly SignatureAlgorithm _algorithm;

        public NativePqcLocalVerifier(MLDsa publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            _mlDsa     = publicKey;
            _algorithm = NativePqcLocalSigner.FromMlDsaAlgorithm(publicKey.Algorithm);
        }

        public NativePqcLocalVerifier(SlhDsa publicKey)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            _slhDsa    = publicKey;
            _algorithm = NativePqcLocalSigner.FromSlhDsaAlgorithm(publicKey.Algorithm);
        }

        public string             AlgorithmOid => SignatureAlgorithmInfo.GetOid(_algorithm);
        public SignatureAlgorithm Algorithm    => _algorithm;

        public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            if (_mlDsa is not null)
                return _mlDsa.VerifyData(data, signature);

            if (_slhDsa is not null)
                return _slhDsa.VerifyData(data, signature);

            return false;
        }

        public static NativePqcLocalVerifier LoadFromPem(string publicPemPath, SignatureAlgorithm? expectedAlgorithm = null)
        {
            ArgumentNullException.ThrowIfNull(publicPemPath);
            return FromPem(File.ReadAllText(publicPemPath), expectedAlgorithm);
        }

        internal static NativePqcLocalVerifier FromPem(string pem, SignatureAlgorithm? expectedAlgorithm = null)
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
                        if (NativePqcLocalSigner.FromMlDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PEM key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalVerifier(key);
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
                        if (NativePqcLocalSigner.FromSlhDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"PEM key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalVerifier(key);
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
                try { return new NativePqcLocalVerifier(MLDsa.ImportFromPem(pem)); }
                catch (CryptographicException) { /* try SLH-DSA */ }
            }

            if (SlhDsa.IsSupported)
            {
                try { return new NativePqcLocalVerifier(SlhDsa.ImportFromPem(pem)); }
                catch (CryptographicException) { /* not SLH-DSA */ }
            }

            if (!MLDsa.IsSupported && !SlhDsa.IsSupported)
                throw new PlatformNotSupportedException("Native .NET PQC (MLDsa/SlhDsa) is not supported on this platform.");

            throw new InvalidDataException("Could not import PQC public key from PEM.");
        }

        public static NativePqcLocalVerifier FromSpkiDer(ReadOnlySpan<byte> spkiDer, SignatureAlgorithm? expectedAlgorithm = null)
        {
            if (expectedAlgorithm is { } alg)
            {
                if (SignatureAlgorithmInfo.IsMlDsa(alg))
                {
                    if (!MLDsa.IsSupported)
                        throw new PlatformNotSupportedException($"Native .NET MLDsa is not supported on this platform ({alg}).");
                    var key = MLDsa.ImportSubjectPublicKeyInfo(spkiDer);
                    try
                    {
                        if (NativePqcLocalSigner.FromMlDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"SPKI key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalVerifier(key);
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
                    var key = SlhDsa.ImportSubjectPublicKeyInfo(spkiDer);
                    try
                    {
                        if (NativePqcLocalSigner.FromSlhDsaAlgorithm(key.Algorithm) != alg)
                            throw new InvalidDataException($"SPKI key algorithm {key.Algorithm.Name} does not match expected {alg}.");
                        return new NativePqcLocalVerifier(key);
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
                try { return new NativePqcLocalVerifier(MLDsa.ImportSubjectPublicKeyInfo(spkiDer)); }
                catch (CryptographicException) { /* try SLH-DSA */ }
            }

            if (SlhDsa.IsSupported)
            {
                try { return new NativePqcLocalVerifier(SlhDsa.ImportSubjectPublicKeyInfo(spkiDer)); }
                catch (CryptographicException) { /* not SLH-DSA */ }
            }

            if (!MLDsa.IsSupported && !SlhDsa.IsSupported)
                throw new PlatformNotSupportedException("Native .NET PQC (MLDsa/SlhDsa) is not supported on this platform.");

            throw new InvalidDataException("Could not import PQC public key from SPKI DER.");
        }

        public void Dispose()
        {
            _mlDsa?.Dispose();
            _slhDsa?.Dispose();
        }
    }

    #pragma warning restore SYSLIB5006

}
