using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto.Digests;

namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// HTTP client for an RFC 3161 Timestamp Authority.
    /// </summary>
    public sealed class Rfc3161TimestampClient : IDisposable
    {
        /// <summary>Maximum allowed RFC 3161 HTTP response size in bytes (4 MiB).</summary>
        public const int DefaultMaxResponseBytes = 4 * 1024 * 1024;

        private readonly Uri        _tsaUri;
        private readonly HttpClient _http;
        private readonly bool       _ownsHttp;
        private readonly int        _maxResponseBytes;

        public Rfc3161TimestampClient(Uri tsaUri, HttpClient? httpClient = null, int maxResponseBytes = DefaultMaxResponseBytes)
        {
            ArgumentNullException.ThrowIfNull(tsaUri);
            if (maxResponseBytes <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxResponseBytes), "maxResponseBytes must be positive.");
            _tsaUri           = tsaUri;
            _http             = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            _ownsHttp         = httpClient is null;
            _maxResponseBytes = maxResponseBytes;
        }

        /// <summary>
        /// Requests a timestamp token for <paramref name="data"/>.
        /// Returns the DER-encoded TimeStampToken (CMS SignedData / ContentInfo).
        /// </summary>
        public Task<byte[]> RequestTokenAsync(
            ReadOnlyMemory<byte> data,
            HashAlgorithmName    hashAlgorithm             = default,
            bool                 requestSignerCertificates = true,
            Oid?                 requestedPolicyId         = null,
            CancellationToken    cancellationToken         = default)
        {
            if (hashAlgorithm.Name is null) hashAlgorithm = HashAlgorithmName.SHA256;
            byte[] hash = HashData(data.Span, hashAlgorithm);
            return RequestTokenForHashAsync(hash, hashAlgorithm, requestSignerCertificates, requestedPolicyId, cancellationToken);
        }

        /// <summary>
        /// Requests a timestamp token directly for a precomputed hash value
        /// (e.g. a hash-tree root during RFC 4998 §5.2 hash-tree renewal).
        /// </summary>
        public async Task<byte[]> RequestTokenForHashAsync(
            ReadOnlyMemory<byte> hash,
            HashAlgorithmName    hashAlgorithm             = default,
            bool                 requestSignerCertificates = true,
            Oid?                 requestedPolicyId         = null,
            CancellationToken    cancellationToken         = default)
        {
            if (hashAlgorithm.Name is null) hashAlgorithm = HashAlgorithmName.SHA256;

            Span<byte> nonceBytes = stackalloc byte[8];
            RandomNumberGenerator.Fill(nonceBytes);
            ReadOnlyMemory<byte> nonce = nonceBytes.ToArray();

            var request = Rfc3161TimestampRequest.CreateFromHash(
                hash:                       hash,
                hashAlgorithm:              hashAlgorithm,
                requestedPolicyId:          requestedPolicyId,
                nonce:                      nonce,
                requestSignerCertificates:  requestSignerCertificates);

            byte[] reqDer = request.Encode();

            using var content = new ByteArrayContent(reqDer);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");

            using var response = await _http.PostAsync(_tsaUri, content, cancellationToken)
                                           .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            var ct = response.Content.Headers.ContentType?.MediaType;
            if (!string.Equals(ct, "application/timestamp-reply", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"TSA returned wrong content-type: {ct}");

            if (response.Content.Headers.ContentLength is { } cl && cl > _maxResponseBytes)
                throw new InvalidDataException(
                    $"TSA response Content-Length {cl} exceeds maximum allowed {_maxResponseBytes} bytes.");

            byte[] respBytes = await ReadBoundedResponseAsync(response.Content, _maxResponseBytes, cancellationToken)
                .ConfigureAwait(false);

            Rfc3161TimestampToken token = request.ProcessResponse(respBytes, out _);
            return token.AsSignedCms().Encode();
        }

        private static async Task<byte[]> ReadBoundedResponseAsync(
            HttpContent       content,
            int               maxBytes,
            CancellationToken cancellationToken)
        {
            await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var ms = new MemoryStream();
            byte[] buffer = new byte[8192];
            int totalRead = 0;

            while (true)
            {
                int n = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (n == 0) break;
                totalRead += n;
                if (totalRead > maxBytes)
                    throw new InvalidDataException(
                        $"TSA response body exceeds maximum allowed size of {maxBytes} bytes.");
                ms.Write(buffer, 0, n);
            }

            return ms.ToArray();
        }

        /// <summary>
        /// Verifies a token against the original data and (optionally) against an
        /// explicit set of trust anchors for the TSA certificate chain.
        /// When <paramref name="hashAlgorithm"/> is <c>null</c>, the hash algorithm is
        /// automatically detected from the token OID (SHA-256/384/512, SHA3-256/384/512).
        /// </summary>
        public static bool VerifyToken(
            byte[]                          tokenDer,
            ReadOnlySpan<byte>              originalData,
            HashAlgorithmName?              hashAlgorithm,
            out DateTimeOffset              timestamp,
            out X509Certificate2?           signerCertificate,
            X509Certificate2Collection?     trustAnchors    = null,
            X509Certificate2Collection?     extraCandidates = null,
            bool                            checkRevocation = false,
            IList<string>?                  warnings        = null)
        {
            timestamp         = default;
            signerCertificate = null;

            if (!Rfc3161TimestampToken.TryDecode(tokenDer, out var token, out _) || token is null)
            {
                warnings?.Add("Token decoding failed.");
                return false;
            }

            if (!ResolveEffectiveHashAlgorithm(token, hashAlgorithm, out var effectiveHash, warnings))
                return false;

            byte[] dataHash = HashData(originalData, effectiveHash);
            return VerifyDecodedTokenForHash(
                token, dataHash, effectiveHash,
                out timestamp, out signerCertificate,
                trustAnchors, extraCandidates, checkRevocation, warnings);
        }

        /// <summary>
        /// Verifies a token directly against a precomputed hash value
        /// (e.g. a hash-tree root according to RFC 4998 §4.2 / §5.2).
        /// </summary>
        public static bool VerifyTokenForHash(
            byte[]                          tokenDer,
            ReadOnlySpan<byte>              expectedHash,
            HashAlgorithmName?              hashAlgorithm,
            out DateTimeOffset              timestamp,
            out X509Certificate2?           signerCertificate,
            X509Certificate2Collection?     trustAnchors    = null,
            X509Certificate2Collection?     extraCandidates = null,
            bool                            checkRevocation = false,
            IList<string>?                  warnings        = null)
        {
            timestamp         = default;
            signerCertificate = null;

            if (!Rfc3161TimestampToken.TryDecode(tokenDer, out var token, out _) || token is null)
            {
                warnings?.Add("Token decoding failed.");
                return false;
            }

            if (!ResolveEffectiveHashAlgorithm(token, hashAlgorithm, out var effectiveHash, warnings))
                return false;

            return VerifyDecodedTokenForHash(
                token, expectedHash, effectiveHash,
                out timestamp, out signerCertificate,
                trustAnchors, extraCandidates, checkRevocation, warnings);
        }

        private static bool ResolveEffectiveHashAlgorithm(
            Rfc3161TimestampToken token,
            HashAlgorithmName?    hashAlgorithm,
            out HashAlgorithmName effectiveHash,
            IList<string>?        warnings)
        {
            if (hashAlgorithm is { Name: not null } explicitAlg)
            {
                effectiveHash = explicitAlg;
                return true;
            }
            if (TryMapHashOid(token.TokenInfo.HashAlgorithmId.Value, out effectiveHash))
                return true;

            warnings?.Add($"Unsupported hash algorithm in TSA token: {token.TokenInfo.HashAlgorithmId.Value}");
            return false;
        }

        private static bool VerifyDecodedTokenForHash(
            Rfc3161TimestampToken           token,
            ReadOnlySpan<byte>              expectedHash,
            HashAlgorithmName               effectiveHash,
            out DateTimeOffset              timestamp,
            out X509Certificate2?           signerCertificate,
            X509Certificate2Collection?     trustAnchors,
            X509Certificate2Collection?     extraCandidates,
            bool                            checkRevocation,
            IList<string>?                  warnings)
        {
            timestamp         = default;
            signerCertificate = null;

            if (!token.VerifySignatureForHash(expectedHash, effectiveHash, out signerCertificate, extraCandidates))
            {
                warnings?.Add("Token signature verification against data hash failed.");
                return false;
            }

            timestamp = token.TokenInfo.Timestamp;

            // Optional certificate chain validation against explicit trust anchors
            if (trustAnchors is not null && trustAnchors.Count > 0)
            {
                if (signerCertificate is null)
                {
                    warnings?.Add("Trust anchor check requested, but no signer certificate is embedded in token.");
                    return false;
                }

                using var chain = new X509Chain
                {
                    ChainPolicy =
                    {
                        RevocationMode    = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck,
                        RevocationFlag    = X509RevocationFlag.EntireChain,
                        TrustMode         = X509ChainTrustMode.CustomRootTrust,
                        VerificationFlags = X509VerificationFlags.NoFlag,
                        VerificationTime  = timestamp.UtcDateTime,
                    },
                };

                foreach (X509Certificate2 anchor in trustAnchors)
                    chain.ChainPolicy.CustomTrustStore.Add(anchor);
                if (extraCandidates is not null)
                    foreach (X509Certificate2 c in extraCandidates)
                        chain.ChainPolicy.ExtraStore.Add(c);

                // Also include all CMS certificates from the token in ExtraStore and dispose them afterwards
                var cmsCerts = new List<X509Certificate2>();
                try
                {
                    var cms = token.AsSignedCms();
                    foreach (X509Certificate2 c in cms.Certificates)
                    {
                        cmsCerts.Add(c);
                        chain.ChainPolicy.ExtraStore.Add(c);
                    }
                }
                catch { /* best effort */ }

                try
                {
                    if (!chain.Build(signerCertificate))
                    {
                        foreach (var status in chain.ChainStatus)
                            warnings?.Add($"Chain status: {status.Status} — {status.StatusInformation?.Trim()}");
                        signerCertificate.Dispose();
                        signerCertificate = null;
                        return false;
                    }
                }
                finally
                {
                    foreach (var c in cmsCerts)
                        c.Dispose();
                }
            }

            return true;
        }

        /// <summary>Backward-compatible overload with an explicit <see cref="HashAlgorithmName"/>.</summary>
        public static bool VerifyToken(
            byte[]                          tokenDer,
            ReadOnlySpan<byte>              originalData,
            HashAlgorithmName               hashAlgorithm,
            out DateTimeOffset              timestamp,
            out X509Certificate2?           signerCertificate,
            X509Certificate2Collection?     trustAnchors    = null,
            X509Certificate2Collection?     extraCandidates = null,
            bool                            checkRevocation = false,
            IList<string>?                  warnings        = null)
            => VerifyToken(
                tokenDer, originalData, (HashAlgorithmName?)hashAlgorithm,
                out timestamp, out signerCertificate,
                trustAnchors, extraCandidates, checkRevocation, warnings);

        /// <summary>Extracts only timestamp and signer certificate from a token without verifying against data.</summary>
        public static bool TryReadTokenInfo(
            byte[]                tokenDer,
            out DateTimeOffset    timestamp,
            out X509Certificate2? signerCertificate)
        {
            timestamp         = default;
            signerCertificate = null;
            if (!Rfc3161TimestampToken.TryDecode(tokenDer, out var token, out _) || token is null)
                return false;
            timestamp = token.TokenInfo.Timestamp;
            var signedCms = token.AsSignedCms();
            if (signedCms.SignerInfos.Count > 0)
                signerCertificate = signedCms.SignerInfos[0].Certificate;
            return true;
        }

        /// <summary>Loads a trust anchor collection from a PEM bundle file.</summary>
        public static X509Certificate2Collection LoadTrustAnchorsFromPem(string pemBundlePath)
        {
            var coll = new X509Certificate2Collection();
            coll.ImportFromPemFile(pemBundlePath);
            return coll;
        }

        /// <summary>Disposes all certificates contained in an <see cref="X509Certificate2Collection"/>.</summary>
        public static void DisposeCertificates(X509Certificate2Collection? certificates)
        {
            if (certificates is null) return;
            foreach (X509Certificate2 cert in certificates)
                cert.Dispose();
            certificates.Clear();
        }

        internal static bool TryMapHashOid(string? oid, out HashAlgorithmName alg)
        {
            switch (oid)
            {
                case "2.16.840.1.101.3.4.2.1":  alg = HashAlgorithmName.SHA256;    return true;
                case "2.16.840.1.101.3.4.2.2":  alg = HashAlgorithmName.SHA384;    return true;
                case "2.16.840.1.101.3.4.2.3":  alg = HashAlgorithmName.SHA512;    return true;
                case "2.16.840.1.101.3.4.2.8":  alg = HashAlgorithmName.SHA3_256;  return true;
                case "2.16.840.1.101.3.4.2.9":  alg = HashAlgorithmName.SHA3_384;  return true;
                case "2.16.840.1.101.3.4.2.10": alg = HashAlgorithmName.SHA3_512;  return true;
                default:                        alg = default;                      return false;
            }
        }

        internal static byte[] HashData(ReadOnlySpan<byte> data, HashAlgorithmName alg) => alg.Name switch
        {
            "SHA256"   => SHA256.HashData(data),
            "SHA384"   => SHA384.HashData(data),
            "SHA512"   => SHA512.HashData(data),
            "SHA3-256" => SHA3_256.IsSupported ? SHA3_256.HashData(data) : HashSha3BouncyCastle(data, 256),
            "SHA3-384" => SHA3_384.IsSupported ? SHA3_384.HashData(data) : HashSha3BouncyCastle(data, 384),
            "SHA3-512" => SHA3_512.IsSupported ? SHA3_512.HashData(data) : HashSha3BouncyCastle(data, 512),
            _          => throw new NotSupportedException($"Hash {alg} not supported."),
        };

        private static byte[] HashSha3BouncyCastle(ReadOnlySpan<byte> data, int bitLength)
        {
            var digest = new Sha3Digest(bitLength);
            digest.BlockUpdate(data);
            var output = new byte[digest.GetDigestSize()];
            digest.DoFinal(output, 0);
            return output;
        }

        public void Dispose()
        {
            if (_ownsHttp) _http.Dispose();
        }
    }

}
