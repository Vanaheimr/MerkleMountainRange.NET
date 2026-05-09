using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// HTTP-Client für eine RFC 3161 Timestamp Authority.
/// </summary>
public sealed class Rfc3161TimestampClient : IDisposable
{
    private readonly Uri        _tsaUri;
    private readonly HttpClient _http;
    private readonly bool       _ownsHttp;

    public Rfc3161TimestampClient(Uri tsaUri, HttpClient? httpClient = null)
    {
        ArgumentNullException.ThrowIfNull(tsaUri);
        _tsaUri   = tsaUri;
        _http     = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        _ownsHttp = httpClient is null;
    }

    /// <summary>
    /// Fordert ein Timestamp-Token für <paramref name="data"/> an.
    /// Liefert das DER-codierte TimeStampToken (CMS SignedData / ContentInfo).
    /// </summary>
    public async Task<byte[]> RequestTokenAsync(
        ReadOnlyMemory<byte> data,
        HashAlgorithmName    hashAlgorithm             = default,
        bool                 requestSignerCertificates = true,
        Oid?                 requestedPolicyId         = null,
        CancellationToken    cancellationToken         = default)
    {
        if (hashAlgorithm.Name is null) hashAlgorithm = HashAlgorithmName.SHA256;

        byte[] hash = HashData(data.Span, hashAlgorithm);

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
        if (ct != "application/timestamp-reply")
            throw new InvalidDataException($"TSA returned wrong content-type: {ct}");

        byte[] respBytes = await response.Content.ReadAsByteArrayAsync(cancellationToken)
                                                 .ConfigureAwait(false);

        Rfc3161TimestampToken token = request.ProcessResponse(respBytes, out _);
        return token.AsSignedCms().Encode();
    }

    /// <summary>
    /// Verifiziert ein Token gegen die Original-Daten und (optional) gegen einen
    /// expliziten Trust-Anchor-Set für die TSA-Zertifikatskette.
    /// </summary>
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
    {
        timestamp         = default;
        signerCertificate = null;

        if (!Rfc3161TimestampToken.TryDecode(tokenDer, out var token, out _) || token is null)
        {
            warnings?.Add("Token-Decoding fehlgeschlagen.");
            return false;
        }

        byte[] dataHash = HashData(originalData, hashAlgorithm);

        if (!token.VerifySignatureForHash(dataHash, hashAlgorithm, out signerCertificate, extraCandidates))
        {
            warnings?.Add("Token-Signaturprüfung gegen Daten-Hash fehlgeschlagen.");
            return false;
        }

        timestamp = token.TokenInfo.Timestamp;

        // Optionale Cert-Chain-Validierung gegen explizite Trust-Anchors
        if (trustAnchors is not null && trustAnchors.Count > 0)
        {
            if (signerCertificate is null)
            {
                warnings?.Add("Trust-Anchor-Prüfung verlangt, aber kein Signer-Cert im Token.");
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

            // Auch alle CMS-Certs aus dem Token in den ExtraStore packen
            try
            {
                var cms = token.AsSignedCms();
                foreach (X509Certificate2 c in cms.Certificates)
                    chain.ChainPolicy.ExtraStore.Add(c);
            }
            catch { /* best effort */ }

            if (!chain.Build(signerCertificate))
            {
                foreach (var status in chain.ChainStatus)
                    warnings?.Add($"Chain status: {status.Status} — {status.StatusInformation?.Trim()}");
                return false;
            }
        }

        return true;
    }

    /// <summary>Liefert nur den Timestamp und Signer aus einem Token (ohne Verify gegen Daten).</summary>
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

    /// <summary>Lädt eine Trust-Anchor-Sammlung aus einer PEM-Bundle-Datei.</summary>
    public static X509Certificate2Collection LoadTrustAnchorsFromPem(string pemBundlePath)
    {
        var coll = new X509Certificate2Collection();
        coll.ImportFromPemFile(pemBundlePath);
        return coll;
    }

    private static byte[] HashData(ReadOnlySpan<byte> data, HashAlgorithmName alg) => alg.Name switch
    {
        "SHA256" => SHA256.HashData(data),
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        _        => throw new NotSupportedException($"Hash {alg} not supported."),
    };

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
