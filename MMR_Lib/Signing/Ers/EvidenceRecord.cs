using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;

namespace Vanaheimr.Mmr.Signing.Ers;

/// <summary>
/// Evidence Record nach RFC 4998 für Long-Term-Validation.
///
/// Wir bilden den Single-Data-Object-Fall ab: jede ArchiveTimeStamp
/// timestamped genau einen Daten-Hash; <c>reducedHashtree</c>, <c>cryptoInfos</c>
/// und <c>encryptionInfo</c> bleiben leer.
///
/// Hash-Renewal (neue Chain): timestamped Wert = hash_neu( prev_chain.last_TST || originalData )
/// Time-Renewal (selbe Chain): timestamped Wert = hash( prev_TST_der )
/// </summary>
public sealed class EvidenceRecord
{
    private readonly List<ArchiveTimeStampChain> _chains;
    private readonly List<DerObjectIdentifier>   _digestAlgorithmOids;

    public EvidenceRecord(
        IReadOnlyList<ArchiveTimeStampChain> chains,
        IReadOnlyList<DerObjectIdentifier>   digestAlgorithmOids)
    {
        ArgumentNullException.ThrowIfNull(chains);
        ArgumentNullException.ThrowIfNull(digestAlgorithmOids);
        if (chains.Count != digestAlgorithmOids.Count)
            throw new ArgumentException(
                "chains.Count must match digestAlgorithmOids.Count (one OID per chain).");
        if (chains.Count == 0)
            throw new ArgumentException("Evidence record must contain at least one chain.");

        _chains              = chains.ToList();
        _digestAlgorithmOids = digestAlgorithmOids.ToList();
    }

    public IReadOnlyList<ArchiveTimeStampChain> Chains              => _chains;
    public IReadOnlyList<DerObjectIdentifier>   DigestAlgorithmOids => _digestAlgorithmOids;

    // ---------------- Konstruktion ----------------

    /// <summary>
    /// Erstellt einen EvidenceRecord aus einem bereits signierten Snapshot,
    /// der ein RFC 3161 Token enthält. Der vorhandene TST wird zum ersten ATS.
    /// </summary>
    public static EvidenceRecord FromSignedSnapshot(SignedSnapshot signed, HashAlgorithmName chainHashAlgorithm)
    {
        if (signed.Rfc3161Token is null)
            throw new InvalidOperationException("Signed snapshot has no RFC 3161 token to promote.");

        var ats   = new ArchiveTimeStamp(signed.Rfc3161Token);
        var chain = new ArchiveTimeStampChain(new List<ArchiveTimeStamp> { ats });
        return new EvidenceRecord(
            chains:              new[] { chain },
            digestAlgorithmOids: new[] { OidForHashAlg(chainHashAlgorithm) });
    }

    /// <summary>
    /// Erstellt einen EvidenceRecord direkt aus Daten plus frischem TSA-Aufruf.
    /// </summary>
    public static async Task<EvidenceRecord> CreateAsync(
        byte[]                  originalData,
        Rfc3161TimestampClient  tsa,
        HashAlgorithmName       hashAlgorithm,
        CancellationToken       cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(originalData);
        ArgumentNullException.ThrowIfNull(tsa);

        byte[] tstDer = await tsa.RequestTokenAsync(originalData, hashAlgorithm,
                                                    cancellationToken: cancellationToken)
                                 .ConfigureAwait(false);

        var ats   = new ArchiveTimeStamp(tstDer);
        var chain = new ArchiveTimeStampChain(new[] { ats });
        return new EvidenceRecord(
            chains:              new[] { chain },
            digestAlgorithmOids: new[] { OidForHashAlg(hashAlgorithm) });
    }

    // ---------------- Renewal ----------------

    /// <summary>
    /// Time-Stamp-Renewal: hash(letzter TST in der letzten Chain) wird neu gestempelt
    /// und an die letzte Chain angehängt. Algorithmus bleibt erhalten.
    /// </summary>
    public async Task<EvidenceRecord> RenewTimestampAsync(
        Rfc3161TimestampClient  tsa,
        CancellationToken       cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tsa);

        var lastChain = _chains[^1];
        var lastAts   = lastChain.ArchiveTimeStamps[^1];
        var hashAlg   = HashAlgForOid(_digestAlgorithmOids[^1]);

        byte[] newTstDer = await tsa.RequestTokenAsync(lastAts.TimeStampToken, hashAlg,
                                                       cancellationToken: cancellationToken)
                                    .ConfigureAwait(false);

        var newAts       = new ArchiveTimeStamp(newTstDer);
        var newAtsList   = lastChain.ArchiveTimeStamps.Append(newAts).ToList();
        var newLastChain = new ArchiveTimeStampChain(newAtsList);

        var newChains = _chains.ToList();
        newChains[^1] = newLastChain;
        return new EvidenceRecord(newChains, _digestAlgorithmOids);
    }

    /// <summary>
    /// Hash-Algorithm-Renewal: startet eine neue Chain mit (typischerweise stärkerem)
    /// Hash-Algorithmus.  Timestamped wird hash_new(letzter_TST || originalData).
    /// </summary>
    public async Task<EvidenceRecord> RenewHashAlgorithmAsync(
        byte[]                   originalData,
        HashAlgorithmName        newHashAlgorithm,
        Rfc3161TimestampClient   tsa,
        CancellationToken        cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(originalData);
        ArgumentNullException.ThrowIfNull(tsa);

        var lastAts = _chains[^1].ArchiveTimeStamps[^1];

        byte[] concat = new byte[lastAts.TimeStampToken.Length + originalData.Length];
        Buffer.BlockCopy(lastAts.TimeStampToken, 0, concat, 0,                            lastAts.TimeStampToken.Length);
        Buffer.BlockCopy(originalData,           0, concat, lastAts.TimeStampToken.Length, originalData.Length);

        byte[] newTstDer = await tsa.RequestTokenAsync(concat, newHashAlgorithm,
                                                       cancellationToken: cancellationToken)
                                    .ConfigureAwait(false);

        var newAts   = new ArchiveTimeStamp(newTstDer);
        var newChain = new ArchiveTimeStampChain(new[] { newAts });

        var newChains = _chains.Append(newChain).ToList();
        var newOids   = _digestAlgorithmOids.Append(OidForHashAlg(newHashAlgorithm)).ToList();
        return new EvidenceRecord(newChains, newOids);
    }

    // ---------------- Verifikation ----------------

    public sealed record VerificationDetail(
        int             ChainIndex,
        int             AtsIndex,
        DateTimeOffset  Timestamp,
        bool            Valid,
        IReadOnlyList<string> Warnings);

    /// <summary>
    /// Verifiziert die gesamte Evidence-Kette gegen die Original-Daten.
    /// Liefert true und eine Liste aller ATS-Timestamps wenn alles valide ist.
    /// </summary>
    public bool Verify(byte[] originalData, out List<VerificationDetail> details, ErsVerifyOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(originalData);
        options ??= new ErsVerifyOptions();

        details = new List<VerificationDetail>();
        byte[]? prevChainLastTst = null;

        for (int i = 0; i < _chains.Count; i++)
        {
            var chain   = _chains[i];
            var hashAlg = HashAlgForOid(_digestAlgorithmOids[i]);

            for (int j = 0; j < chain.ArchiveTimeStamps.Count; j++)
            {
                var ats = chain.ArchiveTimeStamps[j];
                var atsWarnings = new List<string>();

                byte[] expectedDataToTimestamp;
                if (i == 0 && j == 0)
                {
                    expectedDataToTimestamp = originalData;
                }
                else if (j == 0)
                {
                    expectedDataToTimestamp = new byte[prevChainLastTst!.Length + originalData.Length];
                    Buffer.BlockCopy(prevChainLastTst, 0, expectedDataToTimestamp, 0, prevChainLastTst.Length);
                    Buffer.BlockCopy(originalData,    0, expectedDataToTimestamp, prevChainLastTst.Length, originalData.Length);
                }
                else
                {
                    expectedDataToTimestamp = chain.ArchiveTimeStamps[j - 1].TimeStampToken;
                }

                bool ok = Rfc3161TimestampClient.VerifyToken(
                    tokenDer:          ats.TimeStampToken,
                    originalData:      expectedDataToTimestamp,
                    hashAlgorithm:     hashAlg,
                    timestamp:         out var ts,
                    signerCertificate: out _,
                    trustAnchors:      options.TrustAnchors,
                    extraCandidates:   options.ExtraCandidates,
                    checkRevocation:   options.CheckRevocation,
                    warnings:          atsWarnings);

                details.Add(new VerificationDetail(i, j, ts, ok, atsWarnings));
                if (!ok) return false;
            }

            prevChainLastTst = chain.ArchiveTimeStamps[^1].TimeStampToken;
        }

        return true;
    }

    // ---------------- ASN.1 I/O ----------------

    /// <summary>DER-Encoding nach RFC 4998 §4.</summary>
    public byte[] Encode()
    {
        var top = new Asn1EncodableVector
        {
            new DerInteger(1) // version v1
        };

        // digestAlgorithms SEQUENCE OF AlgorithmIdentifier
        var algsV = new Asn1EncodableVector();
        foreach (var oid in _digestAlgorithmOids)
            algsV.Add(new AlgorithmIdentifier(oid));
        top.Add(new DerSequence(algsV));

        // (Skip [0] cryptoInfos und [1] encryptionInfo)

        // archiveTimeStampSequence
        var seqV = new Asn1EncodableVector();
        foreach (var chain in _chains)
        {
            var chainV = new Asn1EncodableVector();
            foreach (var ats in chain.ArchiveTimeStamps)
            {
                // ATS SEQUENCE { timeStamp ContentInfo }
                var atsV = new Asn1EncodableVector
                {
                    Asn1Object.FromByteArray(ats.TimeStampToken)
                };
                chainV.Add(new DerSequence(atsV));
            }
            seqV.Add(new DerSequence(chainV));
        }
        top.Add(new DerSequence(seqV));

        return new DerSequence(top).GetEncoded();
    }

    public static EvidenceRecord Decode(byte[] der)
    {
        ArgumentNullException.ThrowIfNull(der);
        var seq = Asn1Sequence.GetInstance(Asn1Object.FromByteArray(der));
        if (seq.Count < 3)
            throw new InvalidDataException("EvidenceRecord SEQUENCE too short.");

        int version = ((DerInteger)seq[0]).IntValueExact;
        if (version != 1)
            throw new InvalidDataException($"Unsupported EvidenceRecord version {version}.");

        var algsAsn = Asn1Sequence.GetInstance(seq[1]);
        var oids    = new List<DerObjectIdentifier>(algsAsn.Count);
        foreach (Asn1Encodable item in algsAsn)
        {
            var algId = AlgorithmIdentifier.GetInstance(item);
            oids.Add(algId.Algorithm);
        }

        // Letztes Element ist archiveTimeStampSequence; tagged Optionals dazwischen ignorieren
        Asn1Sequence? atsSeqAsn = null;
        for (int idx = 2; idx < seq.Count; idx++)
        {
            if (seq[idx] is Asn1TaggedObject) continue;
            atsSeqAsn = Asn1Sequence.GetInstance(seq[idx]);
            break;
        }
        if (atsSeqAsn is null)
            throw new InvalidDataException("Missing archiveTimeStampSequence.");

        var chains = new List<ArchiveTimeStampChain>();
        foreach (Asn1Encodable chainAsn in atsSeqAsn)
        {
            var chainSeq = Asn1Sequence.GetInstance(chainAsn);
            var atsList  = new List<ArchiveTimeStamp>(chainSeq.Count);
            foreach (Asn1Encodable atsAsn in chainSeq)
            {
                var atsSeq = Asn1Sequence.GetInstance(atsAsn);
                byte[]? tstDer = null;
                foreach (Asn1Encodable item in atsSeq)
                {
                    if (item is Asn1TaggedObject) continue; // optional [0]/[1]/[2] überspringen
                    tstDer = item.ToAsn1Object().GetEncoded();
                    break;
                }
                if (tstDer is null)
                    throw new InvalidDataException("ATS without timestamp ContentInfo.");
                atsList.Add(new ArchiveTimeStamp(tstDer));
            }
            chains.Add(new ArchiveTimeStampChain(atsList));
        }

        if (chains.Count != oids.Count)
            throw new InvalidDataException(
                $"chain count {chains.Count} != digestAlgorithm count {oids.Count}");

        return new EvidenceRecord(chains, oids);
    }

    public        void           WriteToFile(string path)  => File.WriteAllBytes(path, Encode());
    public static EvidenceRecord ReadFromFile(string path) => Decode(File.ReadAllBytes(path));

    // ---------------- Hash-Algorithmus-Mapping ----------------

    // OIDs aus NIST CSOR / RFC 5754
    private static readonly DerObjectIdentifier OidSha256    = new("2.16.840.1.101.3.4.2.1");
    private static readonly DerObjectIdentifier OidSha384    = new("2.16.840.1.101.3.4.2.2");
    private static readonly DerObjectIdentifier OidSha512    = new("2.16.840.1.101.3.4.2.3");
    private static readonly DerObjectIdentifier OidSha3_256  = new("2.16.840.1.101.3.4.2.8");
    private static readonly DerObjectIdentifier OidSha3_384  = new("2.16.840.1.101.3.4.2.9");
    private static readonly DerObjectIdentifier OidSha3_512  = new("2.16.840.1.101.3.4.2.10");

    public static DerObjectIdentifier OidForHashAlg(HashAlgorithmName alg) => alg.Name switch
    {
        "SHA256"   => OidSha256,
        "SHA384"   => OidSha384,
        "SHA512"   => OidSha512,
        "SHA3-256" => OidSha3_256,
        "SHA3-384" => OidSha3_384,
        "SHA3-512" => OidSha3_512,
        _ => throw new NotSupportedException($"Hash {alg.Name} not supported."),
    };

    public static HashAlgorithmName HashAlgForOid(DerObjectIdentifier oid)
    {
        if (oid.Equals(OidSha256))   return HashAlgorithmName.SHA256;
        if (oid.Equals(OidSha384))   return HashAlgorithmName.SHA384;
        if (oid.Equals(OidSha512))   return HashAlgorithmName.SHA512;
        if (oid.Equals(OidSha3_256)) return new HashAlgorithmName("SHA3-256");
        if (oid.Equals(OidSha3_384)) return new HashAlgorithmName("SHA3-384");
        if (oid.Equals(OidSha3_512)) return new HashAlgorithmName("SHA3-512");
        throw new NotSupportedException($"OID {oid.Id} not mapped to a hash.");
    }
}
