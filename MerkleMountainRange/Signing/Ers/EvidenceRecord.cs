using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Org.BouncyCastle.Asn1;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;

namespace Vanaheimr.Mmr.Signing.Ers
{

    /// <summary>
    /// Standards-compliant Evidence Record according to RFC 4998 for long-term validation:
    /// <list type="bullet">
    ///   <item>Time-stamp renewal (RFC 4998 §5.1): timestamps <c>H(prev_TST_der)</c>.</item>
    ///   <item>Hash-tree renewal (RFC 4998 §5.2): computes <c>h_seq = H_new(DER(prevArchiveTimeStampSequence))</c>
    ///   and <c>h_data = H_new(originalData)</c>, stores them as a binary-sorted <c>PartialHashtree</c>
    ///   in <c>reducedHashtree [2]</c>, and timestamps the root hash
    ///   <c>H_new(sort(h_data, h_seq)[0] || sort(h_data, h_seq)[1])</c>.</item>
    /// </list>
    /// </summary>
    public sealed class EvidenceRecord
    {
        private readonly List<ArchiveTimeStampChain> _chains;
        private readonly List<DerObjectIdentifier>   _chainDigestOids;

        public EvidenceRecord(
            IReadOnlyList<ArchiveTimeStampChain> chains,
            IReadOnlyList<DerObjectIdentifier>   digestAlgorithmOids)
        {
            ArgumentNullException.ThrowIfNull(chains);
            ArgumentNullException.ThrowIfNull(digestAlgorithmOids);
            if (chains.Count == 0)
                throw new ArgumentException("Evidence record must contain at least one chain.");
            if (chains.Count != digestAlgorithmOids.Count)
                throw new ArgumentException(
                    "chains.Count must match digestAlgorithmOids.Count (one OID per chain).");

            for (int i = 0; i < chains.Count; i++)
            {
                if (chains[i].ArchiveTimeStamps.Count == 0)
                    throw new ArgumentException($"Evidence record chain {i} must contain at least one ATS.");

                var chainOid = digestAlgorithmOids[i];
                for (int j = 0; j < chains[i].ArchiveTimeStamps.Count; j++)
                {
                    var atsOid = chains[i].ArchiveTimeStamps[j].DigestAlgorithmOid;
                    if (atsOid is not null && !atsOid.Equals(chainOid))
                        throw new ArgumentException(
                            $"ATS [{i}][{j}] digest algorithm {atsOid.Id} does not match chain digest algorithm {chainOid.Id}.");
                }
            }

            _chains          = chains.ToList();
            _chainDigestOids = digestAlgorithmOids.ToList();
        }

        public IReadOnlyList<ArchiveTimeStampChain> Chains              => _chains;
        public IReadOnlyList<DerObjectIdentifier>   DigestAlgorithmOids => _chainDigestOids;

        // ---------------- Construction ----------------

        /// <summary>
        /// Creates an EvidenceRecord from an already signed snapshot containing an RFC 3161 token,
        /// promoting the embedded TST as the initial ATS.
        /// </summary>
        public static EvidenceRecord FromSignedSnapshot(SignedSnapshot signed, HashAlgorithmName chainHashAlgorithm)
        {
            if (signed.Rfc3161Token is null)
                throw new InvalidOperationException("Signed snapshot has no RFC 3161 token to promote.");

            var oid   = OidForHashAlg(chainHashAlgorithm);
            var ats   = new ArchiveTimeStamp(signed.Rfc3161Token, DigestAlgorithmOid: oid);
            var chain = new ArchiveTimeStampChain([ats]);
            return new EvidenceRecord([chain], [oid]);
        }

        /// <summary>
        /// Creates an EvidenceRecord directly from raw data via a fresh TSA request.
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

            var oid   = OidForHashAlg(hashAlgorithm);
            var ats   = new ArchiveTimeStamp(tstDer, DigestAlgorithmOid: oid);
            var chain = new ArchiveTimeStampChain([ats]);
            return new EvidenceRecord([chain], [oid]);
        }

        // ---------------- Renewal ----------------

        /// <summary>
        /// Time-stamp renewal (RFC 4998 §5.1): timestamps hash(last TST in the latest chain)
        /// and appends it to the latest chain using the same digest algorithm.
        /// </summary>
        public async Task<EvidenceRecord> RenewTimestampAsync(
            Rfc3161TimestampClient  tsa,
            CancellationToken       cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(tsa);

            var lastChain = _chains[^1];
            var lastAts   = lastChain.ArchiveTimeStamps[^1];
            var oid       = _chainDigestOids[^1];
            var hashAlg   = HashAlgForOid(oid);

            byte[] newTstDer = await tsa.RequestTokenAsync(lastAts.TimeStampToken, hashAlg,
                                                           cancellationToken: cancellationToken)
                                        .ConfigureAwait(false);

            return AppendTimestampRenewal(newTstDer);
        }

        /// <summary>
        /// Appends a pre-issued time-stamp renewal token to the latest chain.
        /// </summary>
        public EvidenceRecord AppendTimestampRenewal(byte[] newTimeStampTokenDer)
        {
            ArgumentNullException.ThrowIfNull(newTimeStampTokenDer);

            var lastChain    = _chains[^1];
            var oid          = _chainDigestOids[^1];
            var newAts       = new ArchiveTimeStamp(newTimeStampTokenDer, DigestAlgorithmOid: oid);
            var newAtsList   = lastChain.ArchiveTimeStamps.Append(newAts).ToList();
            var newLastChain = new ArchiveTimeStampChain(newAtsList);

            var newChains = _chains.ToList();
            newChains[^1] = newLastChain;
            return new EvidenceRecord(newChains, _chainDigestOids);
        }

        /// <summary>
        /// Hash-tree renewal according to RFC 4998 §5.2: starts a new chain with a (typically stronger)
        /// digest algorithm. Computes <c>h_seq = H_new(DER(previous ArchiveTimeStampSequence))</c> and
        /// <c>h_data = H_new(originalData)</c>, builds the sorted 1-level <c>reducedHashtree</c>,
        /// and timestamps its root hash.
        /// </summary>
        public async Task<EvidenceRecord> RenewHashAlgorithmAsync(
            byte[]                   originalData,
            HashAlgorithmName        newHashAlgorithm,
            Rfc3161TimestampClient   tsa,
            CancellationToken        cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(originalData);
            ArgumentNullException.ThrowIfNull(tsa);

            var (rootHash, reducedHashtree) = PrepareHashTreeRenewal(originalData, newHashAlgorithm);

            byte[] newTstDer = await tsa.RequestTokenForHashAsync(rootHash, newHashAlgorithm,
                                                                  cancellationToken: cancellationToken)
                                        .ConfigureAwait(false);

            return AppendHashTreeRenewal(newTstDer, newHashAlgorithm, reducedHashtree);
        }

        /// <summary>
        /// Computes the root hash to timestamp and the corresponding RFC 4998 §5.2 <c>reducedHashtree</c>
        /// for a hash-tree renewal. Also useful for custom/async TSA signing flows and tests.
        /// </summary>
        public (byte[] RootHash, IReadOnlyList<IReadOnlyList<byte[]>> ReducedHashtree) PrepareHashTreeRenewal(
            ReadOnlySpan<byte> originalData,
            HashAlgorithmName  newHashAlgorithm)
        {
            byte[] prevSeqDer = EncodeArchiveTimeStampSequence(_chains, _chainDigestOids, _chains.Count);
            byte[] hSeq       = Rfc3161TimestampClient.HashData(prevSeqDer,   newHashAlgorithm);
            byte[] hData      = Rfc3161TimestampClient.HashData(originalData, newHashAlgorithm);

            var firstLevel = SortHashesAscending([hData, hSeq]);
            byte[] rootHash = HashConcatenated(firstLevel, newHashAlgorithm);

            IReadOnlyList<IReadOnlyList<byte[]>> reducedHashtree = [firstLevel];
            return (rootHash, reducedHashtree);
        }

        /// <summary>
        /// Appends a new hash-tree renewal chain using the <c>reducedHashtree</c> from
        /// <see cref="PrepareHashTreeRenewal"/> and the issued TSA token.
        /// </summary>
        public EvidenceRecord AppendHashTreeRenewal(
            byte[]                                newTimeStampTokenDer,
            HashAlgorithmName                     newHashAlgorithm,
            IReadOnlyList<IReadOnlyList<byte[]>>  reducedHashtree)
        {
            ArgumentNullException.ThrowIfNull(newTimeStampTokenDer);
            ArgumentNullException.ThrowIfNull(reducedHashtree);

            var newOid   = OidForHashAlg(newHashAlgorithm);
            var newAts   = new ArchiveTimeStamp(newTimeStampTokenDer, DigestAlgorithmOid: newOid, ReducedHashtree: reducedHashtree);
            var newChain = new ArchiveTimeStampChain([newAts]);

            var newChains = _chains.Append(newChain).ToList();
            var newOids   = _chainDigestOids.Append(newOid).ToList();
            return new EvidenceRecord(newChains, newOids);
        }

        // ---------------- Verification ----------------

        public sealed record VerificationDetail(
            int                   ChainIndex,
            int                   AtsIndex,
            DateTimeOffset        Timestamp,
            bool                  Valid,
            IReadOnlyList<string> Warnings);

        /// <summary>
        /// Verifies the entire evidence chain against the original data according to RFC 4998 §4.2 / §5.1 / §5.2.
        /// Checks hash trees, binding of the previous <c>ArchiveTimeStampSequence</c>, TSA signatures,
        /// timestamp monotonicity, and renewal prior to the previous TSA certificate's expiration.
        /// </summary>
        public bool Verify(byte[] originalData, out List<VerificationDetail> details, ErsVerifyOptions? options = null)
        {
            ArgumentNullException.ThrowIfNull(originalData);
            options ??= new ErsVerifyOptions();

            details = new List<VerificationDetail>();
            DateTimeOffset? prevTimestamp      = null;
            DateTimeOffset? prevSignerNotAfter = null;

            for (int i = 0; i < _chains.Count; i++)
            {
                var chain   = _chains[i];
                var hashAlg = HashAlgForOid(_chainDigestOids[i]);

                for (int j = 0; j < chain.ArchiveTimeStamps.Count; j++)
                {
                    var ats         = chain.ArchiveTimeStamps[j];
                    var atsWarnings = new List<string>();
                    if (ats.DigestAlgorithmOid is not null && !ats.DigestAlgorithmOid.Equals(_chainDigestOids[i]))
                    {
                        atsWarnings.Add(
                            $"ATS digest algorithm {ats.DigestAlgorithmOid.Id} differs from chain digest algorithm {_chainDigestOids[i].Id}.");
                        details.Add(new VerificationDetail(i, j, default, false, atsWarnings));
                        return false;
                    }
                    var atsHashAlg = hashAlg;

                    byte[] expectedRootHash;
                    bool   treeValid = true;

                    if (i == 0 && j == 0)
                    {
                        byte[] hData = Rfc3161TimestampClient.HashData(originalData, atsHashAlg);
                        treeValid = ReduceHashTree(hData, ats.ReducedHashtree, atsHashAlg, out expectedRootHash, atsWarnings);
                    }
                    else if (j == 0)
                    {
                        // RFC 4998 §5.2 hash-tree renewal:
                        // Both originalData and DER(previous ArchiveTimeStampSequence) must be bound.
                        byte[] prevSeqDer = EncodeArchiveTimeStampSequence(_chains, _chainDigestOids, i);
                        byte[] hSeq       = Rfc3161TimestampClient.HashData(prevSeqDer,   atsHashAlg);
                        byte[] hData      = Rfc3161TimestampClient.HashData(originalData, atsHashAlg);

                        if (ats.ReducedHashtree is null || ats.ReducedHashtree.Count == 0)
                        {
                            atsWarnings.Add("RFC 4998 §5.2 hash-tree renewal requires a reducedHashtree.");
                            expectedRootHash = Array.Empty<byte>();
                            treeValid        = false;
                        }
                        else
                        {
                            treeValid = ReduceHashTree(hData, ats.ReducedHashtree, atsHashAlg, out expectedRootHash, atsWarnings);
                            if (treeValid && !ContainsHashInTree(ats.ReducedHashtree, hSeq))
                            {
                                atsWarnings.Add("Hash of previous ArchiveTimeStampSequence is missing from reducedHashtree.");
                                treeValid = false;
                            }
                        }
                    }
                    else
                    {
                        // RFC 4998 §5.1 time-stamp renewal within the same chain:
                        // Data object is the DER-encoded previous TimeStampToken.
                        byte[] prevTst = chain.ArchiveTimeStamps[j - 1].TimeStampToken;
                        byte[] hPrev   = Rfc3161TimestampClient.HashData(prevTst, atsHashAlg);
                        treeValid = ReduceHashTree(hPrev, ats.ReducedHashtree, atsHashAlg, out expectedRootHash, atsWarnings);
                    }

                    if (!treeValid)
                    {
                        details.Add(new VerificationDetail(i, j, default, false, atsWarnings));
                        return false;
                    }

                    bool ok = Rfc3161TimestampClient.VerifyTokenForHash(
                        tokenDer:          ats.TimeStampToken,
                        expectedHash:      expectedRootHash,
                        hashAlgorithm:     atsHashAlg,
                        timestamp:         out var ts,
                        signerCertificate: out var signerCert,
                        trustAnchors:      options.TrustAnchors,
                        extraCandidates:   options.ExtraCandidates,
                        checkRevocation:   options.CheckRevocation,
                        warnings:          atsWarnings);

                    using (signerCert)
                    {
                        if (ok && prevTimestamp is { } pt && ts < pt)
                        {
                            atsWarnings.Add($"ATS timestamp {ts:O} precedes previous timestamp {pt:O}.");
                            ok = false;
                        }

                        if (ok && prevTimestamp is not null)
                        {
                            if (prevSignerNotAfter is not { } prevExpiry)
                            {
                                atsWarnings.Add(
                                    "Cannot verify renewal-before-expiry: previous TSA signer certificate expiry is unavailable.");
                                ok = false;
                            }
                            else if (ts > prevExpiry)
                            {
                                atsWarnings.Add(
                                    $"Renewal timestamp {ts:O} is after expiration of previous TSA certificate ({prevExpiry:O}).");
                                ok = false;
                            }
                        }

                        details.Add(new VerificationDetail(i, j, ts, ok, atsWarnings));
                        if (!ok) return false;

                        prevTimestamp      = ts;
                        prevSignerNotAfter = signerCert is null
                            ? null
                            : new DateTimeOffset(signerCert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
                    }
                }
            }

            return true;
        }

        // ---------------- RFC 4998 Hash-Tree Helpers ----------------

        private static bool ReduceHashTree(
            byte[]                                leafHash,
            IReadOnlyList<IReadOnlyList<byte[]>>? reducedHashtree,
            HashAlgorithmName                     hashAlg,
            out byte[]                            rootHash,
            List<string>                          warnings)
        {
            if (reducedHashtree is null || reducedHashtree.Count == 0)
            {
                rootHash = leafHash;
                return true;
            }

            byte[] current = leafHash;
            for (int level = 0; level < reducedHashtree.Count; level++)
            {
                var partial = reducedHashtree[level];
                if (partial.Count == 0)
                {
                    warnings.Add($"PartialHashtree at level {level} is empty.");
                    rootHash = Array.Empty<byte>();
                    return false;
                }

                if (level == 0)
                {
                    // RFC 4998 §4.2: level 0 must contain the data object hash
                    if (!ContainsHash(partial, current))
                    {
                        warnings.Add("Data object hash is not present in PartialHashtree[0].");
                        rootHash = Array.Empty<byte>();
                        return false;
                    }
                    // RFC 4998 §4.2: if the first partial hash tree has only 1 element (hData),
                    // pass it through directly without double-hashing.
                    if (partial.Count == 1)
                        continue;

                    var sorted = SortHashesAscending(partial);
                    current = HashConcatenated(sorted, hashAlg);
                }
                else
                {
                    // Higher levels contain sibling hashes (or current alongside its siblings)
                    var combined = new List<byte[]>(partial.Count + 1);
                    bool alreadyIncluded = false;
                    foreach (var h in partial)
                    {
                        if (CryptographicOperations.FixedTimeEquals(h, current))
                            alreadyIncluded = true;
                        combined.Add(h);
                    }
                    if (!alreadyIncluded)
                        combined.Add(current);

                    var sorted = SortHashesAscending(combined);
                    current = HashConcatenated(sorted, hashAlg);
                }
            }

            rootHash = current;
            return true;
        }

        private static bool ContainsHash(IReadOnlyList<byte[]> hashes, ReadOnlySpan<byte> target)
        {
            for (int i = 0; i < hashes.Count; i++)
                if (CryptographicOperations.FixedTimeEquals(hashes[i], target))
                    return true;
            return false;
        }

        private static bool ContainsHashInTree(IReadOnlyList<IReadOnlyList<byte[]>> tree, ReadOnlySpan<byte> target)
        {
            for (int i = 0; i < tree.Count; i++)
                if (ContainsHash(tree[i], target))
                    return true;
            return false;
        }

        private static List<byte[]> SortHashesAscending(IEnumerable<byte[]> hashes)
        {
            var list = hashes.ToList();
            list.Sort(static (a, b) => a.AsSpan().SequenceCompareTo(b.AsSpan()));
            return list;
        }

        private static byte[] HashConcatenated(IReadOnlyList<byte[]> sortedHashes, HashAlgorithmName hashAlg)
        {
            int totalLen = 0;
            for (int i = 0; i < sortedHashes.Count; i++)
                totalLen += sortedHashes[i].Length;

            var buf = new byte[totalLen];
            int offset = 0;
            for (int i = 0; i < sortedHashes.Count; i++)
            {
                Buffer.BlockCopy(sortedHashes[i], 0, buf, offset, sortedHashes[i].Length);
                offset += sortedHashes[i].Length;
            }
            return Rfc3161TimestampClient.HashData(buf, hashAlg);
        }

        // ---------------- ASN.1 I/O (RFC 4998 IMPLICIT TAGS) ----------------

        /// <summary>DER encoding according to RFC 4998 §4 (IMPLICIT TAGS).</summary>
        public byte[] Encode()
        {
            var top = new Asn1EncodableVector
            {
                DerInteger.ValueOf(1) // version v1
            };

            // digestAlgorithms SEQUENCE OF AlgorithmIdentifier (deduplicated preserving order)
            var seenOids = new HashSet<string>(StringComparer.Ordinal);
            var algsV    = new Asn1EncodableVector();
            foreach (var oid in _chainDigestOids)
            {
                if (seenOids.Add(oid.Id))
                    algsV.Add(new AlgorithmIdentifier(oid));
            }
            top.Add(new DerSequence(algsV));

            // (Optional [0] cryptoInfos and [1] encryptionInfo omitted)

            // archiveTimeStampSequence
            top.Add(BuildArchiveTimeStampSequence(_chains, _chainDigestOids, _chains.Count));

            return new DerSequence(top).GetEncoded();
        }

        private static byte[] EncodeArchiveTimeStampSequence(
            IReadOnlyList<ArchiveTimeStampChain> chains,
            IReadOnlyList<DerObjectIdentifier>   chainDigestOids,
            int                                  chainCount)
            => BuildArchiveTimeStampSequence(chains, chainDigestOids, chainCount).GetEncoded();

        private static DerSequence BuildArchiveTimeStampSequence(
            IReadOnlyList<ArchiveTimeStampChain> chains,
            IReadOnlyList<DerObjectIdentifier>   chainDigestOids,
            int                                  chainCount)
        {
            var seqV = new Asn1EncodableVector();
            for (int i = 0; i < chainCount; i++)
            {
                var chain  = chains[i];
                var chainV = new Asn1EncodableVector();

                foreach (var ats in chain.ArchiveTimeStamps)
                {
                    var atsV = new Asn1EncodableVector();

                    // [0] IMPLICIT AlgorithmIdentifier OPTIONAL (only write when present on ATS so
                    // re-encoding external ERs without [0] preserves DER bytes verbatim)
                    if (ats.DigestAlgorithmOid is not null)
                        atsV.Add(new DerTaggedObject(false, 0, new AlgorithmIdentifier(ats.DigestAlgorithmOid)));

                    // [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL
                    if (ats.ReducedHashtree is { Count: > 0 } tree)
                    {
                        var treeV = new Asn1EncodableVector();
                        foreach (var partial in tree)
                        {
                            var partialV = new Asn1EncodableVector();
                            foreach (var h in partial)
                                partialV.Add(new DerOctetString(h));
                            treeV.Add(new DerSequence(partialV));
                        }
                        atsV.Add(new DerTaggedObject(false, 2, new DerSequence(treeV)));
                    }

                    // timeStamp ContentInfo
                    atsV.Add(Asn1Object.FromByteArray(ats.TimeStampToken));
                    chainV.Add(new DerSequence(atsV));
                }
                seqV.Add(new DerSequence(chainV));
            }
            return new DerSequence(seqV);
        }

        private const int MaxAsn1Depth            = 64;
        private const int MaxHashtreeDepth        = 64;
        private const int MaxPartialHashtreeWidth = 4096;
        private const int MaxHashElementBytes     = 256;

        public static EvidenceRecord Decode(byte[] der)
        {
            ArgumentNullException.ThrowIfNull(der);
            if (der.Length == 0)
                throw new InvalidDataException("EvidenceRecord DER input is empty.");

            // Validate DER framing, no trailing bytes, and bounded ASN.1 nesting depth up front.
            ValidateDerFramingAndDepth(der, MaxAsn1Depth);

            try
            {
                using var asnIn = new Asn1InputStream(der);
                var topObj = asnIn.ReadObject()
                    ?? throw new InvalidDataException("Empty ASN.1 input.");
                if (asnIn.Position != der.Length)
                    throw new InvalidDataException(
                        $"Unexpected trailing bytes ({der.Length - asnIn.Position}) after EvidenceRecord SEQUENCE.");

                var seq = Asn1Sequence.GetInstance(topObj);
                if (seq.Count < 3)
                    throw new InvalidDataException("EvidenceRecord SEQUENCE too short.");

                int version = DerInteger.GetInstance(seq[0]).IntValueExact;
                if (version != 1)
                    throw new InvalidDataException($"Unsupported EvidenceRecord version {version}.");

                var algsAsn      = Asn1Sequence.GetInstance(seq[1]);
                var topLevelOids = new List<DerObjectIdentifier>(algsAsn.Count);
                foreach (Asn1Encodable item in algsAsn)
                {
                    var algId = AlgorithmIdentifier.GetInstance(item);
                    topLevelOids.Add(algId.Algorithm);
                }

                // Final untagged element is archiveTimeStampSequence; skip optional [0]/[1] tags
                Asn1Sequence? atsSeqAsn = null;
                int atsSeqIdx = -1;
                for (int idx = 2; idx < seq.Count; idx++)
                {
                    if (seq[idx] is Asn1TaggedObject) continue;
                    atsSeqAsn = Asn1Sequence.GetInstance(seq[idx]);
                    atsSeqIdx = idx;
                    break;
                }
                if (atsSeqAsn is null)
                    throw new InvalidDataException("Missing archiveTimeStampSequence.");
                if (atsSeqIdx != seq.Count - 1)
                    throw new InvalidDataException("Unexpected trailing elements after archiveTimeStampSequence.");
                if (atsSeqAsn.Count == 0)
                    throw new InvalidDataException("archiveTimeStampSequence must not be empty.");

                var chains          = new List<ArchiveTimeStampChain>(atsSeqAsn.Count);
                var chainDigestOids = new List<DerObjectIdentifier>(atsSeqAsn.Count);

                for (int cIdx = 0; cIdx < atsSeqAsn.Count; cIdx++)
                {
                    var chainSeq = Asn1Sequence.GetInstance(atsSeqAsn[cIdx]);
                    if (chainSeq.Count == 0)
                        throw new InvalidDataException("ArchiveTimeStampChain must not be empty.");

                    var atsList = new List<ArchiveTimeStamp>(chainSeq.Count);
                    DerObjectIdentifier? chainOid = null;

                    foreach (Asn1Encodable atsAsn in chainSeq)
                    {
                        var atsSeq = Asn1Sequence.GetInstance(atsAsn);
                        DerObjectIdentifier?                  atsDigestOid = null;
                        IReadOnlyList<IReadOnlyList<byte[]>>? reducedTree  = null;
                        byte[]?                               tstDer       = null;

                        foreach (Asn1Encodable item in atsSeq)
                        {
                            if (item is Asn1TaggedObject tagged)
                            {
                                switch (tagged.TagNo)
                                {
                                    case 0: // [0] IMPLICIT AlgorithmIdentifier
                                        atsDigestOid = AlgorithmIdentifier.GetInstance(tagged, false).Algorithm;
                                        break;
                                    case 1: // [1] IMPLICIT Attributes (ignored)
                                        break;
                                    case 2: // [2] IMPLICIT SEQUENCE OF PartialHashtree
                                        reducedTree = DecodeReducedHashtree(Asn1Sequence.GetInstance(tagged, false));
                                        break;
                                }
                                continue;
                            }

                            tstDer = item.ToAsn1Object().GetEncoded();
                            break;
                        }

                        if (tstDer is null)
                            throw new InvalidDataException("ATS without timestamp ContentInfo.");

                        // If [0] digestAlgorithm is absent, derive per RFC 4998 §4.1 from TSTInfo
                        // while keeping atsDigestOid unchanged on the ATS for lossless re-encoding.
                        var derivedOid = atsDigestOid;
                        if (Rfc3161TimestampToken.TryDecode(tstDer, out var decodedTst, out _) && decodedTst is not null)
                        {
                            if (decodedTst.TokenInfo.HashAlgorithmId.Value is { Length: > 0 } oidStr)
                            {
                                var tstHashOid = new DerObjectIdentifier(oidStr);
                                if (derivedOid is not null && !derivedOid.Equals(tstHashOid))
                                    throw new InvalidDataException(
                                        $"ATS [0] digestAlgorithm ({derivedOid.Id}) disagrees with TSTInfo hash OID ({tstHashOid.Id}).");
                                derivedOid ??= tstHashOid;
                            }
                        }

                        if (derivedOid is not null)
                        {
                            if (chainOid is null)
                                chainOid = derivedOid;
                            else if (!chainOid.Equals(derivedOid))
                                throw new InvalidDataException(
                                    $"Inconsistent digest algorithms within ArchiveTimeStampChain {cIdx}: " +
                                    $"expected {chainOid.Id}, got {derivedOid.Id}.");
                        }

                        atsList.Add(new ArchiveTimeStamp(tstDer, atsDigestOid, reducedTree));
                    }

                    // Fallback to top-level digestAlgorithms (for legacy/mock tokens without [0] and without CMS)
                    if (chainOid is null)
                    {
                        if (cIdx < topLevelOids.Count)
                            chainOid = topLevelOids[cIdx];
                        else if (topLevelOids.Count == 1)
                            chainOid = topLevelOids[0];
                        else
                            throw new InvalidDataException($"Cannot determine digestAlgorithm for chain {cIdx}.");
                    }

                    chains.Add(new ArchiveTimeStampChain(atsList));
                    chainDigestOids.Add(chainOid);
                }

                return new EvidenceRecord(chains, chainDigestOids);
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception ex) when (ex is IOException
                or ArgumentException
                or InvalidCastException
                or ArithmeticException
                or FormatException
                or IndexOutOfRangeException
                or NullReferenceException
                or OverflowException
                or AsnContentException
                or NotSupportedException)
            {
                throw new InvalidDataException($"Malformed EvidenceRecord DER: {ex.Message}", ex);
            }
        }

        private static void ValidateDerFramingAndDepth(ReadOnlyMemory<byte> der, int maxDepth)
        {
            try
            {
                var stack = new Stack<(ReadOnlyMemory<byte> Slice, int Depth)>();
                var span  = der.Span;
                var tag   = AsnDecoder.ReadEncodedValue(span, AsnEncodingRules.DER, out int contentOffset, out int contentLength, out int bytesConsumed);
                if (bytesConsumed != der.Length)
                    throw new InvalidDataException(
                        $"Unexpected trailing bytes ({der.Length - bytesConsumed}) after top-level DER object.");
                if (tag != Asn1Tag.Sequence)
                    throw new InvalidDataException("EvidenceRecord must start with a DER SEQUENCE.");

                stack.Push((der.Slice(contentOffset, contentLength), 1));

                while (stack.Count > 0)
                {
                    var (slice, depth) = stack.Pop();
                    if (depth > maxDepth)
                        throw new InvalidDataException($"ASN.1 nesting depth exceeds maximum allowed ({maxDepth}).");

                    var cur = slice;
                    while (!cur.IsEmpty)
                    {
                        var childTag = AsnDecoder.ReadEncodedValue(
                            cur.Span, AsnEncodingRules.DER,
                            out int childContentOffset, out int childContentLength, out int childConsumed);

                        if (childTag.IsConstructed)
                        {
                            if (depth + 1 > maxDepth)
                                throw new InvalidDataException($"ASN.1 nesting depth exceeds maximum allowed ({maxDepth}).");
                            stack.Push((cur.Slice(childContentOffset, childContentLength), depth + 1));
                        }

                        cur = cur.Slice(childConsumed);
                    }
                }
            }
            catch (AsnContentException ex)
            {
                throw new InvalidDataException($"Malformed DER encoding: {ex.Message}", ex);
            }
        }

        private static IReadOnlyList<IReadOnlyList<byte[]>> DecodeReducedHashtree(Asn1Sequence treeSeq)
        {
            if (treeSeq.Count > MaxHashtreeDepth)
                throw new InvalidDataException(
                    $"reducedHashtree depth {treeSeq.Count} exceeds maximum allowed ({MaxHashtreeDepth}).");

            var levels = new List<IReadOnlyList<byte[]>>(treeSeq.Count);
            foreach (Asn1Encodable levelAsn in treeSeq)
            {
                var partialSeq = Asn1Sequence.GetInstance(levelAsn);
                if (partialSeq.Count > MaxPartialHashtreeWidth)
                    throw new InvalidDataException(
                        $"PartialHashtree width {partialSeq.Count} exceeds maximum allowed ({MaxPartialHashtreeWidth}).");

                var hashes = new List<byte[]>(partialSeq.Count);
                foreach (Asn1Encodable hashAsn in partialSeq)
                {
                    var octets = Asn1OctetString.GetInstance(hashAsn).GetOctets();
                    if (octets.Length > MaxHashElementBytes)
                        throw new InvalidDataException(
                            $"PartialHashtree hash length {octets.Length} exceeds maximum allowed ({MaxHashElementBytes}).");
                    hashes.Add(octets);
                }
                levels.Add(hashes);
            }
            return levels;
        }

        public        void           WriteToFile(string path)  => File.WriteAllBytes(path, Encode());
        public static EvidenceRecord ReadFromFile(string path) => Decode(File.ReadAllBytes(path));

        // ---------------- Hash algorithm mapping ----------------

        // OIDs from NIST CSOR / RFC 5754
        private static readonly DerObjectIdentifier OidSha256   = new("2.16.840.1.101.3.4.2.1");
        private static readonly DerObjectIdentifier OidSha384   = new("2.16.840.1.101.3.4.2.2");
        private static readonly DerObjectIdentifier OidSha512   = new("2.16.840.1.101.3.4.2.3");
        private static readonly DerObjectIdentifier OidSha3_256 = new("2.16.840.1.101.3.4.2.8");
        private static readonly DerObjectIdentifier OidSha3_384 = new("2.16.840.1.101.3.4.2.9");
        private static readonly DerObjectIdentifier OidSha3_512 = new("2.16.840.1.101.3.4.2.10");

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
            if (oid.Equals(OidSha3_256)) return HashAlgorithmName.SHA3_256;
            if (oid.Equals(OidSha3_384)) return HashAlgorithmName.SHA3_384;
            if (oid.Equals(OidSha3_512)) return HashAlgorithmName.SHA3_512;
            throw new NotSupportedException($"OID {oid.Id} not mapped to a hash.");
        }
    }

}
