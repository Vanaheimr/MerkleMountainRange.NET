using System.Security.Cryptography;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Append-only Merkle Mountain Range with inclusion and consistency proofs.
    /// </summary>
    public sealed class MerkleMountainRange : IDisposable
    {
        private readonly IMmrStore  _store;
        private readonly IMmrHasher _hasher;
        private readonly Lock       _syncLock = new();
        private long                _leafCount;

        public MerkleMountainRange(IMmrStore store, IMmrHasher hasher)
        {
            ArgumentNullException.ThrowIfNull(store);
            ArgumentNullException.ThrowIfNull(hasher);
            if (store.HashSize != hasher.HashSize)
                throw new ArgumentException(
                    $"Hasher hash size {hasher.HashSize} != store hash size {store.HashSize}.");
            if (!MmrPosition.IsValidSize(store.Size))
                throw new InvalidDataException(
                    $"MMR store size {store.Size} is not a valid MMR size (incomplete rollup?).");

            _store     = store;
            _hasher    = hasher;
            _leafCount = MmrPosition.SizeToLeafCount(store.Size);
        }

        public long       Size      => _store.Size;
        public long       LeafCount => Volatile.Read(ref _leafCount);
        public IMmrHasher Hasher    => _hasher;

        /// <summary>Appends a leaf and merges all adjacent peaks of equal height.</summary>
        public AppendResult Append(ReadOnlySpan<byte> data)
        {
            lock (_syncLock)
            {
                long leafIndex = _leafCount;
                long leafPos   = MmrPosition.LeafIndexToPosition(leafIndex);

                byte[] leafHash = _hasher.HashLeaf(leafPos, data);
                _store.Append(leafHash);

                long   currentPos    = leafPos;
                int    currentHeight = 0;
                byte[] currentHash   = leafHash;

                // While currentPos is a right child, fold with its left sibling into the parent hash.
                while (true)
                {
                    int nextHeight = MmrPosition.Height(currentPos + 1);
                    if (nextHeight != currentHeight + 1)
                        break;

                    long leftSiblingPos = currentPos - ((1L << (currentHeight + 1)) - 1);
                    byte[] leftHash     = _store.Get(leftSiblingPos);

                    long parentPos      = currentPos + 1;
                    byte[] parentHash   = _hasher.HashInternal(parentPos, leftHash, currentHash);
                    _store.Append(parentHash);

                    currentPos    = parentPos;
                    currentHeight++;
                    currentHash   = parentHash;
                }

                Volatile.Write(ref _leafCount, _leafCount + 1);
                byte[] root = ComputeRootInternal(_store.Size);
                return new AppendResult(leafIndex, leafPos, leafHash, _store.Size, root);
            }
        }

        public byte[] GetLeafHash(long leafIndex)
        {
            lock (_syncLock)
            {
                long pos = MmrPosition.LeafIndexToPosition(leafIndex);
                if (pos > _store.Size)
                    throw new ArgumentOutOfRangeException(nameof(leafIndex));
                return _store.Get(pos);
            }
        }

        /// <summary>Current root hash.</summary>
        public byte[] ComputeRoot()
        {
            lock (_syncLock)
                return ComputeRootInternal(_store.Size);
        }

        /// <summary>Historical root hash at an earlier MMR size.</summary>
        public byte[] ComputeRoot(long mmrSize)
        {
            lock (_syncLock)
            {
                if (mmrSize < 0 || mmrSize > _store.Size || !MmrPosition.IsValidSize(mmrSize))
                    throw new ArgumentOutOfRangeException(nameof(mmrSize));
                return ComputeRootInternal(mmrSize);
            }
        }

        private byte[] ComputeRootInternal(long mmrSize)
        {
            var peakPositions = MmrPosition.Peaks(mmrSize);
            var peakHashes    = new byte[peakPositions.Count][];
            for (int i = 0; i < peakPositions.Count; i++)
                peakHashes[i] = _store.Get(peakPositions[i]);
            return BagPeaks(_hasher, mmrSize, peakHashes);
        }

        public IReadOnlyList<byte[]> GetPeaks()
        {
            lock (_syncLock)
                return GetPeaksUnsafe(_store.Size);
        }

        public IReadOnlyList<byte[]> GetPeaks(long mmrSize)
        {
            lock (_syncLock)
            {
                if (mmrSize < 0 || mmrSize > _store.Size || !MmrPosition.IsValidSize(mmrSize))
                    throw new ArgumentOutOfRangeException(nameof(mmrSize));
                return GetPeaksUnsafe(mmrSize);
            }
        }

        private IReadOnlyList<byte[]> GetPeaksUnsafe(long mmrSize)
        {
            var peakPositions = MmrPosition.Peaks(mmrSize);
            var hashes        = new byte[peakPositions.Count][];
            for (int i = 0; i < peakPositions.Count; i++)
                hashes[i] = _store.Get(peakPositions[i]);
            return hashes;
        }

        /// <summary>
        /// Re-hashes every internal MMR node from its children and compares against stored hashes.
        /// Detects tampering in mmr.dat independently of log data or external roots.
        /// </summary>
        public bool VerifyInternalConsistency()
        {
            lock (_syncLock)
            {
                long size      = _store.Size;
                if (!MmrPosition.IsValidSize(size))
                    return false;

                int  hashSize  = _store.HashSize;
                var  leftBuf   = new byte[hashSize];
                var  rightBuf  = new byte[hashSize];

                for (long pos = 1; pos <= size; pos++)
                {
                    int h = MmrPosition.Height(pos);
                    if (h == 0) continue;

                    long leftPos  = pos - (1L << h);
                    long rightPos = pos - 1;

                    _store.Get(leftPos,  leftBuf);
                    _store.Get(rightPos, rightBuf);

                    byte[] expected = _hasher.HashInternal(pos, leftBuf, rightBuf);
                    byte[] actual   = _store.Get(pos);

                    if (!CryptographicOperations.FixedTimeEquals(expected, actual))
                        return false;
                }
                return true;
            }
        }

        // ---------------- Inclusion Proofs ----------------

        public MmrInclusionProof CreateInclusionProof(long leafIndex)
        {
            lock (_syncLock)
                return CreateInclusionProofUnsafe(leafIndex, _store.Size);
        }

        public MmrInclusionProof CreateInclusionProof(long leafIndex, long mmrSize)
        {
            lock (_syncLock)
                return CreateInclusionProofUnsafe(leafIndex, mmrSize);
        }

        private MmrInclusionProof CreateInclusionProofUnsafe(long leafIndex, long mmrSize)
        {
            if (mmrSize < 0 || mmrSize > _store.Size || !MmrPosition.IsValidSize(mmrSize))
                throw new ArgumentOutOfRangeException(nameof(mmrSize));

            long leafPos = MmrPosition.LeafIndexToPosition(leafIndex);
            if (leafPos > mmrSize)
                throw new ArgumentOutOfRangeException(nameof(leafIndex),
                    $"Leaf {leafIndex} (pos {leafPos}) not in MMR of size {mmrSize}.");

            byte[] leafHash      = _store.Get(leafPos);
            var    peakPositions = MmrPosition.Peaks(mmrSize);

            int peakIndex = -1;
            for (int i = 0; i < peakPositions.Count; i++)
            {
                if (peakPositions[i] >= leafPos)
                {
                    peakIndex = i;
                    break;
                }
            }
            if (peakIndex < 0)
                throw new InvalidOperationException("Could not find enclosing peak.");

            long targetPeakPos = peakPositions[peakIndex];

            var path   = new List<byte[]>();
            long pos   = leafPos;
            int height = 0;

            while (pos != targetPeakPos)
            {
                long siblingPos = MmrPosition.Sibling(pos, height, out bool isLeftChild);
                path.Add(_store.Get(siblingPos));
                pos = MmrPosition.Parent(pos, height, isLeftChild);
                height++;
            }

            var peakHashes = new byte[peakPositions.Count][];
            for (int i = 0; i < peakPositions.Count; i++)
                peakHashes[i] = _store.Get(peakPositions[i]);

            return new MmrInclusionProof(
                LeafIndex:    leafIndex,
                LeafPosition: leafPos,
                MmrSize:      mmrSize,
                LeafHash:     leafHash,
                Path:         path.ToArray(),
                Peaks:        peakHashes,
                PeakIndex:    peakIndex);
        }

        public static bool VerifyInclusionProof(
            IMmrHasher hasher, MmrInclusionProof proof, ReadOnlySpan<byte> expectedRoot)
        {
            ArgumentNullException.ThrowIfNull(hasher);
            ArgumentNullException.ThrowIfNull(proof);

            if (proof.MmrSize <= 0 || !MmrPosition.IsValidSize(proof.MmrSize)) return false;
            if (proof.LeafIndex < 0) return false;
            if (proof.LeafPosition != MmrPosition.LeafIndexToPosition(proof.LeafIndex)) return false;
            if (proof.LeafPosition > proof.MmrSize) return false;
            if (proof.LeafHash is null || proof.LeafHash.Length != hasher.HashSize) return false;
            if (proof.Path is null || proof.Peaks is null) return false;

            var peakPositions = MmrPosition.Peaks(proof.MmrSize);
            if (peakPositions.Count != proof.Peaks.Length) return false;
            if (proof.PeakIndex < 0 || proof.PeakIndex >= peakPositions.Count) return false;

            for (int i = 0; i < proof.Peaks.Length; i++)
                if (proof.Peaks[i] is null || proof.Peaks[i].Length != hasher.HashSize)
                    return false;

            long targetPeakPos = peakPositions[proof.PeakIndex];
            long prevPeakPos   = proof.PeakIndex > 0 ? peakPositions[proof.PeakIndex - 1] : 0;
            if (proof.LeafPosition <= prevPeakPos || proof.LeafPosition > targetPeakPos)
                return false;

            long   pos         = proof.LeafPosition;
            int    height      = 0;
            byte[] currentHash = proof.LeafHash;
            int    pathIdx     = 0;

            while (pos != targetPeakPos)
            {
                if (pathIdx >= proof.Path.Length) return false;
                byte[] siblingHash = proof.Path[pathIdx++];
                if (siblingHash is null || siblingHash.Length != hasher.HashSize) return false;

                _ = MmrPosition.Sibling(pos, height, out bool isLeftChild);
                long parentPos = MmrPosition.Parent(pos, height, isLeftChild);
                if (parentPos > targetPeakPos) return false;

                currentHash = isLeftChild
                    ? hasher.HashInternal(parentPos, currentHash, siblingHash)
                    : hasher.HashInternal(parentPos, siblingHash, currentHash);

                pos = parentPos;
                height++;
            }

            if (pathIdx != proof.Path.Length) return false;
            if (!CryptographicOperations.FixedTimeEquals(currentHash, proof.Peaks[proof.PeakIndex]))
                return false;

            byte[] computedRoot = BagPeaks(hasher, proof.MmrSize, proof.Peaks);
            return CryptographicOperations.FixedTimeEquals(computedRoot, expectedRoot);
        }

        // ---------------- Consistency Proofs ----------------

        public MmrConsistencyProof CreateConsistencyProof(long oldSize)
        {
            lock (_syncLock)
                return CreateConsistencyProofUnsafe(oldSize, _store.Size);
        }

        public MmrConsistencyProof CreateConsistencyProof(long oldSize, long newSize)
        {
            lock (_syncLock)
                return CreateConsistencyProofUnsafe(oldSize, newSize);
        }

        private MmrConsistencyProof CreateConsistencyProofUnsafe(long oldSize, long newSize)
        {
            if (oldSize < 0 || oldSize > _store.Size || !MmrPosition.IsValidSize(oldSize))
                throw new ArgumentOutOfRangeException(nameof(oldSize));
            if (newSize < oldSize || newSize > _store.Size || !MmrPosition.IsValidSize(newSize))
                throw new ArgumentOutOfRangeException(nameof(newSize));

            var oldPeakPositions = MmrPosition.Peaks(oldSize);
            var newPeakPositions = MmrPosition.Peaks(newSize);
            var newPeakSet       = new HashSet<long>(newPeakPositions);

            var oldPeakHashes = new byte[oldPeakPositions.Count][];
            for (int i = 0; i < oldPeakPositions.Count; i++)
                oldPeakHashes[i] = _store.Get(oldPeakPositions[i]);

            var newPeakHashes = new byte[newPeakPositions.Count][];
            for (int i = 0; i < newPeakPositions.Count; i++)
                newPeakHashes[i] = _store.Get(newPeakPositions[i]);

            var climbHashes = new List<byte[]>();
            foreach (long oldPeakPos in oldPeakPositions)
            {
                long pos   = oldPeakPos;
                int  height = MmrPosition.Height(pos);
                while (!newPeakSet.Contains(pos))
                {
                    long siblingPos = MmrPosition.Sibling(pos, height, out bool isLeftChild);
                    climbHashes.Add(_store.Get(siblingPos));
                    pos = MmrPosition.Parent(pos, height, isLeftChild);
                    height++;
                }
            }

            return new MmrConsistencyProof(
                OldSize:     oldSize,
                NewSize:     newSize,
                OldPeaks:    oldPeakHashes,
                NewPeaks:    newPeakHashes,
                ClimbHashes: climbHashes.ToArray());
        }

        public static bool VerifyConsistencyProof(
            IMmrHasher           hasher,
            MmrConsistencyProof  proof,
            ReadOnlySpan<byte>   oldRoot,
            ReadOnlySpan<byte>   newRoot)
        {
            ArgumentNullException.ThrowIfNull(hasher);
            ArgumentNullException.ThrowIfNull(proof);

            if (proof.OldSize < 0 || proof.NewSize < proof.OldSize) return false;
            if (!MmrPosition.IsValidSize(proof.OldSize) || !MmrPosition.IsValidSize(proof.NewSize)) return false;
            if (proof.OldPeaks is null || proof.NewPeaks is null || proof.ClimbHashes is null) return false;

            var oldPeakPositions = MmrPosition.Peaks(proof.OldSize);
            var newPeakPositions = MmrPosition.Peaks(proof.NewSize);

            if (proof.OldPeaks.Length != oldPeakPositions.Count) return false;
            if (proof.NewPeaks.Length != newPeakPositions.Count) return false;

            for (int i = 0; i < proof.OldPeaks.Length; i++)
                if (proof.OldPeaks[i] is null || proof.OldPeaks[i].Length != hasher.HashSize) return false;
            for (int i = 0; i < proof.NewPeaks.Length; i++)
                if (proof.NewPeaks[i] is null || proof.NewPeaks[i].Length != hasher.HashSize) return false;

            byte[] computedOldRoot = BagPeaks(hasher, proof.OldSize, proof.OldPeaks);
            if (!CryptographicOperations.FixedTimeEquals(computedOldRoot, oldRoot))
                return false;

            var newPeakByPos = new Dictionary<long, byte[]>(newPeakPositions.Count);
            for (int i = 0; i < newPeakPositions.Count; i++)
                newPeakByPos[newPeakPositions[i]] = proof.NewPeaks[i];

            int climbIdx = 0;
            for (int i = 0; i < oldPeakPositions.Count; i++)
            {
                long   pos         = oldPeakPositions[i];
                int    height      = MmrPosition.Height(pos);
                byte[] currentHash = proof.OldPeaks[i];

                while (!newPeakByPos.ContainsKey(pos))
                {
                    if (climbIdx >= proof.ClimbHashes.Length) return false;
                    byte[] siblingHash = proof.ClimbHashes[climbIdx++];
                    if (siblingHash is null || siblingHash.Length != hasher.HashSize) return false;

                    _ = MmrPosition.Sibling(pos, height, out bool isLeftChild);
                    long parentPos = MmrPosition.Parent(pos, height, isLeftChild);
                    if (parentPos > proof.NewSize) return false;

                    currentHash = isLeftChild
                        ? hasher.HashInternal(parentPos, currentHash, siblingHash)
                        : hasher.HashInternal(parentPos, siblingHash, currentHash);

                    pos = parentPos;
                    height++;
                }

                if (!CryptographicOperations.FixedTimeEquals(currentHash, newPeakByPos[pos]))
                    return false;
            }

            if (climbIdx != proof.ClimbHashes.Length) return false;

            byte[] computedNewRoot = BagPeaks(hasher, proof.NewSize, proof.NewPeaks);
            return CryptographicOperations.FixedTimeEquals(computedNewRoot, newRoot);
        }

        // ---------------- Helpers ----------------

        /// <summary>Right-to-left fold of peak hashes, finalized by HashRoot binding the MMR size.</summary>
        public static byte[] BagPeaks(IMmrHasher hasher, long mmrSize, byte[][] peakHashes)
        {
            if (peakHashes.Length == 0)
                return hasher.HashRoot(mmrSize, ReadOnlySpan<byte>.Empty);

            byte[] bagged = peakHashes[^1];
            for (int i = peakHashes.Length - 2; i >= 0; i--)
                bagged = hasher.HashBag(mmrSize, peakHashes[i], bagged);

            return hasher.HashRoot(mmrSize, bagged);
        }

        public void Flush()
        {
            lock (_syncLock)
                _store.Flush();
        }

        public void Dispose()
        {
            lock (_syncLock)
                _store.Dispose();
        }
    }

    /// <summary>
    /// Result of an append operation: index, position, and hash of the new leaf,
    /// updated MMR size, and resulting root hash.
    /// </summary>
    public readonly record struct AppendResult(
        long   LeafIndex,
        long   LeafPosition,
        byte[] LeafHash,
        long   NewSize,
        byte[] Root);

}
