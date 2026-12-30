using System.Numerics;

namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Pure position math for 1-based canonical MMR indexing.
    /// All methods are static and side-effect free.
    /// </summary>
    public static class MmrPosition
    {
        /// <summary>
        /// Returns the height of the node at <paramref name="position"/>.
        /// Leaves have height 0.
        /// </summary>
        public static int Height(long position)
        {
            if (position <= 0)
                throw new ArgumentOutOfRangeException(nameof(position));

            // While position is not all-ones (i.e. not the peak of a perfect subtree),
            // subtract the largest (2^k - 1) below its MSB to move left to the corresponding subtree.
            long p = position;
            while (!IsAllOnes(p))
            {
                int bits  = BitLength(p);
                long jump = (1L << (bits - 1)) - 1;
                p -= jump;
            }
            return BitLength(p) - 1;
        }

        /// <summary>True when n has the form 2^k - 1.</summary>
        public static bool IsAllOnes(long n) => n > 0 && ((n + 1) & n) == 0;

        /// <summary>Number of significant bits in n (assumes n &gt; 0).</summary>
        public static int BitLength(long n)
        {
            if (n <= 0) return 0;
            return 64 - BitOperations.LeadingZeroCount((ulong)n);
        }

        /// <summary>Returns the MMR size (total node count) for the given leaf count.</summary>
        public static long LeafCountToSize(long leafCount)
        {
            if (leafCount < 0) throw new ArgumentOutOfRangeException(nameof(leafCount));
            if (leafCount == 0) return 0;
            return 2 * leafCount - BitOperations.PopCount((ulong)leafCount);
        }

        /// <summary>Returns the 1-based position of the leaf with the given 0-based leaf index.</summary>
        public static long LeafIndexToPosition(long leafIndex)
        {
            if (leafIndex < 0) throw new ArgumentOutOfRangeException(nameof(leafIndex));
            return 2 * leafIndex + 1 - BitOperations.PopCount((ulong)leafIndex);
        }

        /// <summary>
        /// Returns the peak positions of an MMR of the given size in
        /// left-to-right order (equivalently, descending height order).
        /// </summary>
        public static List<long> Peaks(long mmrSize)
        {
            var peaks = new List<long>();
            if (mmrSize <= 0) return peaks;

            long pos       = 0;
            long remaining = mmrSize;
            int height     = BitLength(remaining + 1) - 1;

            while (remaining > 0 && height >= 0)
            {
                long peakSize = (1L << (height + 1)) - 1;
                if (peakSize <= remaining)
                {
                    pos += peakSize;
                    peaks.Add(pos);
                    remaining -= peakSize;
                }
                height--;
            }

            return peaks;
        }

        /// <summary>
        /// Returns the position of the sibling node. <paramref name="isLeftChild"/> is true
        /// if <paramref name="position"/> is the left child of its parent.
        /// </summary>
        public static long Sibling(long position, int height, out bool isLeftChild)
        {
            long offset = (1L << (height + 1)) - 1;

            // position is a right child iff height(position+1) > height(position),
            // because in post-order traversal position+1 is the parent node one level higher.
            if (Height(position + 1) > height)
            {
                isLeftChild = false;
                return position - offset;
            }
            isLeftChild = true;
            return position + offset;
        }

        /// <summary>Returns the position of the parent node.</summary>
        public static long Parent(long position, int height, bool isLeftChild)
            => isLeftChild
                ? position + (1L << (height + 1))
                : position + 1;

        /// <summary>Computes the leaf count from a valid MMR size.</summary>
        public static long SizeToLeafCount(long mmrSize)
        {
            if (mmrSize < 0) throw new ArgumentOutOfRangeException(nameof(mmrSize));
            if (mmrSize == 0) return 0;
            long leafCount = 0;
            foreach (var peakPos in Peaks(mmrSize))
                leafCount += 1L << Height(peakPos);
            return leafCount;
        }

        /// <summary>
        /// Checks whether <paramref name="mmrSize"/> is a valid MMR size
        /// (i.e. composed strictly of disjoint perfect binary subtrees of descending heights).
        /// </summary>
        public static bool IsValidSize(long mmrSize)
            => mmrSize >= 0 && LargestValidSizeAtOrBelow(mmrSize) == mmrSize;

        /// <summary>
        /// Returns the largest valid MMR size &lt;= <paramref name="mmrSize"/>.
        /// Used during crash recovery to truncate incomplete peak rollups.
        /// </summary>
        public static long LargestValidSizeAtOrBelow(long mmrSize)
        {
            if (mmrSize < 0) throw new ArgumentOutOfRangeException(nameof(mmrSize));
            if (mmrSize == 0) return 0;

            long validSize = 0;
            long remaining = mmrSize;
            int  height    = BitLength(remaining + 1) - 1;

            while (remaining > 0 && height >= 0)
            {
                long peakSize = (1L << (height + 1)) - 1;
                if (peakSize <= remaining)
                {
                    validSize += peakSize;
                    remaining -= peakSize;
                }
                height--;
            }

            return validSize;
        }
    }

}
