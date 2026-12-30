using NUnit.Framework;

namespace Vanaheimr.Mmr.Tests
{

    [TestFixture]
    public class PositionMathTests
    {
        [TestCase(1, 0)]
        [TestCase(2, 0)]
        [TestCase(3, 1)]
        [TestCase(4, 0)]
        [TestCase(5, 0)]
        [TestCase(6, 1)]
        [TestCase(7, 2)]
        [TestCase(15, 3)]
        public void Height_KnownPositions(long pos, int expected)
            => Assert.That(MmrPosition.Height(pos), Is.EqualTo(expected));

        [TestCase(0, 0)]
        [TestCase(1, 1)]
        [TestCase(2, 3)]
        [TestCase(3, 4)]
        [TestCase(4, 7)]
        [TestCase(5, 8)]
        [TestCase(6, 10)]
        [TestCase(7, 11)]
        [TestCase(8, 15)]
        public void LeafCountToSize_Matches(long leaves, long expectedSize)
            => Assert.That(MmrPosition.LeafCountToSize(leaves), Is.EqualTo(expectedSize));

        [Test]
        public void Peaks_Of_Size_11_Are_7_10_11()
        {
            var p = MmrPosition.Peaks(11);
            Assert.That(p, Is.EqualTo(new long[] { 7, 10, 11 }));
        }

        [Test]
        public void LeafIndexToPosition_Never_Exceeds_LeafCountToSize()
        {
            for (long li = 0; li < 200; li++)
            {
                long pos  = MmrPosition.LeafIndexToPosition(li);
                long size = MmrPosition.LeafCountToSize(li + 1);
                Assert.That(pos, Is.LessThanOrEqualTo(size), $"li={li}");
            }
        }

        [TestCase(0,  true,  0)]
        [TestCase(1,  true,  1)]
        [TestCase(2,  false, 1)]
        [TestCase(3,  true,  3)]
        [TestCase(4,  true,  4)]
        [TestCase(5,  false, 4)]
        [TestCase(6,  false, 4)]
        [TestCase(7,  true,  7)]
        [TestCase(8,  true,  8)]
        [TestCase(9,  false, 8)]
        [TestCase(10, true,  10)]
        [TestCase(11, true,  11)]
        [TestCase(12, false, 11)]
        [TestCase(13, false, 11)]
        [TestCase(14, false, 11)]
        [TestCase(15, true,  15)]
        public void IsValidSize_And_LargestValidSizeAtOrBelow(long size, bool expectedValid, long expectedValidSize)
        {
            Assert.Multiple(() =>
            {
                Assert.That(MmrPosition.IsValidSize(size), Is.EqualTo(expectedValid));
                Assert.That(MmrPosition.LargestValidSizeAtOrBelow(size), Is.EqualTo(expectedValidSize));
            });
        }
    }

}
