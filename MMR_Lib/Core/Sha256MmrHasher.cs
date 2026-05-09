using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Vanaheimr.Mmr;

/// <summary>
/// SHA-256 basierter Hasher mit 4-Tag Domain-Separation.
/// Tags: 0x00 Leaf, 0x01 Internal, 0x02 Bag, 0x03 Root.
/// Positionen und Größen werden Big-Endian, 8 Byte serialisiert.
/// </summary>
public sealed class Sha256MmrHasher : IMmrHasher
{
    private const byte LeafTag     = 0x00;
    private const byte InternalTag = 0x01;
    private const byte BagTag      = 0x02;
    private const byte RootTag     = 0x03;

    private const int Sha256Size   = 32;

    public int HashSize => Sha256Size;

    public byte[] HashLeaf(long position, ReadOnlySpan<byte> data)
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        Span<byte> prefix = stackalloc byte[1 + 8];
        prefix[0] = LeafTag;
        BinaryPrimitives.WriteInt64BigEndian(prefix[1..], position);

        hasher.AppendData(prefix);
        hasher.AppendData(data);
        return hasher.GetHashAndReset();
    }

    public byte[] HashInternal(long position, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length  != Sha256Size) throw new ArgumentException("left has wrong size",  nameof(left));
        if (right.Length != Sha256Size) throw new ArgumentException("right has wrong size", nameof(right));

        Span<byte> buf = stackalloc byte[1 + 8 + Sha256Size + Sha256Size];
        buf[0] = InternalTag;
        BinaryPrimitives.WriteInt64BigEndian(buf[1..], position);
        left.CopyTo(buf[9..]);
        right.CopyTo(buf[(9 + Sha256Size)..]);
        return SHA256.HashData(buf);
    }

    public byte[] HashBag(long mmrSize, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length  != Sha256Size) throw new ArgumentException("left has wrong size",  nameof(left));
        if (right.Length != Sha256Size) throw new ArgumentException("right has wrong size", nameof(right));

        Span<byte> buf = stackalloc byte[1 + 8 + Sha256Size + Sha256Size];
        buf[0] = BagTag;
        BinaryPrimitives.WriteInt64BigEndian(buf[1..], mmrSize);
        left.CopyTo(buf[9..]);
        right.CopyTo(buf[(9 + Sha256Size)..]);
        return SHA256.HashData(buf);
    }

    public byte[] HashRoot(long mmrSize, ReadOnlySpan<byte> bagged)
    {
        Span<byte> buf = stackalloc byte[1 + 8 + Sha256Size];
        buf[0] = RootTag;
        BinaryPrimitives.WriteInt64BigEndian(buf[1..], mmrSize);

        if (bagged.Length == 0)
        {
            // Sonderfall: leerer MMR -> Root über Tag+Größe+leerem Suffix
            return SHA256.HashData(buf[..9]);
        }

        if (bagged.Length != Sha256Size)
            throw new ArgumentException("bagged has wrong size", nameof(bagged));
        bagged.CopyTo(buf[9..]);
        return SHA256.HashData(buf);
    }
}
