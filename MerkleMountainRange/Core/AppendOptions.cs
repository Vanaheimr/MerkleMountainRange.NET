namespace Vanaheimr.Mmr
{

    /// <summary>
    /// Optional parameters for an append operation. When <see cref="ProducerId"/> is set,
    /// SecureLog enables replay protection: duplicate (ProducerId, ProducerSequence) pairs
    /// return the existing AppendResult without writing a new entry.
    /// </summary>
    public sealed record AppendOptions(
        string?  ProducerId       = null,
        long     ProducerSequence = 0);

}
