namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Pluggable local verifier — counterpart to <see cref="ILocalSigner"/>.
    /// </summary>
    public interface ILocalVerifier
    {
        /// <summary>OID of the signature algorithm verified by this instance.</summary>
        string AlgorithmOid { get; }

        /// <summary>Returns true if the signature over data is valid under the public key.</summary>
        bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);
    }

}
