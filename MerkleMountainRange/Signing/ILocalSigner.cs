namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Pluggable local signer. Implementations may back onto software keys,
    /// HSM, TPM, PKCS#11, or cloud KMS.
    /// </summary>
    public interface ILocalSigner
    {
        /// <summary>OID of the signature algorithm used.</summary>
        string AlgorithmOid { get; }

        /// <summary>DER-encoded X.509 certificate of the signer, if available.</summary>
        byte[]? CertificateDer { get; }

        /// <summary>Produces a signature over <paramref name="data"/>.</summary>
        byte[] Sign(ReadOnlySpan<byte> data);

        /// <summary>
        /// Asynchronous signing variant for TPM, HSM, PKCS#11, or cloud KMS backends.
        /// Default implementation delegates to <see cref="Sign(ReadOnlySpan{byte})"/>.
        /// </summary>
        ValueTask<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Sign(data.Span));
        }

        /// <summary>Returns a matching verifier initialized with the corresponding public key.</summary>
        ILocalVerifier ToVerifier();
    }

}
