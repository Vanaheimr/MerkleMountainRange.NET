namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// Pluggable lokaler Signer.  Sign-Implementierungen können auf Software-Keys,
/// HSM, PKCS#11 oder Cloud-KMS aufsetzen.
/// </summary>
public interface ILocalSigner
{
    /// <summary>OID des verwendeten Signatur-Algorithmus.</summary>
    string AlgorithmOid { get; }

    /// <summary>DER-codiertes X.509-Zertifikat des Signers, falls vorhanden.</summary>
    byte[]? CertificateDer { get; }

    /// <summary>Erzeugt eine Signatur über data.</summary>
    byte[] Sign(ReadOnlySpan<byte> data);

    /// <summary>Liefert einen passenden Verifier mit dem zugehörigen Public Key.</summary>
    ILocalVerifier ToVerifier();
}
