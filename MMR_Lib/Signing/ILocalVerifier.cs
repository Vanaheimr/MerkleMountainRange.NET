namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// Pluggable lokaler Verifier — Gegenstück zu <see cref="ILocalSigner"/>.
/// </summary>
public interface ILocalVerifier
{
    /// <summary>OID des Signatur-Algorithmus, den dieser Verifier prüft.</summary>
    string AlgorithmOid { get; }

    /// <summary>Liefert true, wenn die Signatur über data unter dem Public Key gültig ist.</summary>
    bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);
}
