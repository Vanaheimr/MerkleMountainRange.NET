namespace Vanaheimr.Mmr;

/// <summary>
/// Optionale Parameter für einen Append.  Wenn <see cref="ProducerId"/> gesetzt ist,
/// nutzt SecureLog Replay-Schutz: doppelte (ProducerId, ProducerSequence)-Paare
/// liefern den existierenden AppendResult zurück, ohne neu zu schreiben.
/// </summary>
public sealed record AppendOptions(
    string?  ProducerId       = null,
    long     ProducerSequence = 0);
