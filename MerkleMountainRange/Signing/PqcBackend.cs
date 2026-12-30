namespace Vanaheimr.Mmr.Signing;

/// <summary>
/// Auswahl des Krypto-Backends für Post-Quantum-Algorithmen (ML-DSA, SLH-DSA).
/// </summary>
public enum PqcBackend
{
    /// <summary>
    /// Nutzt natives .NET <c>MLDsa</c>/<c>SlhDsa</c>, wenn die Plattform es unterstützt,
    /// und fällt ansonsten automatisch auf BouncyCastle zurück.
    /// </summary>
    Auto,

    /// <summary>
    /// Erzwingt natives .NET <c>MLDsa</c>/<c>SlhDsa</c> (wirft <see cref="PlatformNotSupportedException"/>,
    /// falls das Betriebssystem den Algorithmus nicht bereitstellt).
    /// </summary>
    Native,

    /// <summary>
    /// Erzwingt BouncyCastle.Cryptography (plattformunabhängige Managed-Implementierung).
    /// </summary>
    BouncyCastle,
}
