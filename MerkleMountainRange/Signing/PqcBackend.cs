namespace Vanaheimr.Mmr.Signing
{

    /// <summary>
    /// Selects the cryptographic backend for Post-Quantum algorithms (ML-DSA, SLH-DSA).
    /// </summary>
    public enum PqcBackend
    {
        /// <summary>
        /// Uses native .NET <c>MLDsa</c>/<c>SlhDsa</c> when supported by the OS,
        /// falling back automatically to BouncyCastle otherwise.
        /// </summary>
        Auto,

        /// <summary>
        /// Forces native .NET <c>MLDsa</c>/<c>SlhDsa</c> (throws <see cref="PlatformNotSupportedException"/>
        /// if the operating system does not support the algorithm).
        /// </summary>
        Native,

        /// <summary>
        /// Forces BouncyCastle.Cryptography (cross-platform managed implementation).
        /// </summary>
        BouncyCastle,
    }

}
