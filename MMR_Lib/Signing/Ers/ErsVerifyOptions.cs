using System.Security.Cryptography.X509Certificates;

namespace Vanaheimr.Mmr.Signing.Ers;

/// <summary>Optionen für die Verifikation eines EvidenceRecord.</summary>
public sealed class ErsVerifyOptions
{
    /// <summary>Optional explizite TSA-Trust-Anchors (Custom Root Trust).</summary>
    public X509Certificate2Collection?  TrustAnchors    { get; set; }

    /// <summary>Zusätzliche Kandidaten-Certs (Intermediate-CAs).</summary>
    public X509Certificate2Collection?  ExtraCandidates { get; set; }

    /// <summary>OCSP/CRL-Revocation prüfen.  Default: false.</summary>
    public bool                         CheckRevocation { get; set; } = false;
}
