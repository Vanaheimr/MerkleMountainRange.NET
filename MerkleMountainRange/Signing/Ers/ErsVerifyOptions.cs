using System.Security.Cryptography.X509Certificates;

namespace Vanaheimr.Mmr.Signing.Ers
{

    /// <summary>Options for verifying an <see cref="EvidenceRecord"/>.</summary>
    public sealed class ErsVerifyOptions
    {
        /// <summary>Optional explicit TSA trust anchors (custom root trust).</summary>
        public X509Certificate2Collection?  TrustAnchors    { get; set; }

        /// <summary>Additional candidate certificates (intermediate CAs).</summary>
        public X509Certificate2Collection?  ExtraCandidates { get; set; }

        /// <summary>Enable online OCSP/CRL revocation checking. Default: false.</summary>
        public bool                         CheckRevocation { get; set; } = false;
    }

}
