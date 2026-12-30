using System.Reflection;
using System.Security.Cryptography;

namespace Vanaheimr.Mmr.Signing;

public sealed class SnapshotSigner
{
    private readonly ILocalSigner            _signer;
    private readonly Rfc3161TimestampClient? _tsa;
    private readonly HashAlgorithmName        _tsaHashAlg;

    public SnapshotSigner(
        ILocalSigner             signer,
        Rfc3161TimestampClient?  timestampAuthority = null,
        HashAlgorithmName?       tsaHashAlgorithm   = null)
    {
        ArgumentNullException.ThrowIfNull(signer);
        _signer     = signer;
        _tsa        = timestampAuthority;
        _tsaHashAlg = tsaHashAlgorithm ?? HashAlgorithmName.SHA256;
    }

    public Task<SignedSnapshot> SignAsync(
        Snapshot          snapshot,
        string            signerId,
        int               hashAlgorithmId  = SnapshotRecord.HashAlgSha256,
        CancellationToken cancellationToken = default)
        => SignAsync(snapshot, signerId, attributes: null, hashAlgorithmId, cancellationToken);

    /// <summary>
    /// Signiert einen Snapshot mit optionalem Audit-Trail in Form eines Attribute-Bags.
    /// Empfohlene Schlüssel: "operator", "host", "process_id", "tool_version", "build_hash".
    /// </summary>
    public async Task<SignedSnapshot> SignAsync(
        Snapshot                            snapshot,
        string                              signerId,
        IReadOnlyDictionary<string,string>? attributes,
        int                                 hashAlgorithmId   = SnapshotRecord.HashAlgSha256,
        CancellationToken                   cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(signerId);

        var nonce = new byte[16];
        RandomNumberGenerator.Fill(nonce);

        var record = new SnapshotRecord(
            MmrSize:         snapshot.MmrSize,
            LeafCount:       snapshot.LeafCount,
            HashAlgorithmId: hashAlgorithmId,
            Root:            snapshot.Root,
            CreatedAt:       DateTimeOffset.UtcNow,
            Nonce:           nonce,
            SignerId:        signerId,
            Attributes:      attributes);

        byte[] canonical = record.ToCanonicalBytes();
        byte[] localSig  = _signer.Sign(canonical);

        byte[]? tsaToken = null;
        if (_tsa is not null)
        {
            tsaToken = await _tsa.RequestTokenAsync(
                data:              canonical,
                hashAlgorithm:     _tsaHashAlg,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }

        return new SignedSnapshot(
            Record:                     record,
            Rfc3161Token:               tsaToken,
            LocalSignatureAlgorithmOid: _signer.AlgorithmOid,
            LocalSignature:             localSig,
            SignerCertificateDer:       _signer.CertificateDer);
    }

    /// <summary>
    /// Hilfsfunktion: erzeugt ein Standard-Attributes-Bag mit Operator/Host/Tool-Version etc.
    /// </summary>
    public static IReadOnlyDictionary<string,string> StandardAttributes(
        string?  operatorId   = null,
        string?  buildHash    = null,
        string?  customTool   = null)
    {
        var dict = new Dictionary<string,string>(StringComparer.Ordinal)
        {
            ["host"]         = Environment.MachineName,
            ["process_id"]   = Environment.ProcessId.ToString(),
            ["tool_version"] = customTool ?? AssemblyName(),
            ["os"]           = Environment.OSVersion.ToString(),
            ["clr"]          = Environment.Version.ToString(),
        };
        if (operatorId is not null) dict["operator"]   = operatorId;
        if (buildHash  is not null) dict["build_hash"] = buildHash;
        return dict;
    }

    private static string AssemblyName()
    {
        var asm = Assembly.GetEntryAssembly() ?? Assembly.GetExecutingAssembly();
        var name = asm.GetName();
        return $"{name.Name} {name.Version}";
    }
}
