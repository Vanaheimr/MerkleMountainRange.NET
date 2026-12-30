using Microsoft.Extensions.Logging;
using Vanaheimr.Mmr.Signing;

namespace Vanaheimr.Mmr.Cli
{

    public static class SignCommand
    {
        public static async Task<int> RunAsync(string[] args)
        {
            string? dir = CliArgs.Positional(args, 0);
            if (dir is null)
            {
                Console.Error.WriteLine(
                    "Usage: mmr sign DIR --key PEM [--cert PEM] [--signer-id ID] [--algorithm NAME] " +
                    "[--tsa URL] [--out FILE] [--public-key PEM] " +
                    "[--standard-attrs] [--operator ID] [--build-hash HASH] [--attr KEY=VALUE]*");
                return 2;
            }

            string  keyPath    = CliArgs.Required(args, "--key");
            string? certPath   = CliArgs.GetOption(args, "--cert");
            string  signerId   = CliArgs.GetOption(args, "--signer-id") ?? Environment.MachineName;
            string? algName    = CliArgs.GetOption(args, "--algorithm");
            string? tsaUrl     = CliArgs.GetOption(args, "--tsa");
            string  outPath    = CliArgs.GetOption(args, "--out") ?? Path.Combine(dir, "snapshot.bin");
            string? pubKey     = CliArgs.GetOption(args, "--public-key");
            var     pqcBackend = SignatureAlgorithmInfo.ParsePqcBackend(CliArgs.GetOption(args, "--pqc-backend") ?? "auto");

            bool    stdAttrs = CliArgs.HasFlag(args, "--standard-attrs");
            string? opId     = CliArgs.GetOption(args, "--operator");
            string? bh       = CliArgs.GetOption(args, "--build-hash");

            var attrs = BuildAttributes(args, stdAttrs, opId, bh);

            var log_ = CliLogger.Get(args, "sign");
            using var log = SecureLog.Open(dir);
            var snap = log.CurrentSnapshot();
            log_.LogInformation("Snapshot: size={Sz} leaves={Lc}", snap.MmrSize, snap.LeafCount);
            log_.LogInformation("Root    : {Root}", Convert.ToHexString(snap.Root));

            SignatureAlgorithm? parsedAlg = algName is null ? null : SignatureAlgorithmInfo.ParseName(algName);
            ILocalSigner signer = LocalSignerFactory.LoadFromPem(keyPath, pubKey, certPath, parsedAlg, pqcBackend);
            log_.LogInformation("Signing with OID {Oid} ({Backend})", signer.AlgorithmOid, signer.GetType().Name);

            Rfc3161TimestampClient? tsa = null;
            if (tsaUrl is not null)
            {
                log_.LogInformation("Requesting RFC 3161 timestamp from {Url} ...", tsaUrl);
                tsa = new Rfc3161TimestampClient(new Uri(tsaUrl));
            }

            try
            {
                var snapshotSigner = new SnapshotSigner(signer, tsa);
                var signed = await snapshotSigner.SignAsync(snap, signerId, attrs).ConfigureAwait(false);
                signed.WriteToFile(outPath);
                log_.LogInformation("Wrote signed snapshot to {Path} ({Bytes} bytes)",
                    outPath, new FileInfo(outPath).Length);
                if (attrs is { Count: > 0 })
                    log_.LogInformation("Embedded {N} audit attribute(s).", attrs.Count);
                return 0;
            }
            finally
            {
                tsa?.Dispose();
                (signer as IDisposable)?.Dispose();
            }
        }

        private static IReadOnlyDictionary<string,string>? BuildAttributes(
            string[] args, bool stdAttrs, string? opId, string? buildHash)
        {
            var dict = new Dictionary<string,string>(StringComparer.Ordinal);
            if (stdAttrs)
                foreach (var (k, v) in SnapshotSigner.StandardAttributes(opId, buildHash))
                    dict[k] = v;
            else
            {
                if (opId      is not null) dict["operator"]   = opId;
                if (buildHash is not null) dict["build_hash"] = buildHash;
            }
            // Multiple --attr key=value
            for (int i = 0; i < args.Length - 1; i++)
            {
                if (args[i] == "--attr")
                {
                    var spec = args[i + 1];
                    var eq = spec.IndexOf('=');
                    if (eq <= 0) throw new ArgumentException($"--attr must be KEY=VALUE, got '{spec}'");
                    dict[spec[..eq]] = spec[(eq + 1)..];
                }
            }
            return dict.Count == 0 ? null : dict;
        }
    }

}
