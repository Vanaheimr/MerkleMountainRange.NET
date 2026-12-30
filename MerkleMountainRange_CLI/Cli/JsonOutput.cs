using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vanaheimr.Mmr.Cli
{

    internal static class JsonOutput
    {
        private static readonly JsonSerializerOptions _opts = new()
        {
            WriteIndented          = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            Converters             = { new JsonStringEnumConverter(), new HexBytesConverter() },
        };

        public static void Write<T>(T value)
        {
            // stdout — human-readable logs go to stderr via CliLogger.
            Console.Out.Write(JsonSerializer.Serialize(value, _opts));
            Console.Out.WriteLine();
        }

        /// <summary>Serializes byte[] fields as hex strings (instead of Base64).</summary>
        private sealed class HexBytesConverter : JsonConverter<byte[]>
        {
            public override byte[]? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
            {
                var s = reader.GetString();
                return s is null ? null : Convert.FromHexString(s);
            }

            public override void Write(Utf8JsonWriter writer, byte[] value, JsonSerializerOptions options)
                => writer.WriteStringValue(Convert.ToHexString(value));
        }
    }

    // ---- DTOs for structured CLI outputs ----

    internal sealed record InfoJsonResult(
        string  Command,
        string  Directory,
        long    Entries,
        long    MmrSize,
        long    LeafCount,
        string  FrameFormat,
        byte[]  Root);

    internal sealed record VerifyJsonResult(
        string                Command,
        string?               Directory,
        long                  EntriesChecked,
        long                  EntriesFailed,
        bool                  InternalConsistency,
        byte[]                RecomputedRoot,
        SnapshotCheckJson?    SnapshotCheck,
        bool                  Verified,
        IReadOnlyList<string> Warnings);

    internal sealed record SnapshotCheckJson(
        string?               File,
        bool                  RootMatches,
        bool                  LocalSignatureValid,
        string                LocalSignatureAlgorithmOid,
        bool                  Rfc3161TokenPresent,
        bool                  Rfc3161TokenValid,
        DateTimeOffset?       Rfc3161Timestamp,
        string?               Rfc3161SignerSubject,
        bool                  SignerCertificatePresent,
        bool                  SignerCertificateValidAtSignTime,
        bool                  SignerCertificateTrusted,
        DateTimeOffset?       SignerCertificateNotBefore,
        DateTimeOffset?       SignerCertificateNotAfter);

    internal sealed record VerifySnapshotJsonResult(
        string                Command,
        string                File,
        string                SignerId,
        DateTimeOffset        CreatedAt,
        long                  MmrSize,
        long                  LeafCount,
        byte[]                Root,
        string                LocalSignatureAlgorithmOid,
        string?               LocalSignatureAlgorithmName,
        bool                  LocalSignatureValid,
        bool                  Rfc3161TokenPresent,
        bool                  Rfc3161TokenValid,
        DateTimeOffset?       Rfc3161Timestamp,
        string?               Rfc3161SignerSubject,
        bool                  SignerCertificatePresent,
        bool                  SignerCertificateValidAtSignTime,
        bool                  SignerCertificateTrusted,
        DateTimeOffset?       SignerCertificateNotBefore,
        DateTimeOffset?       SignerCertificateNotAfter,
        IReadOnlyDictionary<string,string>? Attributes,
        bool                  Verified,
        IReadOnlyList<string> Warnings);

    internal sealed record ErsVerifyJsonResult(
        string                Command,
        string                File,
        string                Data,
        int                   ChainCount,
        IReadOnlyList<string> DigestAlgorithmOids,
        IReadOnlyList<ErsAtsJson> ArchiveTimeStamps,
        bool                  Verified);

    internal sealed record ErsAtsJson(
        int                   ChainIndex,
        int                   AtsIndex,
        DateTimeOffset        Timestamp,
        bool                  Valid,
        IReadOnlyList<string> Warnings);

    internal sealed record AppendJsonResult(
        string Command,
        string Directory,
        long   LeafIndex,
        long   LeafPosition,
        long   MmrSize,
        long   LeafCount,
        byte[] Root);

    internal sealed record VerifyChainJsonResult(
        string Command,
        string Directory,
        bool   Verified,
        int    SegmentCount);

    internal sealed record CheckVectorsJsonResult(
        string                Command,
        bool                  Verified,
        int                   ChecksRun,
        IReadOnlyList<string> Failures);

}
