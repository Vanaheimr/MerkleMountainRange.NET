# AGENTS.md

Guidance for AI coding agents working in this repository (`Vanaheimr.Mmr` / `MerkleMountainRange`).

## Project Overview

`Vanaheimr.Mmr` is a C# / .NET 11 implementation of an append-only **Merkle Mountain Range (MMR)** for tamper-evident log files, including:

- Inclusion proofs (current and historical) and append-only consistency proofs
- File-backed `SecureLog` with extensible `FrameFormat` registry, 3-file (+ `producers.idx`) power-loss recovery, bounded idempotent replay protection, optional `ILogger`, and segment-based `RotatingSecureLog` (`VHRSEG01` genesis anchors)
- `AsyncSecureLog` with bounded `Channel<T>`, batch flushing, and watermark-based `FlushAsync` barriers
- Snapshot signing & verification with ECDSA (P-256/384/521 via .NET `ECDsa`), EdDSA (Ed25519/Ed448), and Post-Quantum Cryptography (ML-DSA-44/65/87, SLH-DSA via native .NET 11 `MLDsa`/`SlhDsa` with automatic BouncyCastle fallback via `PqcBackend`), including optional signer-cert chain validation
- RFC 3161 trusted timestamping (`Rfc3161TimestampClient` with SHA-2 & SHA-3 support) and RFC 4998 Evidence Record Syntax (`EvidenceRecord`) for long-term validation

## Repository Layout

```text
MerkleMountainRange.slnx
├── global.json                        # Pins .NET 11 SDK (11.0.100+, latestFeature)
├── MerkleMountainRange/               # Core library (namespace: Vanaheimr.Mmr, Vanaheimr.Mmr.Signing, Vanaheimr.Mmr.Signing.Ers)
│   ├── MerkleMountainRange.csproj
│   ├── Core/                          # MmrPosition, MerkleMountainRange, Stores, Sha256MmrHasher, SecureLog, FrameFormat, ReplayProtectionStore
│   ├── Async/                         # AsyncSecureLog
│   └── Signing/                       # ILocalSigner/ILocalVerifier, ECDSA/BouncyCastle, SnapshotRecord/SignedSnapshot, Rfc3161TimestampClient
│       └── Ers/                       # RFC 4998 EvidenceRecord, ArchiveTimeStampChain, ArchiveTimeStamp
├── MerkleMountainRange_CLI/           # CLI executable (namespace: Vanaheimr.Mmr.Cli)
│   ├── MerkleMountainRange_CLI.csproj
│   ├── Program.cs                     # Entry point & command dispatch
│   └── Cli/                           # Subcommands (selftest, info, verify, sign, verify-snapshot, keygen, ers), CliArgs, CliLogger, JsonOutput
└── MerkleMountainRange_Tests/         # NUnit 5 test suite (namespace: Vanaheimr.Mmr.Tests)
```

## Build, Run & Test Commands

Target framework across all projects is **`net11.0`** with `<Features>$(Features);runtime-async=on</Features>`.

```bash
# Restore and build entire solution
dotnet build
dotnet build -c Release

# Run fast offline unit tests (excludes freetsa.org integration tests)
dotnet test --filter "TestCategory!=Integration"

# Run integration tests against https://freetsa.org/tsr (requires internet access)
dotnet test --filter "TestCategory=Integration"

# Run built-in CLI self-tests
dotnet run --project MerkleMountainRange_CLI -- selftest
```

> **Important:** Plain `dotnet test` also discovers `FreeTsaIntegrationTests` (`[Category("Integration")]` is not marked `[Explicit]`). Always pass `--filter "TestCategory!=Integration"` in offline or CI environments.

## Core Invariants & Binary Wire Formats

Do **not** change existing magic headers, domain-separation tags, endianness, or canonical serialization layouts without bumping format versions and keeping backward-compatible readers:

- **MMR Indexing (`MmrPosition`)**: 1-based canonical post-order positions; leaves have height `0`; all sizes/positions serialized as 8-byte Big-Endian.
- **Hash Domain Separation (`Sha256MmrHasher`)**:
  - `0x00` = Leaf (`[0x00][pos:8 BE][data]`)
  - `0x01` = Internal (`[0x01][pos:8 BE][left][right]`)
  - `0x02` = Bag (`[0x02][mmrSize:8 BE][left][right]`)
  - `0x03` = Root (`[0x03][mmrSize:8 BE][bagged]`, or empty suffix when MMR is empty)
- **File Formats**:
  - `mmr.dat`: `VHRMMR01` (8B) + version (`1`, 4B BE) + hashSize (4B BE) + flat hash array.
  - `log.dat`: `VHRLOG01` (8B) + formatId (1B) + 7 reserved zero bytes + frames. Legacy files without preamble must remain readable as `DefaultFrameFormat`.
  - `log.idx`: 8-byte BE file offsets into `log.dat`, indexed by 0-based `leafIndex`.
  - `producers.idx`: `[producerIdLen:2 BE][producerId UTF-8][producerSeq:8 BE][leafIndex:8 BE]`.
- **Snapshot & ERS Wire Formats**:
  - `SnapshotRecord`: writes V2 (`VHRSNAP2`) with attributes sorted by `StringComparer.Ordinal`; must remain able to parse V1 (`VHRSNAP1`).
  - `SignedSnapshot`: `VHRSGN01` followed by 4-byte BE length-prefixed fields (`record`, `tsa`, `algOid`, `sig`, `cert`).
  - `EvidenceRecord`: DER-encoded RFC 4998 ASN.1 `SEQUENCE` (`IMPLICIT TAGS`, `[0] digestAlgorithm`, `[2] reducedHashtree` with §5.2 `H_new(DER(prevSequence))`).

## Security & Cryptographic Guidelines

- Use `CryptographicOperations.FixedTimeEquals` for all hash/digest equality checks.
- Keep `MerkleMountainRange` (the core library) free of CLI/console dependencies (`Microsoft.Extensions.Logging.Console` belongs only in `MerkleMountainRange_CLI`).
- Validate bounds and integer overflow before slicing or allocating when parsing untrusted binary inputs (`SnapshotRecord`, `SignedSnapshot`, `EvidenceRecord`, `FileMmrStore`, `ReplayProtectionStore`).
- Always dispose cryptographic and I/O resources (`ECDsa`, `X509Certificate2`, `SafeFileHandle`, `FileStream`, `HttpClient`, `VerificationResult`, `SecureLog`, `AsyncSecureLog`).
- Never commit generated private keys (`.pem`) or temporary test log directories.

## Coding Conventions

- `.NET 11` (`net11.0`), `<Features>$(Features);runtime-async=on</Features>`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>enable</ImplicitUsings>` (must be preserved in all `.csproj` files, including any new projects).
- Prefer file-scoped namespaces, `sealed` classes/records, `Span<byte>` / `ReadOnlySpan<byte>`, and `System.Buffers.Binary.BinaryPrimitives`.
- XML doc comments and inline comments across the repository are written in English; preserve clarity and consistency when adding public APIs.
- All filesystem tests must use isolated temp directories (`Path.GetTempPath()` + unique GUID) and clean up in `[TearDown]` / `finally`.

## Verification Checklist Before Finishing Changes

1. `dotnet build -c Release` succeeds with 0 errors and 0 warnings.
2. `dotnet test --filter "TestCategory!=Integration"` passes.
3. `dotnet run --project MerkleMountainRange_CLI -- selftest` passes.
4. Any wire/file-format change includes round-trip and backward-compatibility tests.
