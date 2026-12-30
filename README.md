# Merkle Mountain Range for C# / .NET

[![CI](https://github.com/Vanaheimr/MerkleMountainRange.NET/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.NET/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MerkleMountainRange.NET/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MerkleMountainRange.NET/actions/workflows/nightly.yml)
[![Conformance CI](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)

Append-only Merkle Mountain Range (MMR) library and CLI for tamper-evident log files
on **.NET 11** (`net11.0`, `runtime-async=on`) with ECDSA/EdDSA/Post-Quantum signatures,
RFC 3161 trusted timestamping, and RFC 4998 long-term validation.

## Repository Layout

```text
MerkleMountainRange.slnx
├── global.json                        # Pins .NET 11 SDK (11.0.100+)
├── MerkleMountainRange/               # Core library (NuGet: Vanaheimr.Mmr)
│   ├── MerkleMountainRange.csproj
│   ├── Core/                          # MMR, RandomAccess stores, SecureLog, RotatingSecureLog, FrameFormat, ReplayProtectionStore
│   ├── Async/                         # AsyncSecureLog with watermark FlushBarrier
│   └── Signing/                       # ECDSA/EdDSA/PQC (native .NET + BouncyCastle), Snapshot signing & verification
│       └── Ers/                       # RFC 4998 EvidenceRecord (§5.1 / §5.2)
├── MerkleMountainRange_CLI/           # CLI executable
│   ├── MerkleMountainRange_CLI.csproj
│   ├── Program.cs
│   └── Cli/                           # Subcommands + JSON/ILogger output
└── MerkleMountainRange_Tests/         # NUnit 5 test suite (unit, CLI, offline ERS, FreeTSA integration)
```

## Features

- **MMR Core**: 1-based canonical positions, SHA-256 with 4-tag domain separation
  (`0x00` Leaf, `0x01` Internal, `0x02` Bag, `0x03` Root), in-memory and
  `RandomAccess`-backed file stores, thread safety, and crash recovery
  (truncated trailing hashes and incomplete peak rollups on reopen).
- **Inclusion Proofs** (including historical states) and **Consistency Proofs**
  between any two MMR sizes, each statically verifiable without the store.
- **SecureLog** with extensible `FrameFormat` registry (`FrameFormat.Register(...)`,
  default header: `[ts:8 BE][len:4 BE][payload]`; `log.dat` uses a 16-byte preamble
  `[VHRLOG01][formatId][reserved]`). Legacy files without a preamble remain readable
  and appendable. Includes full **3-file (+ `producers.idx`) power-loss recovery**
  and optional `ILogger` diagnostics.
- **RotatingSecureLog** for resource-constrained embedded/charging-station deployments:
  segmented rotation by entry count or byte limit (`seg-000000`, `seg-000001`, …),
  cryptographic **genesis anchors** (`VHRSEG01`) chaining each new segment to the
  previous segment's final snapshot root, `VerifyChain()`, and automatic pruning
  beyond `MaxRetainedSegments`.
- **Replay Protection** via the `producers.idx` sidecar file:
  `(producerId, producerSeq) -> leafIndex` with idempotent append/batch semantics,
  optional bounded FIFO in-memory window (`maxReplayEntries`), `Compact()`, and
  clean crash truncation of corrupted trailing records.
- **Async Streaming Append** (`AsyncSecureLog`) with bounded `Channel<T>`, batch
  flushing, backpressure, and contiguous watermark-based `FlushAsync` barriers.
- **Snapshot Signing & Verification**:
  - **ECDSA** (P-256/384/521) via .NET `ECDsa`
  - **EdDSA** (Ed25519, Ed448) via BouncyCastle
  - **Post-Quantum (PQC)** (ML-DSA-44/65/87, SLH-DSA-SHA2-128s/f/192s/f/256s/f) via
    **native .NET 11** (`MLDsa`/`SlhDsa`) with automatic BouncyCastle fallback
    (`--pqc-backend auto|native|bouncycastle`) and automatic public-key derivation
    from PKCS#8 private-key PEMs
  - Optional **RFC 3161** timestamping with automatic hash algorithm detection
    (SHA-256/384/512, SHA3-256/384/512) and configurable TSA trust anchors
  - **Signer Certificate Validation**: validity window against signing/TSA time,
    cryptographic public-key binding, and optional trust-anchor chain (`--signer-trust`)
  - **Audit Attributes** (`operator`, `host`, `build_hash`, …) bound into the signed
    snapshot via canonical sorting (`StringComparer.Ordinal`).
- **RFC 4998 ERS** (Evidence Record Syntax) for long-term validation:
  standards-compliant time-stamp renewal (§5.1) and hash-tree renewal (§5.2 with
  `H_new(DER(prevArchiveTimeStampSequence))`, binary-sorted `reducedHashtree [2]`,
  and `digestAlgorithm [0]` using IMPLICIT tags), plus timestamp monotonicity,
  renewal-before-expiry, and optional TSA trust-anchor validation.
- **Symmetric `ILocalSigner` / `ILocalVerifier` Interfaces** including async
  `ILocalSigner.SignAsync(...)` for TPM, HSM, PKCS#11, and cloud KMS backends.
- **Verifier CLI** with subcommands (`selftest`, `info`, `verify`, `sign`,
  `verify-snapshot`, `keygen`, `ers`), global flags `--json`, `--quiet`, `--verbose`
  accepted anywhere (before or after the subcommand), and consistent exit codes.

## Build & Run

```bash
dotnet build -c Release
dotnet run --project MerkleMountainRange_CLI -c Release -- selftest
```

## Test

```bash
# Fast offline unit & CLI tests (no network required)
dotnet test --filter "TestCategory!=Integration"

# Live integration tests against freetsa.org (requires internet; auto-skipped offline)
dotnet test --filter "TestCategory=Integration"
```

## Quick Start

```bash
# Classical ECDSA workflow with audit trail
dotnet run --project MerkleMountainRange_CLI -- keygen --algorithm ecdsa-p256 \
  --out signer.pem --pub signer.pub.pem
dotnet run --project MerkleMountainRange_CLI -- sign /var/log/cp42 \
  --key signer.pem --tsa https://freetsa.org/tsr \
  --standard-attrs --operator alice@oca.example \
  --attr build_hash=$(git rev-parse HEAD) \
  --out snap.bin
dotnet run --project MerkleMountainRange_CLI -- verify-snapshot snap.bin \
  --public-key signer.pub.pem --signer-trust ca-roots.pem --json

# ML-DSA-65 (FIPS 204) post-quantum signing (public key derived automatically)
dotnet run --project MerkleMountainRange_CLI -- keygen --algorithm ml-dsa-65 \
  --out pq.pem --pub pq.pub.pem
dotnet run --project MerkleMountainRange_CLI -- sign /var/log/cp42 \
  --algorithm ml-dsa-65 --key pq.pem --out snap-pq.bin

# RFC 4998 long-term validation with trust anchor
dotnet run --project MerkleMountainRange_CLI -- ers create snap.bin --out er.bin
dotnet run --project MerkleMountainRange_CLI -- ers renew-ts er.bin \
  --tsa https://freetsa.org/tsr --out er-renewed.bin
dotnet run --project MerkleMountainRange_CLI -- ers verify er-renewed.bin \
  --data snap.bin --tsa-trust freetsa-roots.pem --json
```

## Replay Protection & Log Rotation

```csharp
using var log = SecureLog.Open("/var/log/cp42", maxReplayEntries: 100_000);
// Idempotent append: if (cp42, 100042) already exists,
// the previous AppendResult is returned without writing a duplicate entry.
var r = log.Append(payload, new AppendOptions(
    ProducerId: "cp42", ProducerSequence: 100042));

// Segmented log rotation with cryptographic genesis anchors (VHRSEG01)
using var rotating = RotatingSecureLog.Open(
    "/var/log/cp42-segments",
    new RotationPolicy(MaxEntriesPerSegment: 50_000, MaxBytesPerSegment: 32 * 1024 * 1024, MaxRetainedSegments: 12));
rotating.Append(payload);
```

## Conformance & Interoperability

Cross-implementation binary wire-format compatibility, frozen golden test vectors, 14-algorithm cryptographic cross-verification, RFC 3161 / RFC 4998 ERS interop, OpenSSL CLI checks, and comparative benchmarks are verified continuously in:

- **[Vanaheimr/MMRConformanceTests](https://github.com/Vanaheimr/MMRConformanceTests)** [![Conformance CI](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MMRConformanceTests/actions/workflows/ci.yml)

Sibling implementations tested for byte-for-byte interoperability:

- **TypeScript**: [Vanaheimr/MerkleMountainRange.TS](https://github.com/Vanaheimr/MerkleMountainRange.TS)
- **Rust**: [Vanaheimr/MerkleMountainRange.RS](https://github.com/Vanaheimr/MerkleMountainRange.RS)
