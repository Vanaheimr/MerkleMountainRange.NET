# AGENTS.md

Guidance for AI coding agents working in this repository (`Vanaheimr.Mmr` / `MerkleMountainRange.NET`).

## Project Overview

`Vanaheimr.Mmr` is the C# / .NET 11 reference implementation of an append-only **Merkle Mountain Range (MMR)** for tamper-evident log files, conforming to [MMRConformanceTests/SPEC.md](https://github.com/Vanaheimr/MMRConformanceTests/blob/master/SPEC.md):

- Inclusion proofs (current and historical) and append-only consistency proofs
- File-backed `SecureLog` with `OpenReadOnly` mode, extensible `FrameFormat` registry, full-payload 3-file (+ `producers.idx`) power-loss recovery, atomic `ReplayProtectionStore` compaction, optional `ILogger`, and segment-based `RotatingSecureLog` (`VHRSEG01` genesis anchors, interior-gap rejection)
- `AsyncSecureLog` with bounded `Channel<T>`, batch flushing, and watermark-based `FlushAsync` barriers
- Snapshot signing & verification across **22 algorithms**: ECDSA (P-256/384/521 via .NET `ECDsa`), EdDSA (Ed25519/Ed448), FIPS 204 ML-DSA (44/65/87), FIPS 205 SLH-DSA-SHA2 (128s/f–256s/f) via native .NET 11 `MLDsa`/`SlhDsa` with automatic BouncyCastle fallback (`PqcBackend`), and **8 Hybrid Classical+PQC (`VHRHYB01`)** algorithms (`HybridLocalSigner`/`HybridLocalVerifier`)
- RFC 3161 trusted timestamping (`Rfc3161TimestampClient` with SHA-2 & SHA-3 support) and RFC 4998 Evidence Record Syntax (`EvidenceRecord`) for long-term validation

## Repository Layout

```text
MerkleMountainRange.slnx
├── .editorconfig                      # Enforces block-scoped namespaces across all *.cs files
├── global.json                        # Pins .NET 11 SDK (11.0.100+, latestFeature)
├── MerkleMountainRange/               # Core library (Vanaheimr.Mmr, Vanaheimr.Mmr.Signing, Vanaheimr.Mmr.Signing.Ers)
│   ├── Core/                          # MmrPosition, MerkleMountainRange, Stores, Sha256MmrHasher, SecureLog, FrameFormat, ReplayProtectionStore, RotatingSecureLog
│   ├── Async/                         # AsyncSecureLog
│   └── Signing/                       # ILocalSigner/ILocalVerifier, ECDSA/BC/NativePqc/Hybrid, SnapshotRecord/SignedSnapshot, Rfc3161TimestampClient, Ers/
├── MerkleMountainRange_CLI/           # CLI executable (selftest, info, verify, append, prove, verify-proof, verify-chain, sign, verify-snapshot, keygen, ers, check-vectors)
└── MerkleMountainRange_Tests/         # NUnit 5 test suite (incl. HybridSignatureTests & NistAcvpKatTests)
```

## Build, Run & Test Commands

Target framework across all projects is **`net11.0`** with `<Features>$(Features);runtime-async=on</Features>`.

```bash
# Restore and build entire solution
dotnet build MerkleMountainRange.slnx -c Release

# Run fast offline unit & CLI tests (excludes freetsa.org integration tests)
dotnet test MerkleMountainRange_Tests/MerkleMountainRange_Tests.csproj -c Release --filter "TestCategory!=Integration"

# Run integration tests against https://freetsa.org/tsr (requires internet access)
dotnet test --filter "TestCategory=Integration"

# Run built-in CLI self-tests
dotnet run --project MerkleMountainRange_CLI -c Release -- selftest
```

> **Important:** Plain `dotnet test` also discovers `FreeTsaIntegrationTests` (`[Category("Integration")]`). Always pass `--filter "TestCategory!=Integration"` in offline or CI environments.

## Core Invariants & Binary Wire Formats

Do **not** change existing magic headers, domain-separation tags, endianness, or canonical serialization layouts without bumping format versions and keeping backward-compatible readers (see `MMRConformanceTests/SPEC.md`):

- **MMR Indexing (`MmrPosition`)**: 1-based canonical post-order positions; leaves have height `0`; checked 64-bit arithmetic; 8-byte Big-Endian.
- **Hash Domain Separation (`Sha256MmrHasher`)**: `0x00` Leaf, `0x01` Internal, `0x02` Bag, `0x03` Root.
- **File & Envelope Formats**: `VHRMMR01` (`mmr.dat`), `VHRLOG01` + legacy preamble-less (`log.dat`), `log.idx`, atomic `producers.idx`, `VHRSEG01` (`SegmentGenesisAnchor`), `VHRSNAP1`/`VHRSNAP2`, `VHRSGN01` (preserving `RawRecordBytes`), `VHRHYB01` (hybrid signatures), `VHRPRF01` (CLI proof JSON), DER RFC 4998 `EvidenceRecord`.
- **Read-Only CLI Default**: `info`, `verify`, `sign`, `prove`, and `verify-chain` MUST open read-only (`SecureLog.OpenReadOnly`) and fail on missing directories without creating files; only `verify --recover` opens read-write to run 3-file recovery.

## Security & Coding Conventions

- **Block-scoped namespaces ONLY** (enforced in `.editorconfig`: `namespace Vanaheimr.Mmr\n{\n\n    ...\n\n}` with 4-space indentation). Never introduce file-scoped `namespace Foo;` declarations.
- Preserve `net11.0`, `<Features>$(Features);runtime-async=on</Features>`, `<Nullable>enable</Nullable>`, `<ImplicitUsings>enable</ImplicitUsings>`.
- Use `CryptographicOperations.FixedTimeEquals` for all hash/digest equality checks and `CryptographicOperations.ZeroMemory` for sensitive key buffers.
- Validate bounds, depth limits (max 64 ASN.1), HTTP response size caps (4 MiB), and integer overflows before allocating when parsing untrusted inputs.
- Always dispose cryptographic and I/O resources. Never commit `.pem` keys or temporary test directories.

## Verification Checklist Before Finishing Changes

1. Zero file-scoped namespaces in any `*.cs` file.
2. `dotnet build MerkleMountainRange.slnx -c Release` succeeds with **0 errors and 0 warnings**.
3. `dotnet test --filter "TestCategory!=Integration"` passes 100%.
4. `selftest` passes.
5. Push commits to `origin`, `git1`, and `git2`.
