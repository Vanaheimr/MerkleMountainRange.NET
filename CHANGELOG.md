# Changelog

All notable changes to `Vanaheimr.Mmr` (`MerkleMountainRange.NET`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - Unreleased

### Added
- **Hybrid (Classical + Post-Quantum) Signatures (`VHRHYB01`)**:
  - Added 8 composite algorithms (`HybridEd25519MlDsa44`, `HybridEcdsaP256MlDsa44`, `HybridEd25519MlDsa65`, `HybridEcdsaP384MlDsa65`, `HybridEd448MlDsa87`, `HybridEcdsaP521MlDsa87`, `HybridEd25519SlhDsaSha2_128f`, `HybridEcdsaP256SlhDsaSha2_128f`) with OIDs `1.3.6.1.4.1.62850.1.1`–`.8`.
  - Added `HybridLocalSigner` and `HybridLocalVerifier` with domain-separated pre-image `M'`, `VHRHYB01` wire format, composite PKCS#8/SPKI PEM encoding, and `PqcBackend` support.
  - Integrated hybrid keygen, signing, auto-detection, and verification into `LocalSignerFactory`, `LocalVerifierFactory`, `SnapshotVerifier`, and the CLI.
- **Strictly Read-Only Mode**:
  - Added `FileMmrStore.OpenReadOnly`, `SecureLog.OpenReadOnly`, and `RotatingSecureLog.VerifyChainReadOnly` (never create or mutate files on disk).
  - Updated CLI `info` and `verify` to open read-only by default, and added `--recover` flag to `verify`.
- **New CLI Commands**:
  - `append <dir> --data <utf8> [--producer <id> --seq <int64>] [--json]`
  - `verify-chain <root-dir> [--json]`
  - `check-vectors <golden-vectors.json> [--json]`
  - Added `--tsa-hash` support to `sign`.
- **Packaging**: Added NuGet SourceLink/repository metadata (`RepositoryUrl`, `RepositoryType`, `PackageProjectUrl`, `PublishRepositoryUrl`, `ContinuousIntegrationBuild`).

### Fixed
- **`RotatingSecureLog`**:
  - `VerifyChain()` now fails if any intermediate segment is missing (`segId != prevSegId + 1`).
  - `RotateUnsafe()` now opens the next segment and durably writes its genesis anchor before disposing the active segment.
  - `NeedsRotationUnsafe()` no longer creates redundant empty genesis-only segments on oversized payloads.
  - `OpenSegment()` now safely opens the active segment read-only without file-sharing conflicts.
- **`SecureLog` & `ReplayProtectionStore`**:
  - Full-frame power-loss recovery now validates `lastOffset + headerSize + lastPayloadLen <= logDatLen` using checked arithmetic.
  - Safe recovery/rejection of partial 1–15 byte `VHRLOG01` preambles, leak-free error handling in `Open`, `ObjectDisposedException` checks, and thread-safe `Dispose()`.
  - `ReplayProtectionStore` compaction and pruning now rewrite atomically via `.tmp` + `Flush(true)` + `File.Move(..., overwrite: true)`.
- **Snapshots, Signing, RFC 3161 & RFC 4998 ERS**:
  - `SignedSnapshot` now preserves original `VHRSNAP1` / `VHRSNAP2` `RawRecordBytes` across parse/verify/serialize.
  - `SnapshotVerifier` now fails verification (instead of warning only) when verifier OID differs from snapshot OID.
  - `EvidenceRecord` now enforces per-chain digest algorithm consistency, passes 1-element `PartialHashtree[0]` through without double-hashing (RFC 4998 §4.2), rejects trailing DER bytes, bounds ASN.1/hashtree depth and width, converts malformed DER errors to `InvalidDataException`, and fails renewal-before-expiry if the previous TSA certificate expiry is unavailable.
  - ECDSA auto-load now infers SHA-256/384/512 from curve key size and preserves `FileNotFoundException` propagation.
  - Bounded `Rfc3161TimestampClient` HTTP responses (4 MiB default), case-insensitive content-type matching, and proper disposal of CMS certificates.
  - Checked arithmetic in `MmrPosition`, constant-time root comparison in CLI `verify`, and global flag handling before `ers` subcommands (`--json ers verify ...`).

## [1.0.0]

### Added
- Initial release of `Vanaheimr.Mmr` library, CLI, and NUnit test suite:
  - 1-based canonical MMR with SHA-256 4-tag domain separation, inclusion proofs, and consistency proofs.
  - `FileMmrStore`, `SecureLog`, `AsyncSecureLog`, `ReplayProtectionStore`, and `RotatingSecureLog`.
  - ECDSA, EdDSA, and FIPS 204/205 PQC snapshot signing (native .NET 11 + BouncyCastle).
  - RFC 3161 timestamp client and RFC 4998 Evidence Record Syntax (ERS).
