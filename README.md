# Merkle Mountain Range

Append-only Merkle Mountain Range (MMR) für manipulationssichere Log-Dateien
auf **.NET 11** (`net11.0`, `runtime-async=on`) mit ECDSA/EdDSA/PQC-Signaturen,
RFC 3161 Timestamping und RFC 4998 Long-Term-Validation.

## Repository-Layout

```
MerkleMountainRange.slnx
├── global.json                    <- Pinnt .NET 11 SDK (11.0.100+)
├── MerkleMountainRange/           <- Core Library
│   ├── MerkleMountainRange.csproj
│   ├── Core/                      <- MMR, Stores (RandomAccess), SecureLog, FrameFormat, Replay-Schutz
│   ├── Async/                     <- AsyncSecureLog mit Watermark-FlushBarrier
│   └── Signing/                   <- ECDSA/EdDSA/PQC, Snapshot-Signing/-Verify
│       └── Ers/                   <- RFC 4998 EvidenceRecord
├── MerkleMountainRange_CLI/       <- CLI (Exe)
│   ├── MerkleMountainRange_CLI.csproj
│   ├── Program.cs
│   └── Cli/                       <- Subcommands + JSON/ILogger
└── MerkleMountainRange_Tests/     <- NUnit 4 Testprojekt (inkl. CLI- & freetsa-Integrationstests)
```

## Features

- **MMR-Kern**: 1-indexierte kanonische Positionen, SHA-256 mit 4-Tag-Domain-Separation,
  in-memory und `RandomAccess`-basierte File-Stores, Thread-Safety sowie Crash-Recovery
  (abgerissene Hashes und unvollständige Peak-Rollups beim Reopen).
- **Inclusion-Proofs** (auch für historische Zustände) und **Consistency-Proofs**
  zwischen beliebigen MMR-Größen, jeweils mit statischer Verifikation ohne Store.
- **SecureLog** mit pluggable `FrameFormat` (Default: `[ts:8 BE][len:4 BE][payload]`,
  `log.dat` hat 16-Byte-Präambel `[VHRLOG01][formatId][reserved]`); Legacy-Dateien
  ohne Präambel bleiben les- und erweiterbar.
- **Replay-Protection** über Sidecar-Datei `producers.idx`:
  `(producerId, producerSeq) → leafIndex` mit idempotenter Append-/Batch-Semantik
  und sauberer Crash-Truncation defekter Tails.
- **Async-Streaming-Append** mit bounded `Channel<T>`, Batch-Flush, Backpressure und
  watermark-basierter `FlushAsync`-Barrier.
- **Snapshot-Signing & Verifikation**:
  - ECDSA (P-256/384/521) via .NET `ECDsa`
  - **EdDSA** (Ed25519, Ed448) via BouncyCastle
  - **PQC** (ML-DSA-44/65/87, SLH-DSA-SHA2-128s/f/192s/f/256s/f) wahlweise
    **nativ über .NET 11** (`MLDsa`/`SlhDsa`) mit automatischem Fallback auf
    BouncyCastle (`--pqc-backend auto|native|bouncycastle`) inkl. automatischer
    Public-Key-Ableitung aus PKCS#8 Private-Key-PEMs
  - Optional **RFC 3161** Timestamping mit automatischer Hash-Erkennung
    (SHA-256/384/512, SHA3-256/384/512) und konfigurierbarem TSA-Trust-Anchor
  - **Signer-Cert-Prüfung**: Laufzeit gegen Stempelzeit, kryptographische
    Public-Key-Bindung und optionale Trust-Anchor-Kette (`--signer-trust`)
  - **Audit-Attribute** (`operator`, `host`, `build_hash`, …) im signed snapshot —
    in die Signatur eingebunden über kanonische Sortierung (`StringComparer.Ordinal`).
- **RFC 4998 ERS** (Evidence Record Syntax) für Long-Term-Validation:
  Standardkonformes Time-Stamp-Renewal (§5.1) und Hash-Tree-Renewal (§5.2 mit
  `H_new(DER(ArchiveTimeStampSequence_alt))`, binär sortiertem `reducedHashtree [2]`
  und `digestAlgorithm [0]` mit IMPLICIT Tags) sowie Monotonie-,
  Renewal-vor-Ablauf- und optionaler TSA-Trust-Anchor-Prüfung.
- **Symmetrisches `ILocalSigner` / `ILocalVerifier` Interface**.
- **Verifier-CLI** mit Subcommands (`selftest`, `info`, `verify`, `sign`,
  `verify-snapshot`, `keygen`, `ers`), globalen Flags `--json`, `--quiet`, `--verbose`
  (an beliebiger Stelle vor oder nach dem Subcommand) und sauberem Exit-Code-Handling.

## Build & Run

```bash
dotnet build -c Release
dotnet run --project MerkleMountainRange_CLI -c Release -- selftest
```

## Test

```bash
# Schnelle Offline-Unit-Tests (ohne Netzwerk)
dotnet test --filter "TestCategory!=Integration"

# Integration-Tests gegen freetsa.org (benötigt Internetzugang; offline automatisch übersprungen)
dotnet test --filter "TestCategory=Integration"
```

## Quick Start

```bash
# Klassischer ECDSA-Workflow mit Audit-Trail
dotnet run --project MerkleMountainRange_CLI -- keygen --algorithm ecdsa-p256 \
  --out signer.pem --pub signer.pub.pem
dotnet run --project MerkleMountainRange_CLI -- sign /var/log/cp42 \
  --key signer.pem --tsa https://freetsa.org/tsr \
  --standard-attrs --operator alice@oca.example \
  --attr build_hash=$(git rev-parse HEAD) \
  --out snap.bin
dotnet run --project MerkleMountainRange_CLI -- verify-snapshot snap.bin \
  --public-key signer.pub.pem --signer-trust ca-roots.pem --json

# ML-DSA-65 (FIPS 204) post-quantum signing (Public Key wird automatisch abgeleitet)
dotnet run --project MerkleMountainRange_CLI -- keygen --algorithm ml-dsa-65 \
  --out pq.pem --pub pq.pub.pem
dotnet run --project MerkleMountainRange_CLI -- sign /var/log/cp42 \
  --algorithm ml-dsa-65 --key pq.pem --out snap-pq.bin

# RFC 4998 Long-Term-Validation mit Trust-Anchor
dotnet run --project MerkleMountainRange_CLI -- ers create snap.bin --out er.bin
dotnet run --project MerkleMountainRange_CLI -- ers renew-ts er.bin \
  --tsa https://freetsa.org/tsr --out er-renewed.bin
dotnet run --project MerkleMountainRange_CLI -- ers verify er-renewed.bin \
  --data snap.bin --tsa-trust freetsa-roots.pem --json
```

## Replay-Schutz

```csharp
using var log = SecureLog.Open("/var/log/cp42");
// Idempotenter Append: wenn (cp42, 100042) schon existiert,
// wird der vorherige AppendResult zurückgegeben — ohne neuen Eintrag.
var r = log.Append(payload, new AppendOptions(
    ProducerId: "cp42", ProducerSequence: 100042));
```
