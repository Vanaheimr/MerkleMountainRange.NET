# Vanaheimr.Mmr

Append-only Merkle Mountain Range (MMR) für manipulationssichere Log-Dateien
mit EdDSA/PQC-Signaturen, RFC 3161 Timestamping und RFC 4998 Long-Term-Validation.

## Repository-Layout

```
Vanaheimr.Mmr.sln
├── Vanaheimr.Mmr/              <- Library + CLI (Exe)
│   ├── Vanaheimr.Mmr.csproj
│   └── src/
│       ├── Core/               <- MMR, Stores, SecureLog, FrameFormat, Replay-Schutz
│       ├── Async/              <- AsyncSecureLog mit FlushBarrier
│       ├── Signing/            <- ECDSA/EdDSA/PQC, Snapshot-Signing/-Verify
│       │   └── Ers/            <- RFC 4998 EvidenceRecord
│       └── Cli/                <- mmr-Subcommands + JSON/ILogger
└── Vanaheimr.Mmr.Tests/        <- NUnit-Testprojekt (inkl. freetsa Integration)
```

## Features

- **MMR-Kern**: 1-indexierte kanonische Positionen, SHA-256 mit Domain-Separation,
  in-memory und file-backed Stores, Crash-Recovery beim Reopen.
- **Inclusion-Proofs** (auch für historische Zustände) und **Consistency-Proofs**
  zwischen beliebigen MMR-Größen, jeweils mit statischer Verifikation ohne Store.
- **SecureLog** mit pluggable `FrameFormat` (Default: `[ts:8 BE][len:4 BE][payload]`,
  log.dat hat 16-Byte-Präambel `[VHRLOG01][formatId][reserved]`); Legacy-Dateien
  ohne Präambel werden weiter gelesen.
- **Replay-Protection** über Sidecar-Datei `producers.idx`:
  `(producerId, producerSeq) → leafIndex` mit idempotenter Append-Semantik.
- **Async-Streaming-Append** mit bounded Channel, Batch-Flush, Backpressure und
  counter-basierter `FlushAsync`-Barrier.
- **Snapshot-Signing**:
  - ECDSA (P-256/384/521) via .NET `ECDsa`
  - **EdDSA** (Ed25519, Ed448) via BouncyCastle
  - **PQC** (ML-DSA-44/65/87, SLH-DSA-SHA2-128s/f/192s/f/256s/f) via BouncyCastle
  - Optional **RFC 3161** Timestamping mit konfigurierbarem TSA-Trust-Anchor
  - **Signer-Cert-Lifetime-Check** gegen TSA-Stempelzeit
  - **Audit-Attribute** (operator, host, build_hash, …) im signed snapshot —
    in Signatur eingebunden über kanonische Sortierung.
- **RFC 4998 ERS** (Evidence Record Syntax) für Long-Term-Validation:
  Timestamp-Renewal und Hash-Algorithm-Renewal als ATS-Chains, mit optionalen
  Trust-Anchors für die TSA-Cert-Kette.
- **Symmetrisches `ILocalSigner` / `ILocalVerifier` Interface**.
- **Verifier-CLI** mit Subcommands plus globalen Flags `--json`, `--quiet`,
  `--verbose` für strukturierte Ausgabe und ILogger-basiertes Logging.

## Build & Run

```bash
dotnet build -c Release
dotnet run --project Vanaheimr.Mmr -c Release -- selftest
```

## Test

```bash
# Schnelle Unit-Tests (kein Netzwerk)
dotnet test

# Inklusive Integration-Tests gegen freetsa.org
dotnet test --filter "TestCategory=Integration"
```

## Quick Start

```bash
# Klassischer ECDSA-Workflow mit Audit-Trail
dotnet run --project Vanaheimr.Mmr -- keygen --algorithm ecdsa-p256 \
  --out signer.pem --pub signer.pub.pem
dotnet run --project Vanaheimr.Mmr -- sign /var/log/cp42 \
  --key signer.pem --tsa https://freetsa.org/tsr \
  --standard-attrs --operator alice@oca.example \
  --attr build_hash=$(git rev-parse HEAD) \
  --out snap.bin
dotnet run --project Vanaheimr.Mmr -- verify-snapshot snap.bin \
  --public-key signer.pub.pem --json

# ML-DSA-65 (FIPS 204) post-quantum signing
dotnet run --project Vanaheimr.Mmr -- keygen --algorithm ml-dsa-65 \
  --out pq.pem --pub pq.pub.pem
dotnet run --project Vanaheimr.Mmr -- sign /var/log/cp42 \
  --algorithm ml-dsa-65 --key pq.pem --public-key pq.pub.pem \
  --out snap-pq.bin

# RFC 4998 Long-Term-Validation mit Trust-Anchor
dotnet run --project Vanaheimr.Mmr -- ers create snap.bin --out er.bin
dotnet run --project Vanaheimr.Mmr -- ers renew-ts er.bin \
  --tsa https://freetsa.org/tsr --out er-renewed.bin
dotnet run --project Vanaheimr.Mmr -- ers verify er-renewed.bin \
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
