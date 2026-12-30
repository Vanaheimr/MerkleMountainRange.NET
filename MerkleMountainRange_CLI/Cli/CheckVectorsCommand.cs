using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Vanaheimr.Mmr.Signing;
using Vanaheimr.Mmr.Signing.Ers;

namespace Vanaheimr.Mmr.Cli
{

    public static class CheckVectorsCommand
    {
        public static int Run(string[] args)
        {
            string? vectorPath = CliArgs.Positional(args, 0);
            if (vectorPath is null)
            {
                Console.Error.WriteLine("Usage: mmr check-vectors GOLDEN_VECTORS.json [--json]");
                return 2;
            }

            bool json = CliArgs.HasFlag(args, "--json");
            var  log_ = CliLogger.Get(args, "check-vectors");

            string rawJson = File.ReadAllText(vectorPath);
            using var doc  = JsonDocument.Parse(rawJson);
            var root       = doc.RootElement;

            int checksRun = 0;
            var failures  = new List<string>();

            void Check(bool condition, string name, string? detail = null)
            {
                checksRun++;
                if (!condition)
                    failures.Add(detail is null ? name : $"{name}: {detail}");
            }

            // 1) positionMath
            if (root.TryGetProperty("positionMath", out var pm))
            {
                if (pm.TryGetProperty("heights", out var heights))
                {
                    foreach (var item in heights.EnumerateArray())
                    {
                        long pos = item.GetProperty("position").GetInt64();
                        int  exp = item.GetProperty("height").GetInt32();
                        int  act = MmrPosition.Height(pos);
                        Check(act == exp, $"positionMath.heights[{pos}]", $"expected {exp}, got {act}");
                    }
                }

                if (pm.TryGetProperty("leafCountToSize", out var lcs))
                {
                    foreach (var item in lcs.EnumerateArray())
                    {
                        long lc      = item.GetProperty("leafCount").GetInt64();
                        long expSize = item.GetProperty("mmrSize").GetInt64();
                        long actSize = MmrPosition.LeafCountToSize(lc);
                        Check(actSize == expSize, $"positionMath.leafCountToSize[{lc}]", $"expected {expSize}, got {actSize}");

                        var expPeaks = item.GetProperty("peaks").EnumerateArray().Select(e => e.GetInt64()).ToList();
                        var actPeaks = MmrPosition.Peaks(expSize);
                        Check(actPeaks.SequenceEqual(expPeaks), $"positionMath.peaks[{expSize}]",
                            $"expected [{string.Join(",", expPeaks)}], got [{string.Join(",", actPeaks)}]");
                    }
                }

                if (pm.TryGetProperty("validSizes", out var vs))
                {
                    foreach (var item in vs.EnumerateArray())
                    {
                        long sz       = item.GetProperty("size").GetInt64();
                        bool expValid = item.GetProperty("isValid").GetBoolean();
                        long expBelow = item.GetProperty("largestValidAtOrBelow").GetInt64();

                        bool actValid = MmrPosition.IsValidSize(sz);
                        long actBelow = MmrPosition.LargestValidSizeAtOrBelow(sz);
                        Check(actValid == expValid, $"positionMath.isValidSize[{sz}]", $"expected {expValid}, got {actValid}");
                        Check(actBelow == expBelow, $"positionMath.largestValidAtOrBelow[{sz}]", $"expected {expBelow}, got {actBelow}");
                    }
                }
            }

            // 2) hashVectors
            var hasher = new Sha256MmrHasher();
            if (root.TryGetProperty("hashVectors", out var hv))
            {
                byte[] left32  = Enumerable.Repeat((byte)0x11, 32).ToArray();
                byte[] right32 = Enumerable.Repeat((byte)0x22, 32).ToArray();

                CheckHex(hv, "leafPos1Hello", hasher.HashLeaf(1, "hello"u8), Check);
                CheckHex(hv, "internalPos3",  hasher.HashInternal(3, left32, right32), Check);
                CheckHex(hv, "bagSize11",     hasher.HashBag(11, left32, right32), Check);
                CheckHex(hv, "rootEmpty",     hasher.HashRoot(0, ReadOnlySpan<byte>.Empty), Check);
                CheckHex(hv, "rootSize11",    hasher.HashRoot(11, left32), Check);
            }

            // 3) mmrRoots
            if (root.TryGetProperty("mmrRoots", out var rootsArr))
            {
                using var store = new InMemoryMmrStore(hasher.HashSize);
                using var mmr   = new MerkleMountainRange(store, hasher);

                int idx = 0;
                foreach (var item in rootsArr.EnumerateArray())
                {
                    long expLeafCount = item.GetProperty("leafCount").GetInt64();
                    long expSize      = item.GetProperty("mmrSize").GetInt64();
                    string expRoot    = item.GetProperty("root").GetString()!;

                    if (idx == 0)
                    {
                        Check(mmr.LeafCount == expLeafCount && mmr.Size == expSize,
                            "mmrRoots[0].size", $"expected ({expLeafCount},{expSize}), got ({mmr.LeafCount},{mmr.Size})");
                        string actRoot = Convert.ToHexString(mmr.ComputeRoot());
                        Check(string.Equals(actRoot, expRoot, StringComparison.OrdinalIgnoreCase),
                            "mmrRoots[0].root", $"expected {expRoot}, got {actRoot}");
                    }
                    else
                    {
                        var r = mmr.Append(Encoding.UTF8.GetBytes($"event-{idx - 1}"));
                        Check(mmr.LeafCount == expLeafCount && r.NewSize == expSize,
                            $"mmrRoots[{idx}].size", $"expected ({expLeafCount},{expSize}), got ({mmr.LeafCount},{r.NewSize})");

                        if (item.TryGetProperty("leafPosition", out var lpEl))
                        {
                            long expLp = lpEl.GetInt64();
                            Check(r.LeafPosition == expLp, $"mmrRoots[{idx}].leafPosition", $"expected {expLp}, got {r.LeafPosition}");
                        }
                        if (item.TryGetProperty("leafHash", out var lhEl))
                        {
                            string expLh = lhEl.GetString()!;
                            string actLh = Convert.ToHexString(r.LeafHash);
                            Check(string.Equals(actLh, expLh, StringComparison.OrdinalIgnoreCase),
                                $"mmrRoots[{idx}].leafHash", $"expected {expLh}, got {actLh}");
                        }
                        string actRoot = Convert.ToHexString(r.Root);
                        Check(string.Equals(actRoot, expRoot, StringComparison.OrdinalIgnoreCase),
                            $"mmrRoots[{idx}].root", $"expected {expRoot}, got {actRoot}");
                    }
                    idx++;
                }
            }

            // 4) secureLogVector
            if (root.TryGetProperty("secureLogVector", out var slv))
            {
                string tmpDir = Path.Combine(Path.GetTempPath(), $"vmmr-vecchk-{Guid.NewGuid():N}");
                Directory.CreateDirectory(tmpDir);
                try
                {
                    File.WriteAllBytes(Path.Combine(tmpDir, "mmr.dat"), Convert.FromHexString(slv.GetProperty("mmrDatHex").GetString()!));
                    File.WriteAllBytes(Path.Combine(tmpDir, "log.dat"), Convert.FromHexString(slv.GetProperty("logDatHex").GetString()!));
                    File.WriteAllBytes(Path.Combine(tmpDir, "log.idx"), Convert.FromHexString(slv.GetProperty("logIdxHex").GetString()!));
                    if (slv.TryGetProperty("producersIdxHex", out var prodEl))
                        File.WriteAllBytes(Path.Combine(tmpDir, "producers.idx"), Convert.FromHexString(prodEl.GetString()!));

                    using var slog = SecureLog.OpenReadOnly(tmpDir);
                    long   expEntries = slv.GetProperty("entryCount").GetInt64();
                    long   expMmrSize = slv.GetProperty("mmrSize").GetInt64();
                    string expRoot    = slv.GetProperty("root").GetString()!;

                    Check(slog.EntryCount == expEntries, "secureLogVector.entryCount", $"expected {expEntries}, got {slog.EntryCount}");
                    Check(slog.MmrSize == expMmrSize,    "secureLogVector.mmrSize",    $"expected {expMmrSize}, got {slog.MmrSize}");

                    string actRoot = Convert.ToHexString(slog.ComputeRoot());
                    Check(string.Equals(actRoot, expRoot, StringComparison.OrdinalIgnoreCase),
                        "secureLogVector.root", $"expected {expRoot}, got {actRoot}");
                    Check(slog.VerifyInternalConsistency(), "secureLogVector.internalConsistency");
                    for (long i = 0; i < slog.EntryCount; i++)
                        Check(slog.VerifyEntry(i), $"secureLogVector.verifyEntry[{i}]");
                }
                catch (Exception ex)
                {
                    Check(false, "secureLogVector", ex.Message);
                }
                finally
                {
                    if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, true);
                }
            }

            // 5) wireFormats
            if (root.TryGetProperty("wireFormats", out var wf))
            {
                if (wf.TryGetProperty("segmentGenesisAnchorHex", out var sgaEl))
                {
                    try
                    {
                        byte[] raw = Convert.FromHexString(sgaEl.GetString()!);
                        bool parsed = SegmentGenesisAnchor.TryParse(raw, out var anchor) && anchor is not null;
                        Check(parsed, "wireFormats.segmentGenesisAnchor.parse");
                        if (parsed)
                        {
                            byte[] rt = anchor!.ToBytes();
                            Check(CryptographicOperations.FixedTimeEquals(raw, rt),
                                "wireFormats.segmentGenesisAnchor.roundtrip");
                        }
                    }
                    catch (Exception ex) { Check(false, "wireFormats.segmentGenesisAnchor", ex.Message); }
                }

                if (wf.TryGetProperty("snapshotRecordV2Hex", out var srEl))
                {
                    try
                    {
                        byte[] raw = Convert.FromHexString(srEl.GetString()!);
                        var rec    = SnapshotRecord.ParseCanonical(raw);
                        byte[] rt  = rec.ToCanonicalBytes();
                        Check(CryptographicOperations.FixedTimeEquals(raw, rt),
                            "wireFormats.snapshotRecordV2.roundtrip");
                    }
                    catch (Exception ex) { Check(false, "wireFormats.snapshotRecordV2", ex.Message); }
                }

                if (wf.TryGetProperty("signedSnapshotHex", out var ssEl))
                {
                    try
                    {
                        byte[] raw = Convert.FromHexString(ssEl.GetString()!);
                        var signed = SignedSnapshot.Parse(raw);
                        byte[] rt  = signed.Serialize();
                        Check(CryptographicOperations.FixedTimeEquals(raw, rt),
                            "wireFormats.signedSnapshot.roundtrip");
                    }
                    catch (Exception ex) { Check(false, "wireFormats.signedSnapshot", ex.Message); }
                }

                if (wf.TryGetProperty("evidenceRecordDerHex", out var erEl))
                {
                    try
                    {
                        byte[] raw = Convert.FromHexString(erEl.GetString()!);
                        var er     = EvidenceRecord.Decode(raw);
                        byte[] rt  = er.Encode();
                        Check(CryptographicOperations.FixedTimeEquals(raw, rt),
                            "wireFormats.evidenceRecordDer.roundtrip");
                    }
                    catch (Exception ex) { Check(false, "wireFormats.evidenceRecordDer", ex.Message); }
                }
            }

            // 6) Optional hybridVector
            if (root.TryGetProperty("hybridVector", out var hyb))
            {
                VerifyHybridVector(hyb, Check);
            }

            bool verified = checksRun > 0 && failures.Count == 0;

            if (json)
            {
                JsonOutput.Write(new CheckVectorsJsonResult(
                    Command:   "check-vectors",
                    Verified:  verified,
                    ChecksRun: checksRun,
                    Failures:  failures));
            }
            else
            {
                log_.LogInformation("Checked {Count} golden vector assertions ({Failed} failed).", checksRun, failures.Count);
                foreach (var f in failures)
                    log_.LogError("FAIL: {Failure}", f);
                log_.LogInformation(verified ? "GOLDEN VECTORS VERIFIED OK" : "GOLDEN VECTORS VERIFICATION FAILED");
            }

            return verified ? 0 : 1;
        }

        private static void CheckHex(
            JsonElement                  parent,
            string                       propertyName,
            byte[]                       actual,
            Action<bool, string, string?> check)
        {
            if (!parent.TryGetProperty(propertyName, out var el)) return;
            string exp = el.GetString()!;
            string act = Convert.ToHexString(actual);
            check(string.Equals(act, exp, StringComparison.OrdinalIgnoreCase),
                $"hashVectors.{propertyName}", $"expected {exp}, got {act}");
        }

        private static void VerifyHybridVector(JsonElement hyb, Action<bool, string, string?> check)
        {
            try
            {
                string? oid = hyb.TryGetProperty("oid", out var oidEl) ? oidEl.GetString() : null;
                if (oid is null && hyb.TryGetProperty("algorithm", out var algEl))
                    oid = SignatureAlgorithmInfo.GetOid(SignatureAlgorithmInfo.ParseName(algEl.GetString()!));

                byte[]? message = null;
                if (hyb.TryGetProperty("messageHex", out var msgHexEl))
                    message = Convert.FromHexString(msgHexEl.GetString()!);
                else if (hyb.TryGetProperty("message", out var msgEl))
                    message = Encoding.UTF8.GetBytes(msgEl.GetString()!);

                if (oid is not null && message is not null && hyb.TryGetProperty("preImageHex", out var preEl))
                {
                    byte[] actPre = HybridLocalSigner.BuildPreImage(oid, message);
                    string expPre = preEl.GetString()!;
                    string actHex = Convert.ToHexString(actPre);
                    check(string.Equals(actHex, expPre, StringComparison.OrdinalIgnoreCase),
                        "hybridVector.preImageHex", $"expected {expPre}, got {actHex}");
                }

                if (message is not null
                    && hyb.TryGetProperty("publicKeyPem", out var pubEl)
                    && hyb.TryGetProperty("signatureHex", out var sigEl))
                {
                    string pubPem = pubEl.GetString()!;
                    byte[] sig    = Convert.FromHexString(sigEl.GetString()!);

                    var verifier = oid is not null
                        ? LocalVerifierFactory.FromPem(pubPem, oid)
                        : LocalVerifierFactory.FromPem(pubPem);
                    try
                    {
                        check(verifier.Verify(message, sig), "hybridVector.verify", null);
                    }
                    finally
                    {
                        (verifier as IDisposable)?.Dispose();
                    }
                }

                if (hyb.TryGetProperty("privateKeyPem", out var privEl))
                {
                    string privPem = privEl.GetString()!;
                    using var signer = HybridLocalSigner.FromPem(privPem);
                    check(oid is null || signer.AlgorithmOid == oid, "hybridVector.privateKeyOid", null);

                    if (message is not null)
                    {
                        byte[] freshSig = signer.Sign(message);
                        var v = signer.ToVerifier();
                        try
                        {
                            check(v.Verify(message, freshSig), "hybridVector.signAndVerify", null);
                        }
                        finally
                        {
                            (v as IDisposable)?.Dispose();
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                check(false, "hybridVector", ex.Message);
            }
        }
    }

}
