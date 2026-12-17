# Fox DPI 0.2.0 validation record

The release candidate includes local investigation (0.1.6), optional protocol and behavior analysis (0.1.7), then detection fixes and performance work (0.2.0). All measurements below are local synthetic results. P2 is deferred.

## Detection quality

The HTTP campaign uses 13 labeled scenarios repeated 20 times with shuffled ordering, variable segment boundaries and variable timing. The unit is a flow. A wrong or absent expected rule counts as a miss. These cases exercise metadata, not real incidents.

| Trial | True positives | False positives | True negatives | Misses | Exported dummy-secret records |
| --- | ---: | ---: | ---: | ---: | ---: |
| Before fixes, seed 47291 | 100 | 100 | 20 | 40 | 100 |
| After fixes, seed 47291 | 140 | 0 | 120 | 0 | 0 |
| After fixes, seed 811037 | 140 | 0 | 120 | 0 | 0 |

The second seed varies delivery, not labels. Field precision and recall remain unknown. Specific fixes include exact credential parameter names, nonempty values, query redaction, bounded path matches, normalized webhook names and checking DNS query direction. Unusual volume, missing SNI, entropy and webhook names are signals, not proof of compromise.

Tests also pair legitimate remote support and cloud sync with an unexpected process or novel transfer. See the [Red Canary RMM report](https://redcanary.com/threat-detection-report/trends/rmm-tools/), [MITRE cloud storage detection strategy](https://attack.mitre.org/detectionstrategies/DET0570/) and [OWASP access control category](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/index.html). No malware or credentials are required.

## Reproduction

Run from the repository root. Use separate runs for timings and race detection.

```powershell
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
$env:FOXDPI_SEED = "811037"
go test ./test -run 'TestDefenseCampaign|TestInvestigation' -v -count=1
$env:GOMAXPROCS = "4"
go test ./test -run '^$' -bench 'Engine_|FreshFlows|OfflineFile|Pillar1|Pillar3' -benchmem -benchtime=350ms -count=8
go test ./test -run '^$' -bench InspectionModes -benchmem -benchtime=500ms -count=8
```

Short fuzz campaigns exercised FuzzFrames, FuzzProtocolBounds, FuzzSegmentation, FuzzRuleDecoder and FuzzEventEncoding. RFC 9001 and RFC 9369 Appendix A.2 are the sources of the binary client Initial fixtures under internal/protocol/testdata. Neither fixture is linked into the app.

The 3,600-flow investigation advances simulated capture time by an hour across two sessions. It checks split TLS records, persistence, concurrent snapshots, compressed rotation and joining each alert with its flow. It is not a wall-clock soak.

## Benchmark interpretation

The original production code was df84ce3. The additional test-only harness was a39f2d9. The first 2-second, 10-sample baseline was noisy during cold builds. Use the eight alternating 350 ms samples in the README for the comparison against af3b684. Same laptop, Windows amd64, Go 1.26.4, i7-13620H, GOMAXPROCS=4. No live traffic claims. Medians are descriptive, not significance tests.

The first optimization pass reduced fresh-flow batch time and file replay cost. Warm replay and bidirectional tracking regressed in that pass. The second pass cached a recent flow under each shard lock and restricted padded HTTP scans to plausible method starts. All six second-pass default medians improved against their paired references. Full replay allocated about 2.69 MB per run, down from 11.99 MB. These numbers include initialization and are not peak RSS.

### Opt-in costs

A separate 2,000-frame benchmark uses 100 fresh TLS flows with 20 packets each. Every batch includes completed events through a counting sink. The original reference used the same workload with feature setup removed. The enhanced run enables fingerprints, timeline IDs, learning and one rule. It excludes live socket polling and disk output.

| Round | Median batch time | Allocated bytes per batch | Allocations per batch |
| --- | ---: | ---: | ---: |
| Original default, final paired run | 1.507 ms | 78,518 | 500 |
| Enhanced, first memory pass | 1.625 ms | 188,353 | 2,502 |
| Enhanced, final memory pass | 1.350 ms | 139,108 | 1,602 |

Six alternating 400 ms runs per variant. The final enhanced median met the 90% throughput target on this fixture. Individual final samples ranged from 1.19 to 2.38 ms. This is not a general throughput guarantee. Earlier enriched output allocated about 538 KB per batch, mostly from constructing and expanding maps. The final version reserves space, avoids parsing the same ClientHello twice and reuses stack storage for common fingerprint sizes.

### Release contents

The native releases target Windows, Linux and macOS on amd64 and arm64. Each archive contains a single executable. The npm package includes the JS launcher, downloader, package metadata, README and changelog. The test-only fixtures and Go tools are excluded. The stripped Windows amd64 binary grew from 8,502,784 to 9,226,240 bytes (8.5%). This crosses the 5% review threshold. New runtime work includes strict YAML decoding, history queries, socket attribution, handshake processing and behavior scoring. YAML v3 is the only new external runtime module. The optional features still contribute to binary size when disabled.

## Manual release checks

1. On a controlled, elevated Windows test host run the versioned executable with `-i capture -process -fingerprints -behavior -o trial`. Keep a known TCP client active across several socket refreshes. Confirm ownership or explicit unknown status and check byte direction. Windows UDP process identity is unavailable.
2. Stop capture. Run `-history -o trial` and verify a flow ID with `-headless -history -o trial -flow-id ID`. Test legacy logs separately. Existing files remain user-managed. No automatic retention or offline identity inference.
3. For Linux and macOS, install lsof and test under the intended service identity. Verify permission failures and shared sockets. These builds were cross-compiled only.
4. Before publishing npm, upload the six matching native archives to the GitHub release tagged v0.2.0. Test a clean npm install against those assets. The local smoke test supplied the executable directly and did not test remote installation.

Outstanding field gates include a labeled independent traffic holdout, a measured ownership coverage rate, live offered-load loss, peak RSS, p99 latency, a wall-clock soak, non-Windows runtime tests and sustained TUI performance. The Windows session lacked elevation for raw capture. A PCAP without endpoint evidence cannot identify a process. The current rule engine evaluates custom predicates at flow completion on final metadata, so intermediate keep-alive requests may not be visible to custom rules.
