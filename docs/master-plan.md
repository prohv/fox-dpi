# Fox DPI master plan | P0 through P1

**Status** — 0.2.0 release candidate built. See the [validation record](release-0.2.0.md) for measurements, limits and open field checks. The checklists below retain the original acceptance criteria. An open gate still needs evidence even where the corresponding feature shipped.

**Outcome** — An operator can answer “Which local app contacted this destination, when, how much data moved in each direction, and why did Fox DPI flag it?” from local evidence. When evidence is missing, show what remains unknown. Keep the current passive sensor useful on its own.

**Reference revision** — `df84ce39cd0164422ac04ce803b5386d439adc84`. Recheck the starting revision before execution. Keep the original reference results throughout development. P2, including an AI investigation assistant, stays out of scope.

## Execution order

| Gate | Deliverable | Evidence required to advance |
| --- | --- | --- |
| [ ] B0 | Unmodified baseline and comparable replay harness | Raw samples, correctness counts, variance, resource costs and release sizes |
| [ ] P0.1 | Local process attribution | Known-owner trials, ambiguous cases, overhead and platform matrix |
| [x] P0.2 | Local incident timeline | One investigation across rotation and restart, tested with legacy logs |
| [x] P1.1 | QUIC validation and JA4 client fingerprints | Independent vectors, partial captures and negative controls |
| [ ] P1.2 | Behavioral baselines | Time-ordered holdout results with and without process identity |
| [x] P1.3 | Local YAML rules | Validated rules, bounded execution and unchanged default alerts |
| [ ] D1 | Expanded defensive evaluation | Reproducible scenario report, failure list and regression fixes |
| [ ] S1 | Dedicated optimization rounds | Paired performance reports with identical detection outcomes |

Run focused correctness and speed checks during every feature. Start the broad threat campaign after P1. Fix failures before dedicated optimization. Keep each step independently reviewable and reversible.

## Compatibility contract

- [ ] Preserve live capture, offline PCAP, headless and TUI modes, existing CLI defaults, exit behavior, rotation, compression, Prometheus names and dashboard queries. Keep all six current OS/architecture release targets building with `CGO_ENABLED=0`.
- [ ] Start each new capability opt-in. With everything off, preserve existing JSON fields, types, omissions, rule IDs, severity and first-alert behavior. Compare normalized outputs on a frozen corpus. Document and test intentional correctness fixes separately.
- [ ] Keep the current path through capture, `Engine.ProcessFrame`, flow tracking, bounded reassembly, protocol dispatch and sinks. No filesystem access, OS process walks, YAML parsing or unbounded work per packet. No mandatory service, proxy, cloud lookup or root certificate.
- [ ] Copy only required metadata before handing work to another goroutine. Never retain capture buffers, mutable flow pointers or pooled reassembly memory. Define ownership, queue capacity, overflow counters, shutdown order and a maximum drain time for each worker.
- [ ] Distinguish decode rejects, source loss, telemetry drops and missed enrichment. Report unavailable source counters as unknown. Never put PIDs, hosts, fingerprints or arbitrary rule strings in unbounded metric labels.
- [ ] Check both JSON serializers, active-flow snapshots, the TUI bridge, file and console sinks, and metrics when changing events. Include an interrupted run and a clean EOF. Verify final flows flush once and workers terminate.

## B0 — Establish speed and correctness before changing the engine

### B0.1 Measure the existing tests unchanged

Use a clean checkout on a quiet, fixed-power host. The existing `test/engine_e2e_test.go` TestMain removes the entire `test/testdata` directory on exit. Inspect it first. Keep permanent captures and reports outside that directory. Never run multiple copies of that package in the same checkout concurrently.

PowerShell runbook from the repo root. Use a fresh results directory per run. Check every exit code and discard incomplete runs.

```powershell
$run = Join-Path $env:TEMP ("foxdpi-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $run
git rev-parse HEAD
git status --short
go version
go env GOOS GOARCH CGO_ENABLED
go test -count=1 ./...
go test -run '^$' -bench '^Benchmark_(Engine_|Pillar)' -benchmem -benchtime=2s -count=10 ./test | Tee-Object -FilePath "$run/engine.txt"
go test -run '^$' -bench . -benchmem -benchtime=2s -count=10 ./internal/... | Tee-Object -FilePath "$run/components.txt"
```

Record CPU, cores, memory, OS, Go toolchain, GOMAXPROCS, build flags, power mode, fixture versions, commands and raw stdout/stderr. Run race tests separately on a supported toolchain. Never time a race build. Save the version of `benchstat` used for comparisons outside production dependencies.

| Existing benchmark suffix | Actual timed unit | Interpretation |
| --- | --- | --- |
| `Engine_PCAP_Replay` | One frame from a looping 50-frame sample | In-memory CPU path with reused flow state |
| `Engine_L7_DeepInspection` | One frame from a looping L7 capture | Later iterations may bypass inspection |
| `Pillar1_Adversarial_Fragmentation` | Two TCP frames on the same tuple | Does not guarantee a new handshake each iteration |
| `Pillar2_DNS_DGA_Churn` | One repeated DNS query passed to the dissector | Cache-friendly parsing, no distinct-name churn |
| `Pillar3_Stateful_Flow_Tracking` | Two frames in opposite directions | Warm flow updates |

Compute frames/s as `1e9 × frames per operation / ns per operation` only for frame benchmarks. Compute captured Mbit/s from measured frame bytes and elapsed seconds. Count DNS inspections separately. Keep old documentation numbers as historical context. No inference about live line rate from microbenchmarks.

### B0.2 Fill measurement gaps before P0

- [ ] Freeze the unchanged results first. Then add a test-only harness and measure it against the same production code. Keep old benchmarks intact. Use identical harness versions for reference and candidate runs.
- [ ] Generate fixed-seed batches outside timed sections. Vary tuple, host and flow lifetime. Include cold TLS handshakes, fragmented requests, distinct DNS names, bidirectional bulk flows, IPv6, tiny packets, mixed UDP, short connection bursts and high alert volume. Publish frame/byte/flow counts and a checksum per input.
- [ ] Check actual work after each batch. Count expected classifications, reassemblies, rule hits, flow closures and skipped packets. Fail empty captures, generator errors, unexpected read errors and mismatched counts. Reinitialize state between batches and measure startup separately.
- [ ] Time three paths separately. Measure CPU-only replay, full offline read through sink close with rotation, and controlled live capture against a known offered rate. Keep capture-time replay and wall-clock expiry consistent. Check old PCAP timestamps against the wall-clock eviction worker.
- [ ] Sweep offered load until loss appears. Record highest sustainable rate with no unintended loss, packets/s, flows/s, captured Mbit/s, CPU, peak RSS, GC, p95/p99 alert delay, sink backlog and drops. Separate capture-to-alert delay from flow-close delay. Use a monotonic runtime clock for processing latency.
- [ ] Measure headless defaults, TUI plus metrics, each option alone and all options together. Record stripped executable and archive sizes by target before and after optional compression. Preserve a small result summary and link raw artifacts by revision.

### B0.3 Proposed acceptance budgets

These are initial engineering targets, not measured results. Run the reference against itself twice to establish noise before locking budgets. Repeat noisy or inconclusive comparisons on a stable host. Alternate reference and candidate batches with equal warmup. Compare distributions with `benchstat` and inspect practical effect sizes.

| Measure | Proposed decision |
| --- | --- |
| Default throughput | Target parity or better. Investigate any repeatable loss. Block a confirmed decline over 3% on any core workload. |
| Allocations | Preserve zero allocations where B0 demonstrates them. Account separately for new flows, cache misses and alert emission. |
| All P0/P1 options enabled | Target at least 90% of B0 default throughput on identical mixed input. Report marginal cost of each feature. |
| Latency and memory | Investigate over 10% higher default p99 or peak RSS at fixed load. Require bounded state and recovery after churn. |
| Correctness and loss | Zero unexplained event differences or extra drops at the reference sustainable rate in default mode. Report enabled saturation separately. |
| Packaging | Zero test assets in releases. Review stripped size growth over 5% per target and justify every new runtime dependency. |

Compare every milestone with both B0 and the previous accepted revision to expose cumulative drift. If a result fails, isolate the change, reduce cost or keep it disabled pending repair. Never reset B0 to hide a regression.

## P0.1 — Attribute connections to local processes

**User outcome** — Inspect a live flow and see the owning program, PID, observation time and match quality. A remote machine behind a mirror port cannot be identified from local socket tables.

- [ ] Start with a fake provider and a small platform adapter. Prove Windows TCP ownership first on the current development host, then Linux and macOS. Evaluate native, CGO-free sources per OS. Publish support separately for TCP, UDP, IPv4, IPv6, privileges and namespaces. Keep unsupported targets operational with explicit status.
- [ ] Refresh local socket ownership in a bounded background cache. Resolve from the local endpoint, transport, peer when available, observation interval and process start time. Check both flow directions. Recycled PIDs, shared UDP ports, missed short connections and conflicting snapshots must not inherit stale identity.
- [ ] Return matched, ambiguous, unavailable or expired. Include evidence time. Use only strong matches for process-specific alerts. Disable live lookups on PCAP replay. Accept recorded ownership only from a time-aligned companion recording with matching session identity.
- [ ] Add an optional capture-session ID and flow ID that survives delayed enrichment. A reused tuple starts a new ID. Capture directional frame-byte totals from existing counters. Distinguish local outbound traffic from first-observed direction, especially for midstream capture. Never claim exact uploaded file size.
- [x] Show the executable basename and PID in the TUI detail view and enriched events. Omit arguments, environment, full paths and file contents. A late lookup may add a linked observation without delaying or rewriting an earlier alert.
- [ ] Validate with controlled local clients and independent ground truth. Include concurrent clients, process exit, rapid port reuse, loopback, wildcard listeners, permission loss, stale snapshots, UDP sharing and provider stalls. Measure correct matches, wrong matches, unknowns and lookup age per platform.

**Exit** — Zero wrong owners in controlled ambiguity and reuse cases. Report coverage separately so returning unknown for everything cannot pass. Proposed minimum 95% correct attribution for supported, unambiguous TCP connections lasting at least two refresh intervals. Publish short-lived coverage separately. Disabling attribution stops polling and removes added output.

## P0.2 — Reconstruct an incident from local history

**User outcome** — Filter the last hour by process, destination or rule. Open an alert, see the related flow, first and last observations, byte direction, host evidence and nearby activity.

- [x] Build a read-only query over existing `flows.jsonl`, `alerts.jsonl` and rotated gzip files first. Stream by time range with bounded memory, cancellation, pagination and a result cap. Measure query time on an hour and a day of B0 output before considering an index.
- [x] Support headless investigation without opening a capture interface. Reuse the query in a TUI history view. Keep disk scans off capture and UI update loops. Mark active flows as provisional because the current sink emits final records at close or eviction.
- [ ] Join by session and flow ID. Mark older time-and-tuple associations as approximate. Keep ambiguous matches separate. Preserve original event timestamps, normalize display zones and handle equal timestamps, restarts, rotated files and duplicate reads.
- [ ] Show gaps from dropped events, unreadable archives or truncated final lines. Limit decompressed record size. Avoid copying raw request targets, secrets or credentials into new history exports. Offer explicit time/size retention for newly managed data. Leave existing user logs alone.
- [ ] Replay a staged investigation spanning a restart, clock skew, long-running flow, missing attribution and concurrent rotation. Compare results with a hand-labeled ledger. Check cancellation, deterministic order, legacy logs and cold-query memory.

**Exit** — Reconstruct one known incident from both interfaces without double-counting. Demonstrate usable results when attribution is disabled. Publish query latency, memory and capture impact.

## P1.1 — Improve encrypted traffic evidence

- [ ] Replace reliance on UDP/443 plus one fixed bit in enhanced mode. Validate bounded QUIC long-header structure, version, connection ID lengths and packet-type-specific lengths. Cover v1, v2, negotiation, Retry, coalesced packets, truncated input and nonstandard ports. Give weak observations a separate confidence state. A short header alone cannot establish HTTP/3.
- [ ] For supported QUIC Initial packets, recover only handshake metadata using the public Initial protection rules. Bound per-flow bytes, time, concurrent attempts and CRYPTO offsets. Reassemble fragments within budget. On unsupported versions, gaps or exhausted budgets, retain coarse classification and a reason. Never inspect protected application data.
- [x] Extend the TLS ClientHello walk to collect the inputs for [JA4 client fingerprints](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md). Follow the reference handling of supported versions, GREASE, ALPN, extensions, signatures and cipher ordering. Hash once per complete eligible hello. Do not retain full lists on every flow.
- [x] Tag visible SNI as observed evidence. With [Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html), an outer name may differ from the intended destination. Extension presence alone cannot prove successful ECH. Missing SNI, a fingerprint or a UDP port alone cannot prove malicious activity.
- [ ] Test against independent known-answer vectors and sanitized captures, including split TLS records, resumed sessions and lookalike UDP. Compare [QUIC v1](https://www.rfc-editor.org/rfc/rfc9001.html) and [v2](https://www.rfc-editor.org/rfc/rfc9369.html) vectors. Profile worst-case invalid input separately.

**Exit** — Exact agreement on supported complete vectors. No invented name or fingerprint on incomplete data. Publish a confusion matrix for confirmed, probable and unknown traffic. Compare enhanced mode with legacy labels and document changes.

## P1.2 — Learn normal behavior without hiding evidence

- [ ] Start with completed flow events. Group by observed endpoint and reliable program identity when available. Keep endpoint-only history separate. Do not treat a PID or transient IP as a persistent device identity. Explicitly label limited visibility behind NAT.
- [ ] Track bounded time buckets for destination novelty, outbound byte volume, connection cadence and destination diversity. Use minimum sample counts, robust historical ranges, expiry and per-entity caps. Define what is counted when one flow crosses windows. Flag late evidence on long-lived connections.
- [ ] Score before learning. Isolate cold start, cap the influence of bursts and exclude known bad intervals from training. Offer reset and expiry. Use an injected clock for repeatable PCAP replay. Persist only opt-in, versioned summaries with restrictive permissions.
- [ ] Combine signals. Example finding — a known editor contacted a previously unseen destination and sent substantially more bytes than its historical range. Show the interval, observed values, expected range, match quality and missing context. Avoid claiming a stolen file or malicious operator.
- [ ] Evaluate normal updates, backups, CI jobs, travel, shared hosts, browser sync, changing CDNs and sparse devices. Split training and evaluation by time and environment. Measure alert volume per endpoint-day, precision, recall, detection delay, cold-start duration and memory per entity.

**Exit** — Reproduce the same scores from the same event stream. Show a labeled case caught beyond static rules, the corresponding benign control, and the incremental false positives. Keep noisy signals informational until holdout results justify promotion.

## P1.3 — Add bounded local YAML rules

- [x] Keep built-ins and existing allowlist flags working with no rules file. Define a versioned schema for ID, description, severity, applicable event, typed predicates, thresholds, cooldown and evidence fields. Begin with exact, set, range, CIDR and domain-boundary comparisons.
- [ ] Parse a local file once. Limit bytes, nesting, aliases, conditions and rule count. Reject unknown fields, duplicate or reserved IDs, invalid ranges and unsupported versions with actionable diagnostics. Provide validation without starting capture. No remote includes, arbitrary code or shell hooks.
- [ ] Compile predicates by protocol and event type. Evaluate only on relevant metadata or aggregate changes. Treat missing fields as unknown. Keep immutable validated rules for a run. Restart to change rules initially. Account for decoder cost in stripped builds.
- [ ] The current `AlertEmitted` flag suppresses later findings on a flow. Keep legacy mode intact. In enhanced mode deduplicate by flow and rule with a fixed cap, explicit priority and overflow accounting. Preserve independent findings from the same flow without repeatedly alerting on retransmits.
- [ ] Test conflicting rules, absent identity, invalid configuration, maximum rule counts, allowlist precedence, redaction, deterministic ordering and shutdown. Keep built-in Prometheus series stable. Aggregate custom-rule metrics into bounded categories.

**Exit** — Demonstrate one process-aware rule, one encrypted-traffic metadata rule and one behavioral rule. Verify exact alert evidence, deduplication and cost at the maximum supported rule count. Removing the option restores the original behavior.

## D1 — Test defensive performance after P1

### D1.1 Build a small, varied evaluation suite

Extend the existing `test/owasp_test.go`, `test/mitre_attack_test.go`, `test/false_positives_test.go` and three pillar suites. Reuse packet builders. Keep exact regression examples, then add variation and independent evidence. Use [OWASP Top 10](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/index.html), [MITRE ATT&CK](https://attack.mitre.org/techniques/enterprise/) and [Red Canary reporting](https://redcanary.com/threat-detection-report/trends/rmm-tools/) as sources of behaviors. A mapped scenario demonstrates only the observable behavior tested.

| Scenario family | Evidence to evaluate | Matched benign control or limit |
| --- | --- | --- |
| Cloud metadata access, OWASP A01:2025 and ATT&CK T1552.005 | Unexpected local program contacts a metadata endpoint in an offline trace | Approved instance bootstrap. Network access alone cannot establish SSRF or credential theft. |
| Plaintext exposure and ambiguous HTTP | Synthetic query secrets, duplicate Host, split headers, several findings in one request | Token-like labels with harmless values, normal proxy traffic, encrypted requests with no visible path |
| DNS activity, T1071.004 | Sequences with unusual query diversity, repeated timing and long labels | CDN names, security products, tracking labels and normal service discovery |
| Web protocols and unusual ports, T1071.001 and T1571 | Protocol evidence inconsistent with service port, repeated connections from a new program | Development servers, alternate TLS ports, midstream ciphertext and legitimate SSH |
| [Cloud storage transfer, T1567.002](https://attack.mitre.org/detectionstrategies/DET0570/) and webhooks, T1567.004 | Unfamiliar destination plus atypical outbound volume for an editor, build tool or coding agent | Expected artifact publishing, backups and CI notifications. A webhook hostname cannot identify an AI agent. |
| Remote administration, Red Canary RMM reporting | New remote-support program and recurring external sessions on a managed endpoint | Approved support window using the same tool. Without inventory, report novelty only. |
| Modern encrypted clients | QUIC v1/v2, ECH outer names, shared fingerprints, connection changes and incomplete handshakes | Browser upgrades, shared TLS libraries and arbitrary UDP on 443 |
| Operational stress | High flow churn, retransmits, clock skew, queue pressure, disk errors, collector restarts and capture loss | Known input ledger with expected gaps, bounded resource use and clean recovery |

- [ ] Give every case an ID, source URL and review date, visibility prerequisites, input recipe, ground truth, expected fields, allowed alerts, forbidden claims and acceptable unknowns. Label from the scenario ledger independently of engine output. Preserve a held-out set for final evaluation.
- [ ] Cover one isolated signal, one benign lookalike and one multi-stage sequence per family. Mix ordinary browser, update, DNS and developer traffic into a full session. Vary timing, concurrency, packet boundaries, IPv4/IPv6, truncation, reordering, loss and process lifetime. Sample pairs of dimensions instead of a full cross product.
- [ ] Rotate random seeds in scheduled runs. Record seed, generator version, feature settings, timestamps and input hashes. Keep fixed seeds in pull requests. Minimize failures to a durable regression case. Use inert local fixtures, dummy secrets and sanitized, permissioned captures. No malware, real credentials, public targets or live exfiltration.
- [x] Add Go fuzz targets around frame decoding, stream assembly, TLS/QUIC, DNS, HTTP, YAML validation and event serialization. Assert bounded work, valid output, no panic or hang, and no stale metadata crossing flows. Check invariants such as equivalent valid segmentation yielding the same complete parse within supported limits.
- [ ] Compare a small sample with an independent decoder and controlled endpoint logs. Review differences manually where visibility or parsing policies differ. Include sanitized real-world traffic from distinct environments. Keep synthetic and real-capture results separate.
- [ ] Refresh scenario sources before implementation and each release. Prefer a new family only when it tests a distinct observable behavior, proven miss or false positive. Retire redundant fixtures, retaining minimal cases for fixed bugs.

### D1.2 Keep expensive testing outside the product

| Lane | Proposed scope |
| --- | --- |
| Every change | Existing suite, fixed seeds, focused negative controls, event compatibility, short benchmark smoke checks |
| Scheduled | Rotating seeds, race detector, bounded fuzz runs, cross-platform owner tests, churn and slow-sink simulations |
| Release candidate | Held-out capture replay, hour-long mixed-load soak, independent comparisons, full B0 matrix, archive inspection |

- [ ] Store generators and harnesses in `*_test.go` or isolated test packages. Move generated files to per-run temporary directories before adding a permanent corpus. Replace blanket TestMain cleanup with cleanup of owned files only. Keep minimal regression seeds under package-specific test paths.
- [ ] Keep large captures external, optional, checksum-pinned and access-controlled. Standard tests must work offline. No production imports, embedded corpora or release-time downloads. Keep independent decoders and benchmarking tools outside the runtime dependency graph.
- [x] Check `go list -deps ./cmd/foxdpi`, production embed patterns, the six release archives and `npm pack --dry-run --json`. Compare artifact sizes with B0. Fail if test packages, fixtures, reports, sample secrets or test runners enter shipped outputs.

### D1.3 Find failures, repair and retest

- [x] Actively reduce false positives. Run benign lookalikes before and after each rule change, record per-rule deltas, and require a paired positive case to keep firing. Preserve ambiguous evidence without escalating it. Investigate regressions on a separate holdout before release.

1. Score per scenario and per rule. Report TP, FP, FN, TN, precision, recall, duplicate alerts, wrong owners, unknown rate, alerts per endpoint-day and p95 detection delay. Count one incident once. Publish denominators and mark undefined metrics. Separate unsupported evidence from misses on supported inputs.
2. Compare legacy and enhanced outputs. Prioritize crashes, hangs, memory growth, incorrect identity, credential disclosure and silent loss. Then address missed supported detections, noisy high-severity alerts and confusing explanations. Inspect all outputs, including JSONL and TUI, for exposed synthetic secrets.
3. Reproduce each failure with a single command and seed. Identify the first wrong stage from decode through enrichment and emission. Add a failing regression and a neighboring benign control before the smallest fix. Never tune specifically to a fixture hostname or weaken expectations just to pass.
4. Rerun the case, the family, all existing tests, the race lane and relevant B0 workloads. If holdout results influence a fix, reserve a fresh holdout for final scoring. Log the failing revision, evidence, fix, accuracy delta and performance delta.
5. Require zero unresolved crashes, hangs, synthetic-secret disclosures, incorrect confident owners or unexplained loss in supported release scenarios. Require every must-detect and must-stay-quiet control to pass. Set field accuracy targets from labeled pilot data before evaluating the holdout. Publish limitations and residual misses alongside results.

## S1 — Optimize the corrected engine

Start from the D1-passing revision. Preserve that revision as a second comparison point alongside B0. Re-run the same workload, compiler, options and truth checks for every candidate.

1. **Profile first.** Collect CPU, allocations, heap, mutex, blocking and runtime traces separately from scored runs. Rank by total cost on mixed replay, fresh handshakes, high churn and enabled enrichment. Record whether capture, processing or output limits throughput.
2. **Reduce repeated work.** Test one change at a time. Candidates include redundant header walks, repeated hashes, temporary metadata, unnecessary flow snapshots, serialization copies and queue contention. Verify effects on cold and warm paths.
3. **Bound state.** Measure active flow growth, interner churn, pending handshakes, owner cache, learned history and sink backlog under sustained load. Check that memory returns to a stable range. Make any early eviction or skipped inspection measurable.
4. **Consider concurrency only with evidence.** The current read loop processes frames sequentially despite 64 table shards. If CPU-bound, compare a small flow-affine worker experiment with serial processing. Keep both directions ordered on one worker, use worker-local decoders, own queued buffers and coordinate expiration, snapshots and shutdown. Include copying and queue latency in the score.
5. **Keep only demonstrated wins.** Repeat B0 comparisons and D1 outcomes. Reject gains from doing less inspection, suppressing alerts, sampling away input or moving unfinished work past the timer. Revert complexity that buys no repeatable improvement.

**Optimization exit** — Report default and fully enabled throughput against B0 and D1, plus per-workload changes in CPU, RSS, allocations, latency, loss, accuracy and binary size. Target a repeatable gain on the largest measured bottleneck while meeting all budgets. If two consecutive rounds produce no material gain, record the remaining bottleneck and stop expanding scope.

## Milestone record

Copy this block for each accepted milestone. Keep raw profiles, packet captures and generated reports outside release artifacts.

| Field | Record |
| --- | --- |
| Revision and configuration | Reference, candidate, host, toolchain, feature flags and input hashes |
| Evidence | Commands, raw result locations, sample count, seeds and comparison summary |
| Correctness | Expected and actual counts, holdout results, known gaps and regressions fixed |
| Cost | Frames/s, flows/s, Mbit/s, p99, CPU, peak RSS, allocations, drops and stripped size |
| Decision | Pass, revise or defer, with rationale and rollback procedure |

**First task when execution starts** — Capture B0.1 on untouched production code. Leave the rest unchecked until its evidence exists.
