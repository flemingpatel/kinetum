# Physical-I/O Validation Guide

The harness exercises Kinetum under two evidence profiles:

- **Local DPDK TAP:** one Linux host, no physical NIC. Bindings create
  `neb_rx`, `neb_tx`, `neb_rx0`, and `neb_rx1`; AF_PACKET sends traffic,
  `tcpdump` captures egress, and the native analyzer measures loss, local
  kernel-path latency, and ordering.
- **Physical DPDK PCI:** explicit PCI bindings and an operator-prepared TRex
  endpoint measure real-NIC loss and stream ownership. DP boundary telemetry
  supplies Ordered-CUT Boundary Protocol evidence; TRex supplies no
  packet-latency measurement.

`--backend` selects validation infrastructure; the plan alone selects runtime
providers. Photon owns the DP/CP pair. The harness drives epoch, commit-confirmed,
rollback, guardrails, and `full` scenarios through the public CLI; `standard`
makes no mutation. Each transition scenario combines its traffic observations
with exact mutation results, boundary completion, and protocol-fault evidence.

> **Evidence boundary:** Dry runs and unit/package checks establish their
> respective authoring, integrity, and implementation contracts. Packet claims
> require live traffic through the installed-root, bundle-only Photon path,
> the selected profile's complete evidence checks, and recorded runtime, host,
> and instrument identities. Scenario code alone is not a physical result.

This guide covers the validation runner for development, CI, and physical labs.
Production operation belongs to `GETTING_STARTED.md` and `KINETUMCTL.md`.
Section 22 summarizes validation capabilities and evidence boundaries.

---

## Table of Contents

### Part 1: Concepts and Quick Start

- [Section 1: What This Guide Covers](#1-what-this-guide-covers)
- [Section 2: Background and Audience](#2-background-and-audience)
- [Section 3: Quick Start](#3-quick-start)
- [Section 4: Architecture Overview](#4-architecture-overview)

### Part 2: The Runner

- [Section 5: Command-Line Surface](#5-command-line-surface)
- [Section 6: Test Lifecycle](#6-test-lifecycle)
- [Section 7: Deployments](#7-deployments)
- [Section 8: Validation Profiles and Traffic Drivers](#8-validation-profiles-and-traffic-drivers)

### Part 3: Test Types

- [Section 9: standard](#9-standard) and [minimum-frame on PCI](#minimum-ethernet-frames-on-pci)
- [Section 10: epoch](#10-epoch)
- [Section 11: commit-confirmed](#11-commit-confirmed)
- [Section 12: rollback](#12-rollback)
- [Section 13: guardrails](#13-guardrails)

### Part 4: Packet Generation and Capture

- [Section 14: kinetum_tap_sender](#14-kinetum_tap_sender)
- [Section 15: tcpdump Capture and kinetum_tap_analyzer](#15-tcpdump-capture-and-kinetum_tap_analyzer)

### Part 5: Output Artifacts

- [Section 16: Per-Run Files](#16-per-run-files)
- [Section 17: Artifact Schemas](#17-artifact-schemas)

### Part 6: Benchmark Harness

- [Section 18: kinetum_benchmark](#18-kinetum_benchmark)

### Part 7: TAP and Physical PCI Evidence

- [Section 19: TAP vs DPDK PCI](#19-tap-vs-dpdk-pci)

### Part 8: Cross-Cutting

- [Section 20: Process Lifecycle](#20-process-lifecycle)
- [Section 21: Failure Modes](#21-failure-modes)
- [Section 22: Capability Boundaries](#22-capability-boundaries)
- [Section 23: Where to Go Next](#23-where-to-go-next)

---

## 1. What This Guide Covers

This guide documents `validation/kinetum_validation/`, the Python validation
orchestrator that lives alongside the platform sources, plus its two local-TAP
native helpers (`validation/native/kinetum_tap_sender.cpp`,
`validation/native/kinetum_tap_analyzer.cpp`) and the multi-run benchmark
package (`validation/kinetum_benchmark/`).
The runner owns scenario choreography and verdicts; the selected traffic
driver owns generation and external observation. The benchmark package repeats
those scenarios and aggregates their recorded evidence.

The private kit stays outside the finalized runtime prefix. It uses installed
`kinetum_pack` to construct a bundle and installed Photon to supervise DP/CP.
[Section 6](#6-test-lifecycle) defines the shared run lifecycle. RPC, snapshot,
provider, and module contracts remain with their
[component references](#23-where-to-go-next).

## 2. Background and Audience

Use this guide for:

- Local CP, DP, module, and Ordered-CUT Boundary Protocol validation.
- Checking deployment fixtures after module or snapshot changes.
- Repeated performance measurements under matched conditions (Section 18).
- Integrating physical-I/O validation into CI gates.

Familiarity with the following is assumed: DPDK EAL invocation, AF_PACKET
sockets, tcpdump/pcap format, Python asyncio, and the platform vocabulary
in `CONCEPTS.md` (pipeline, plan, region, boundary, epoch, snapshot).

## 3. Quick Start

The default TAP run uses `fan-in-edge-gateway`: two ingress RX/parse/ACL
chains feeding NAT44 and QoS in the third region. It
exercises the same baseline no-mutation path used by the benchmark harness.

Prerequisites:

- A locally prepared, finalized, and installed runtime root containing the
  exact signed provider inventory, host and DPDK components, built-in modules,
  and runtime binaries. Every run selects it with `--runtime-root`.
- The matching private validation wheel installed outside the runtime prefix,
  including its regular native helpers and packaged example inputs.
- Linux with unreserved hugepage capacity covering the compiled DPDK storage
  floor. The TAP profile requires no physical NIC binding.
- Lab hosts need Python 3.12 or newer, the runtime's system prerequisites,
  `ip`, `tcpdump`, and SSH for TRex. Pip installs the package's Python
  dependencies, including Matplotlib for report generation. The operator
  prepares the Python environment and host tools.
- Root privileges (AF_PACKET, TAP interface configuration).

For a physical PCI deployment on Ubuntu 24.04, the operator can obtain
`/usr/bin/dpdk-devbind.py` through the distribution package:

```bash
sudo apt update
sudo apt install --no-install-recommends dpdk
```

This supplies host administration tools independently of Kinetum's privately
linked DPDK. It does not replace the provider's compiled DPDK or require the
source-build bootstrap on a runtime-only host. NIC binding and hugepage
configuration remain operator-owned. Ubuntu's `dpdk` package also includes a
service using `/etc/dpdk/interfaces` and `/etc/dpdk/dpdk.conf` for persistent
host configuration; any authored settings there must agree with the intended
host setup. See Ubuntu's [package contents](https://packages.ubuntu.com/en/noble-updates/amd64/dpdk/filelist)
and [DPDK configuration guide](https://ubuntu.com/server/docs/explanation/networking/about-dpdk/).

The DPDK provider requires [exclusive i40e adapter ownership](PROVIDERS.md#native-construction-and-ownership):
bind declared functions to `vfio-pci` and leave unused siblings unbound. The
d430 fan-in gateway uses `0000:06:00.0` through `.2`. Passthrough and parser/QoS
use `.0` and `.1`, so both `.2` and `.3` must be unbound on the DUT. Repeat NIC
preparation after a reboot. The runtime checks these bindings during admission.

Use the completed native build from [Getting Started](GETTING_STARTED.md#1-build)
to produce the private wheel, then transfer it to the prepared lab host of the
same architecture. Documentation rendering and release signing are not
prerequisites for this target:

```bash
cmake --build build --target kinetum_validation_kit
```

On x86-64 the result is
`build/kinetum_validation-0.2.0-py3-none-linux_x86_64.whl`; the AArch64 build
produces the corresponding `linux_aarch64.whl`. On the lab host, the following
example uses `/var/tmp/kinetum-validation` for an operator-owned Python
environment. Run it from the directory containing the transferred wheel:

```bash
python3 -B -m venv /var/tmp/kinetum-validation
/var/tmp/kinetum-validation/bin/python3 -B -m pip install ./kinetum_validation-0.2.0-py3-none-linux_x86_64.whl
```

Pip installs the Python code, example inputs, native helpers, and declared
Python dependencies. The package locates its own installed `data/` directory;
the environment's location is the operator's choice. It must remain outside
the runtime prefix. The wheel contains no build-machine venv. Initial
dependency installation needs access to a package index or locally supplied
dependency wheels.

Build and verify the complete local TAP bundle without starting Photon, DP, or
CP:

```bash
sudo /var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_validation \
    --runtime-root /opt/kinetum \
    --deployment fan-in-edge-gateway \
    --test-type standard \
    --output-dir /tmp/kinetum_validation_dry_run \
    --dry-run
```

Run the baseline packet path:

```bash
sudo /var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_validation \
    --runtime-root /opt/kinetum \
    --deployment fan-in-edge-gateway \
    --test-type standard --duration 10
```

Outputs land in `/tmp/kinetum_validation/` by default. The key files are
`photon.log`, the platform's role files under `logs/`, `capture_64.pcap`,
`test_results.json`, and final DP statistics. [Section 16](#16-per-run-files)
lists each artifact and its publication conditions.

The equivalent bundle-only check for the minimal RX-to-TX baseline is:

```bash
sudo /var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_validation \
    --runtime-root /opt/kinetum \
    --deployment passthrough \
    --test-type standard \
    --output-dir /tmp/kinetum_validation_passthrough \
    --dry-run
```

The same command can admit and package the inputs selected by a transition
scenario without starting traffic:

```bash
sudo /var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_validation \
    --runtime-root /opt/kinetum \
    --deployment fan-in-edge-gateway \
    --test-type epoch \
    --epoch-pps 20000 \
    --epoch-duration 30 \
    --output-dir /tmp/kinetum_validation_epoch \
    --dry-run
```

The wheel is a private lab instrument. It excludes runtime binaries, modules,
source unit tests, and bytecode caches; only runtime and SDK are public
release products. Every run uses the [shared admission checks](#6-test-lifecycle).

## 4. Architecture Overview

```{uml}
@startuml
skinparam linetype ortho
node "Validation process" {
    component "kinetum_validation\nRun owner and orchestration" as RUN
    component "native_tap traffic driver" as TRAFFIC
    artifact "Run artifacts\nphoton.log, test_results.json\nPCAPs and DP statistics" as OUT
    RUN --> TRAFFIC
    RUN --> OUT
}
package "Installed command tools" {
    component "kinetum_pack" as PACK
    artifact "Verified runtime bundle" as BUNDLE
    component "kinetumctl" as CTL
    PACK --> BUNDLE
}
node "Installed supervised runtime" {
    component "kinetum_photon" as PH
    component "kinetum_cp" as CP
    component "kinetum_dp" as DP
    PH --> CP
    PH --> DP
    CP --> DP : gRPC
}
package "TAP traffic and external observation" {
    component "kinetum_tap_sender\nAF_PACKET" as SEND
    rectangle "neb_rx0 / neb_rx1\nIngress TAP interfaces" as RX
    rectangle "neb_tx\nEgress TAP interface" as TX
    component "tcpdump" as CAPTURE
    artifact "PCAP file" as PCAP
    component "kinetum_tap_analyzer\nMeasured JSON result" as ANALYZE
    SEND --> RX
    TX --> CAPTURE
    CAPTURE --> PCAP
    PCAP --> ANALYZE
}
RUN --> PACK : complete inputs
BUNDLE --> PH
RUN --> PH : bundle-only start
RUN --> CTL : exact transition requests
CTL --> CP
TRAFFIC --> SEND
RX --> DP
DP --> TX
ANALYZE -[norank]-> RUN
PCAP -[norank]-> OUT
@enduml
```

This diagram shows the fan-in local TAP profile. The installed packer produces
the bundle and plan; Photon owns the DP/CP pair. The DPDK TAP PMD creates the
kernel-visible `neb_*` interfaces, which the backend verifies before traffic.

There is exactly one packet path on the wire: AF_PACKET into the RX TAP,
DPDK in `kinetum_dp` processes it through the pipeline, the egress
mbuf is handed back to the TAP PMD, and tcpdump captures from the
egress TAP. Kernel IP forwarding is explicitly disabled on the TAPs
(see Section 8) so the kernel does not double-forward packets.

---

## 5. Command-Line Surface

The installed validation runner enters through the `kinetum_validation` Python
module. A source checkout also provides `validation/run_validation.sh` for
development against explicitly selected validation resources. Python owns every
option and default; the source wrapper forwards the argument vector unchanged.

### 5.1 Python Module Entry

Use the Python interpreter into which the wheel was installed. With the
environment from Section 3, the command is:

```bash
sudo /var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_validation --runtime-root /opt/kinetum --dry-run
```

The explicit interpreter selects the installed environment even through `sudo`.
`-I` ignores inherited `PYTHON*` settings, implicit working-directory imports,
and the user site; `-B` prevents bytecode writes, and `-X utf8` selects UTF-8.
The package's `data/` directory supplies the default validation resources.

All flags below are parsed by `parse_args()` in `__main__.py` and validated
by `validate_args()` before any subprocess is launched. Long-option
abbreviation is disabled: only the complete kebab-case spelling or a documented
short option is accepted.

| Flag | Default | Notes |
|------|---------|-------|
| `--deployment`, `-d` | `fan-in-edge-gateway` | `fan-in-edge-gateway`, `passthrough` or `parser-qos`. |
| `--test-type`, `-t` | `standard` | `standard`, `minimum-frame`, `epoch`, `commit-confirmed`, `rollback`, `guardrails`, `full`. |
| `--backend`, `-b` | `dpdk-tap` | Selects `dpdk-tap` or `dpdk-pci` validation infrastructure. It is never propagated to Gluon or DP. |
| `--stream-topology` | `default` | Deployment-binding topology selected before Gluon planning. `rx-rss-6` selects the fan-in gateway on PCI. `rx-rss-2` selects the independent parser-QoS PCI fixture. |
| `--storage-profile` | `shared` | Select `per-rx-queue` for separate ingress pools in either fan-in d430 PCI topology. Selects the authored bindings file before planning. |
| `--dry-run` | off | Build and self-verify the complete selected runtime bundle and write metadata without starting Photon/DP/CP. Useful for validating `dpdk-pci` bindings before traffic runs. |
| `--traffic-host` | empty | SSH host or alias for an external traffic endpoint. Required for `dpdk-pci` plus TRex non-dry-run tests. |
| `--traffic-ssh-port` | `0` | SSH port override. `0` uses the SSH client default/configuration. |
| `--traffic-python` | `/usr/bin/python3` | Exact absolute Python executable on the external traffic endpoint. |
| `--traffic-work-dir` | `/tmp/kinetum_traffic` | Exact existing endpoint directory. The runner never creates or guesses it. |
| `--trex-server` | `127.0.0.1` | TRex stateless server address as seen from the traffic endpoint. |
| `--trex-api-path` | empty | Optional path prepended before importing `trex_stl_lib.api` on the traffic endpoint. |
| `--trex-port` | profile default | Ordered TRex port override. Repeat once per selected deployment port. |
| `--pps` | `1000` | Aggregate target PPS for standard, minimum-frame and guardrails traffic, divided across ingress ports and flows. Range `1..1000000000`. |
| `--count` | `1000` | Packet target for standard and minimum-frame traffic, in the positive uint32 range. |
| `--duration` | `0.0` | Traffic duration in seconds. Zero uses `count / pps`. A positive duration must schedule at least one packet and keep `pps * duration` inside uint32. |
| `--packet-size` | `64` | Supplied bytes for tagged tests, in `[64, 9000]`. For `minimum-frame`, 64 is the wire size including FCS. |
| `--all-sizes` | off | Sweep `(64, 128, 256, 512, 1024, 1514)` for standard packet tests. Leave off for `minimum-frame`. |
| `--num-flows` | `64` for `minimum-frame`, otherwise `1` | TRex flows per ingress port (`1..55536`). Minimum-frame, the two-lane `parser-qos` epoch and the occupied gateway epoch require exactly 64. Other gateway `rx-rss-6` runs require at least 64 per WAN. Generation admission also requires enough tester counters and a result within the 16 MiB JSON limit. Native TAP uses one flow. |
| `--src-ip` | `10.0.0.100` | Source IP of generated UDP flow. |
| `--dst-ip` | `192.168.1.1` | Destination IP. |
| `--runtime-root` | required | Explicit finalized installed runtime root. It and every consumed `bin/` or `lib/` path component must be absolute and symlink-free. Exact regular runtime executables and, for module deployments, `lib/modules/` are required. |
| `--validation-root` | installed package's `data/` directory | Validation resources containing `VERSION`, `bin/`, `examples/` and `fixtures/`. An explicit selection must be absolute, symlink-free, and disjoint from the runtime root in both containment directions. |
| `--dp-endpoint` | `unix:/run/kinetum_validation/dp/service.sock` | Private DP pathname socket. |
| `--cp-endpoint` | `unix:/run/kinetum_validation/cp/operator.sock` | Local CP pathname socket. |
| `--epoch-duration` | `30.0` | Requested epoch traffic window in seconds, including load qualification but excluding setup, drain and analysis. |
| `--epoch-pps` | `1000` | Aggregate PPS across ingress ports for epoch, commit-confirmed and rollback traffic, in `1..1000000000`. Each TRex epoch population uses this rate, so overlap doubles it. Epoch rate times duration must schedule at least one packet and fit uint32. |
| `--epoch-initial-duration` | `5.0` | Initial-generation interval before requesting the next traffic population. Apply follows qualified load. |
| `--epoch-traffic` | `ordinary` | `occupied` selects reciprocal handoffs for the standalone six-lane gateway epoch. |
| `--epoch-overlap-ms` | `500` | Minimum TRex initial/next generation-tag overlap in positive uint32 milliseconds. Completion and target-load qualification may extend it. Native TAP requests one pre-authored tag change. |
| `--output-dir` | `/tmp/kinetum_validation` | Absent absolute final path created once for CP state, logs, captures, and JSON artifacts. Existing output rejects. |
| `--verbose`, `-v` | off | Starts Photon, CP, and DP at DEBUG instead of INFO; includes ordinary TRex stderr details and CLI error tracebacks. Process output is streamed unchanged in both modes. |
| `--no-color` | off | Disables ANSI output in `ConsoleReporter`. |
| `--max-loss` | `1.0` | Maximum loss percentage (`0..100`) for standard, minimum-frame, epoch, commit-confirmed and rollback. Zero requires zero loss. Epoch also requires at most 0.1%. Guardrails checks deliberate degradation and recovery. |

For standard and minimum-frame traffic, the driver measures how many packets
were actually sent during the requested interval. Sections 10-13 give the
traffic windows for configuration tests.

### 5.2 Shell Wrapper Entry

The source tree's `validation/run_validation.sh` is a thin wrapper around the
source Python module. Select an installed resource directory with
`--validation-root` when exercising source changes. The wrapper uses the source
root's `.venv`, prepared by `tooling/environment/bootstrap_ubuntu.sh`.
It:

- Requires Python 3.12 or newer on the validation host.
- Enters through protected-mode `/bin/bash -p`, rejects interpreter bypass,
  fixes locale, IFS, umask, and the system command path, and removes shell
  startup plus every `LD_*` variable before resolving a helper.
- Removes every inherited `PYTHON*` startup knob, makes the source validation
  directory the sole explicit import root,
  and invokes `.venv/bin/python3` with `-P -s -B -X utf8`. These flags exclude
  implicit working-directory imports and the user site, prevent bytecode-cache
  writes, and select UTF-8 mode. A single isolated interpreter probe checks the
  version before module execution. The remote `--traffic-python` remains an
  instrument-side selection governed by the TRex endpoint probe.
- Executes the Python module with the original arguments. Python owns help,
  option rejection, defaults, configuration output, and run admission.

The wrapper and module therefore have the same count-based default. Author
`--duration 10` for a ten-second run. Help and benchmark reporting need no
privileged runtime; actual run ownership and host effects retain their
existing privilege checks.

## 6. Test Lifecycle

`run_test_suite`, `TestOrchestrator._setup`, and `TestOrchestrator.run` in
`validation/kinetum_validation/orchestrator.py` own this lifecycle. Direct and
benchmark runs admit disjoint runtime/kit roots and the complete selected
example-file set before acquiring the [run lock and output root](#16-per-run-files).

The validation package separates the following responsibilities.

| Package or module | Responsibility |
|---|---|
| `config/`, `plan_metadata.py` | Resolve arguments, profiles and run inputs. Read the emitted plan and check receiver ownership. |
| `backend/`, `process/` | Admit host resources, hold the run lock, verify installation and supervise processes. |
| `control/` | Decode control replies, telemetry and policy observations. |
| `traffic/tap/`, `traffic/trex/` | Drive local helpers or the isolated TRex endpoint. |
| `scenarios/` | Sequence live observations, traffic and mutations on one asyncio loop. |
| `evidence/`, `json_fields.py` | Check the same bounded packet and transition evidence live and on replay. |
| `results.py`, `report/` | Retain verdicts and publish artifacts and console output. |

The benchmark runner uses this same validation lifecycle. Its `evidence.py`
checks manifest membership and inclusion before aggregation and raw export.

Admission then executes the protected runtime's `kinetum-info --check --json`
through a held image descriptor. Runtime, kit, and information-image versions
must agree. The runtime root, `bin/`, and held executable must share one
protected owner: root or the invoking UID, with no group/world write access.
VERSION files are direct regular files of at most 256 bytes containing one
ASCII product version and a final LF. Verification or metadata failure rejects
before bundle construction. The private kit remains an operator-selected
instrument, separate from installed-provider authentication.

The sequence below shows TAP setup; the PCI backend instead verifies its peer
port metadata at the backend step. Both use the same scenario dispatcher and
final-observation path.

```{uml}
@startuml
    autonumber
    participant "~__main~__" as CLI
    participant "held kinetum-info" as Info
    participant "TestOrchestrator" as Orc
    participant "kinetum_pack" as PK
    participant "Supervisor" as Sup
    participant "kinetum_photon" as PH
    participant "DPDKTapBackend" as Bck
    participant "TrafficDriver" as Trf

    CLI->CLI: admit roots + example inputs; acquire run owner
    CLI->Info: ~--check ~--json
    Info-->CLI: verified runtime and exact release metadata
    CLI->Orc: run(config, release metadata)
    Orc->PK: pipeline + hw + bindings + snapshot + modules
    PK-->Orc: self-verified runtime bundle
    alt dry run
        Orc-->CLI: bundle + metadata; no runtime/traffic start
    else live selected scenario
        Orc->Sup: start_runtime(bundle_root)
        Sup->PH: spawn ~--bundle bundle_root
        PH-->Sup: pair reaches PACKET_READY
        Orc->Bck: setup() (wait for neb_rx/neb_tx)
        Bck->Bck: verify link UP, disable kernel forwarding
        Bck-->Orc: backend ready
        Orc->Trf: setup() (validate send/capture surfaces)
        Trf-->Orc: traffic driver ready
        Orc->Orc: publish run metadata with observed traffic identity
        note over Orc: dispatch selected packet/transition scenario
        note over Orc: collect final statistics; then NAT exchange\nfor gateway standard/full
        Orc->Trf: teardown()
        Orc->Bck: teardown()
        Orc->Sup: stop_all()
    end
@enduml
```

1. `_create_runtime_bundle()` passes the selected pipeline, inventory,
   bindings, bootstrap snapshot, region count, and required module directory to
   the installed packer. [Section 20.3](#203-bundle-and-module-ownership) owns
   bundle construction and verification details.
2. Read `runtime_bundle/configs/plan.pbtxt` for port, stream, storage, and module
   identities used by traffic and evidence checks. A dry run writes metadata
   and returns here without starting runtime or traffic processes.
3. Start installed Photon and require its DP/CP pair to reach typed readiness.
   [Section 20.1](#201-start) defines the process and health checks.
4. Set up the selected [backend and traffic driver](#8-validation-profiles-and-traffic-drivers).
   Publish live metadata only after both succeed, including observed TRex
   identity when applicable.
5. Run the selected scenario. `full` runs standard packet sizes, epoch,
   commit-confirmed, rollback, then guardrails, in that order.
6. Collect and save final statistics using the shared checks below. For gateway
   `standard` and `full`, then run the [NAT exchange](#9-standard), keeping its
   probe packets outside the saved measurements.
7. Attempt traffic, backend, and Photon cleanup in that order. Every leg runs
   even if another fails; [Section 20.2](#202-stop) defines process retirement.
   Unresolved cleanup fails the invocation.
8. Publish the final suite result after cleanup. Setup rejection and dry-run
   completion publish their zero-scenario result before the common cleanup path.

### 6.1 Final Statistics

All live profiles use one 20-second observation window with 100-ms polling.
The first successful DP collection supplies a monotonic time barrier. Every
worker must later publish beyond that barrier under the same runtime generation
and plan; stream rows must match their worker's publication. Repeated responses
cannot establish freshness. Contradictory evidence, failed queries, cancellation,
or expiry fail the final-statistics check.

The fan-in gateway also requires all nine [QoS counters](../src/modules/README.md#qos-telemetry)
for every planned context. The four causes must sum to dropped packets within
each context. Module and worker banks publish independently, so the same wait
requires active-epoch QoS packet/byte totals to agree with their logical-stage
totals. Missing, duplicate, foreign, or contradictory rows fail immediately;
valid but unequal bank totals may wait until the deadline. Other deployments
acquire no built-in QoS requirement. Policy drops retain their ordinary scenario
meaning and loss tolerance.

The [RSS and per-queue profiles](#83-dpdkpcibackend) add their topology checks.
`stats_validation` records the required final verdict. A collection failure
before artifact writing can leave neither `dp_stats.txt` nor `dp_stats.json`;
the result message records the reason. A stats file is an observation, not by
itself a passing topology verdict.

Each query invokes `kinetumctl` once; the native client owns transport and
application retries. Its default retry budget is 127 seconds within the 150-second
subprocess limit. Timed observations, including final statistics, cap that
allowance to their remaining window, retire the child on expiry, and reject
late results. Worker banks and native port counters do not constitute one
simultaneous hardware snapshot.

## 7. Deployments

The validation and benchmark CLIs and the orchestrator read deployment inputs
and supported scenarios from `DEPLOYMENT_SPECS` in `config/profiles.py`.

| Deployment | Regions | Ports | needs_modules | allow_dag | Snapshots |
|------------|---------|-------|---------------|-----------|-----------|
| `passthrough` | 1 | `wan0` RX, `lan0` TX (PCI or TAP interfaces `neb_rx`, `neb_tx`, respectively) | no | no | `config_snapshot.pbtxt` |
| `parser-qos` | 1 | `wan0` RX, `lan0` TX (PCI) | yes | no | QoS bootstrap and Apply snapshots |
| `fan-in-edge-gateway` | 3 (`default`), 1 (`rx-rss-6`) | `wan0` and `wan1` RX, `lan0` TX (PCI or TAP interfaces `neb_rx0`, `neb_rx1`, `neb_tx`, respectively) | yes | yes | `config_snapshot.pbtxt`, `config_snapshot_v2.pbtxt`, `config_snapshot_guardrails_degradation.pbtxt` |

The registry resolves public sources under `examples/` and kit-only inputs
under `fixtures/`. Passthrough's TAP and PCI bindings ship together in
`examples/passthrough/`. Parser/QoS lives in `fixtures/parser_qos/`.
All d430 profiles use the inventory in `examples/fan_in_edge_gateway/`.
Before packing for another DUT, match its MAC addresses in the inventory
and its PCI addresses in both the inventory and the selected bindings.

The public examples also include these inputs.

- `<deployment>.axiom.pbtxt` (the pipeline source).
- TAP hardware inventory (`hardware_inventory_tap.pbtxt`).
- `<deployment>_tap_bindings.pbtxt` (complete provider graph and exact
  logical-port/queue/stage bindings for TAP).
- `config_snapshot.pbtxt` (v1), `config_snapshot_v2.pbtxt` (v2), and
  `config_snapshot_guardrails_degradation.pbtxt` for deployments that carry
  modules. The degradation fixture preserves v2 NAT44, QoS, and module
  membership while its exact-hash ACL policy denies the validation UDP flow.
  Scenario admission requires the transition filename to differ from bootstrap
  and the degradation filename to differ from both; neither role can silently
  reuse another fixture.

The columns:

- **Regions.** The exact number of regions Gluon must produce. Host CPU and
  NUMA validation is strict; no development mode filters or repairs a
  placement.
- **Ports.** The physical validation profile carries traffic-side interface
  names and roles only. Typed TAP interface names or PCI BDFs, runtime
  direction, exact I/O-driver/driver-port identity, queue ownership, and
  storage-domain identity live in deployment bindings and hardware inventory.
  Gluon emits the resolved runtime truth into the plan, and the harness reads
  only the exact subset needed to correlate traffic and telemetry.
- **needs_modules.** If `true`, the packer receives the installed
  `/opt/kinetum/lib/modules` directory and copies the exact required regular
  images into the verified bundle. A missing directory, symbolic link, absent
  module, or closure mismatch rejects bundle production; no warning-only
  module path or temporary link exists.
- **allow_dag.** This is the authored pipeline contract carried by the input
  protobuf. The gateway sets it because both ingress chains join at NAT44.
  The other pipelines are linear. The harness never overrides this setting.
- **Snapshots.** Names of config snapshot files in the example directory.
  `v1` is the permissive baseline; `v2` is the post-transition target used by
  epoch, commit-confirmed, and rollback tests. Guardrails uses only the
  separately named degradation fixture; it never infers that v2 is degraded.
  The snapshot schema is documented in
  `CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md`.

## 8. Validation Profiles and Traffic Drivers

A harness backend selects bindings, inventory, traffic endpoint, and host
resource setup. It is not passed to Gluon or DP as a runtime-provider selector.
The profile's traffic driver owns generation, capture, timestamps, and rate
control.

`DPDKTapBackend` is the live local resource profile: it waits for TAP
interfaces, verifies their link state, and prevents Linux from forwarding around
the data plane. `NativeTapTrafficDriver` is the live local packet path: it
invokes the native sender against TAP ingress and captures TAP egress
with tcpdump. `DPDKPCIBackend` is a physical-port descriptor used for
plan-owned physical-NIC runs; non-dry-run tests require an external
traffic driver. Unknown validation-profile values are rejected by CLI argument
parsing, and incompatible profile/driver pairs fail closed in
`make_traffic_driver()`.

### 8.1 DPDKTapBackend

The `DPDKTapBackend` is the host-resource layer for local TAP validation. It
does **not** speak DPDK directly from Python; the plan's exact DPDK facility,
I/O-driver, storage-domain, and stream instances materialize the typed TAP
attachments as ordinary Linux network interfaces. The traffic driver then
operates on those interfaces from user space.

Setup steps, in order:

1. **Wait for interfaces.** `_wait_for_interfaces()` polls
   `/sys/class/net/<iface>` for each traffic-side port in
   `config.backend.ports`. Deadline is
   30 s; timeout raises `RuntimeError`. DP must start first because DPDK creates
   the TAPs during initialization.
2. **Verify link activation.** Require `IFF_UP` in
   `/sys/class/net/<iface>/flags`. The provider applies the plan's MTU and
   starts each link before `PACKET_READY`; the harness does not alter either.
3. **Disable kernel forwarding.** Write `0` to
   `/proc/sys/net/ipv4/conf/<iface>/forwarding` and
   `/proc/sys/net/ipv4/conf/<iface>/accept_local` for each TAP. This
   prevents host routing from creating a second forwarding path that bypasses
   the pipeline or duplicates its traffic.
4. **Return ready.** The backend holds no packet socket or capture
   process. Its lifecycle ends at runtime resource readiness.

### 8.2 Traffic Drivers

Traffic drivers own packet generation and capture. This keeps physical
validation-profile selection orthogonal to whether traffic comes from local
TAP or the exact TRex endpoint protocol.

| Driver | Status | Timestamp source | Rate-control source | Latency source |
|--------|--------|------------------|---------------------|----------------|
| `native-tap` | implemented for `dpdk-tap` | `kernel_af_packet` | `userspace_native_sender` | `kernel_af_packet_pcap` local-path measurement |
| `trex` | implemented for every `dpdk-pci` scenario | `trex_port_stats` / PGID counters | `trex_stl_rate_control` | unavailable |

`NativeTapTrafficDriver` invokes `kinetum_tap_sender` against every
RX-direction TAP interface in the selected backend profile. Multi-ingress
deployments such as `fan-in-edge-gateway` are sent round-robin by the native
sender. Capture is delegated to `tcpdump` against the first TX-direction
TAP (`neb_tx` in the shipped deployments). [Section 15](#15-tcpdump-capture-and-kinetum_tap_analyzer)
owns the capture flags, readiness, completion checks, and packet analysis.

`TRexTrafficDriver` controls a prepared stateless endpoint over SSH. Operators
install TRex, bind NICs, configure ports, and start `t-rex-64 -i`. The kit's
`scripts/install_trex_ubuntu.sh` downloads and extracts TRex; `--version v3.08`
selects that release explicitly, while the helper defaults to `latest`.
Its explicit `--insecure-download` option disables download certificate
verification for lab hosts with broken CA chains.

The read-only setup probe requires stateless mode and records the server
version/mode plus each selected port's driver, RX capabilities, counter
capacity, and filtering mode. These facts appear in run metadata, sidecars,
and benchmark summaries. The probe acquires no ports and changes no counters
or port attributes. This is observed provenance, not a version allowlist.
Standard tests use port counters and write
`<capture>.trex_stats.json`, not PCAP. Target-achievement checks pass before any
sidecar is published. Successful output includes `target_pps`, locally derived
`expected_tx_count`, `tx_count`, `achievement_ratio`, `trex_identity`, and
`pgid_demand` (zero for ordinary port-counter runs).

Generation sessions derive PGID identities and demand through one calculation
shared by the local driver and endpoint program. Demand counts distinct IDs,
not their allocation offset. Both generations of 64 flows on two ingress ports
require 256 counters on the receiving port. Capacity is read from that port's
reported capability; capacities on different ports are not added together.
Before acquiring ports, traffic runs and NAT exchanges recheck the instrument
facts against setup and verify their demand. NAT exchange uses packet capture
and requires no PGID counters. Insufficient or changed evidence rejects without
starting traffic. The kit never reduces the flow count or switches modes.

For the d430 RSS epoch workload, start the prepared TRex server explicitly with
`t-rex-64 -i -c 2 --software`, then verify reported capacity and achieved traffic.
Software counting can limit generator throughput; the flag itself establishes
neither sufficient capacity nor rate achievement.

For the d430 fan-in profile, order TRex's `interfaces` and corresponding
`port_info` entries as WAN0, LAN0, WAN1, spare. TRex assigns ports 0/1 and 2/3
to separate packet-thread groups. This pairs LAN reception with WAN0 transmission;
a receive-only pair can enter TRex's idle sleep between polls in software mode.
The kit's defaults are:

| DUT logical port | Traffic-peer PCI function | TRex port ID |
|---|---|---|
| `wan0` | `0000:06:00.0` | `0` |
| `wan1` | `0000:06:00.2` | `2` |
| `lan0` | `0000:06:00.1` | `1` |

The unused traffic-peer function is `0000:06:00.3`. The operator configures TRex
before validation; the kit does not reorder its interfaces. `--trex-port`
overrides follow deployment order (WAN0, WAN1, LAN0 for the gateway and
WAN0, LAN0 for the two-port deployments). When hosts change,
update the runtime hardware inventory and both hosts' attachment/MAC facts
before generating a bundle; the example records one assigned d430 host.

All sidecars retain `port_counter_baseline` and `port_counter_final`, keyed by
decimal port ID with explicit uint64 `opackets`, `ipackets`, `oerrors`, and
`ierrors`. Readers recompute ingress TX, egress RX, and error deltas before
acceptance and again before writing. Missing fields, changed port membership,
regression, and inconsistent totals reject; historical errors are excluded.

Epoch TX/RX comes from PGIDs created for that session. Aggregate and per-flow
expected TX use the endpoint-monotonic generation-active intervals, recorded as
`measured_generation_intervals`. The start flow plan carries identities, without
forecast packet counts. At finish, each expectation is the rounded product of
its configured flow rate and its population's measured active duration. The
endpoint and consumer use the same division-before-multiplication expression.
The start action retains every owned port's
absolute baseline; finish must echo it unchanged. Client-local `clear_stats()`
references cannot span reconnecting actions. Baseline-subtracted `port_tx_count`
and `port_rx_count` must equal PGID aggregates, with zero new ingress `oerrors`
and egress `ierrors`; mismatch reports both pairs. Abort retires capture without
completed evidence. Analysis requires a completed run.

**Epoch evidence.** The endpoint creates both generation-tag stream sets and
starts only the initial set. On each port, the kit assigns whole flows to TRex
cores round-robin and staggers their first packets to avoid bursts at low rates.
Both tags of a flow use the same core. Stream IDs are port-local and PGIDs are
session-wide. Requests and receipts preserve both identities. The
[epoch scenario](#10-epoch) owns apply, overlap, and shutdown timing. Its sidecar
retains raw PGIDs, requested overlap, its lower bound from
post-resume/pre-pause samples, both generation-active intervals, target
achievement, and endpoint-monotonic time provenance. Exactly two tag classes
must have nonzero TX/RX. Each PGID must have a positive measured expectation and
reach 95 percent of that count. RX cannot exceed TX, and measured overlap must
cover the request. Rounding each flow can differ from rounding the aggregate;
observed PGID totals must still reconcile exactly.

Reconnects disable TRex's clear-on-connect reference update so earlier traffic
is retained. After pausing final streams and draining traffic, one `get_stats()`
call collects port and PGID observations before ports stop and filters disappear.
Only the dedicated `epoch` phase produces tag-separated PGID evidence; `full`,
commit-confirmed, and rollback may use TRex for their other traffic windows.

**Admission and transport.** Endpoint requests and responses have closed
membership and strict scalar types. Before effects, the endpoint validates the
request; before retaining its response, the local driver rechecks identities,
stream/flow/PGID arithmetic, timestamps, and counters. The fixed endpoint program
is the only command-line payload. SSH stdin carries one newline-terminated JSON
request and remains open as the cancellation channel; JSON payloads have a 16 MiB
limit in both directions. Generation admission proves the maximum result fits before
SSH starts. Per-flow rate divides the requested aggregate by ingress-stream
and flow count, with no one-PPS floor. One-shot requests reject transition,
overlap, and second-tag fields.

Remote Python runs isolated. A nonempty `--trex-api-path` must name an exact
existing directory and is prepended to the import path; otherwise the selected
interpreter must already provide the TRex API.
Local subprocesses strip all `LD_*` variables; other environment, including SSH
agent access, remains caller policy. The endpoint runs in `--traffic-work-dir`.
Ingress destination MACs come from Gluon's six-byte
`plan.ports[].resolved_mac_address`; malformed protobuf bytes reject. DUT ingress
therefore needs no promiscuous mode. TRex observation ports temporarily enable
promiscuous mode during traffic runs and appear in sidecar `promiscuous_ports`.

**Cleanup.** Killing validation before cleanup may leave the epoch session
transmitting. The next traffic run resets its selected ports; immediate manual
cleanup uses
`client.reset()` or a `t-rex-64` restart. Normal SIGINT closes the active request
channel. The endpoint observes EOF between client operations, stops its claimed
traffic, restores observation attributes and releases ports. The kit drains its
reply and waits for exit; forced local SSH termination cannot prove remote
retirement and remains a cleanup failure. Short actions finish before cancellation
propagates; an already-started generation is then aborted by its existing owner.
Confirmed endpoint cleanup retires generation ownership before local result
validation; a later evidence rejection fails the run without aborting retired
ports again. Teardown retries abort only while remote retirement is unproved.
An explicit endpoint rejection before a mutating call clears provisional
ownership without issuing an abort. Endpoint cleanup stops and releases only
its acknowledged port claims; a read-only probe's disconnect performs neither.

### 8.3 DPDKPCIBackend

The `DPDKPCIBackend` checks that every traffic-side port has peer-interface
metadata. `TRexTrafficDriver` owns external injection and observation; Gluon
and the runtime own the [provider graph](PROVIDERS.md). The harness reads the
emitted port, queue, worker, storage, steering, and module-context identities
to correlate traffic with the authored topology.

Use `--backend dpdk-pci --dry-run` to validate physical bindings, canonical
provider-plan identity, and reproducibility metadata without starting DP/CP. Use
`--backend dpdk-pci --traffic-host <host>` for TRex-backed physical tests once
the external endpoint is configured. The selected backend profile owns the
traffic-driver and evidence-source identities; the CLI does not repeat them.

The source-controlled CloudLab topology request lives at
`validation/cloudlab/fan_in_edge_gateway_profile.py`; the validation wheel
includes that exact source at
`<validation-root>/cloudlab/fan_in_edge_gateway_profile.py`.
It requests only the DUT, TRex peer, and experiment links. It does not attach
private source, an install service, a custom image, or runtime provider policy.
The deployment bindings and hardware inventory remain the only runtime
topology authorities after the lab nodes are instantiated.

For the d430 fan-in gateway, `--stream-topology` and `--storage-profile`
select one of the following files in `examples/fan_in_edge_gateway/`.

| Stream topology | Storage profile | Bindings file |
|---|---|---|
| `default` | `shared` | `fan_in_edge_gateway_cloudlab_d430_bindings.pbtxt` |
| `default` | `per-rx-queue` | `fan_in_edge_gateway_cloudlab_d430_per_rx_queue_bindings.pbtxt` |
| `rx-rss-6` | `shared` | `fan_in_edge_gateway_cloudlab_d430_rx_rss_6_bindings.pbtxt` |
| `rx-rss-6` | `per-rx-queue` | `fan_in_edge_gateway_cloudlab_d430_rx_rss_6_per_rx_queue_bindings.pbtxt` |

The default topology has one queue per ingress and uses three regions.
The six-lane gateway uses one region. Setup checks both six-queue WANs,
six TX queues, all 24 module contexts, both steering profiles and the
60 directed ACL-to-NAT channels. Shared storage uses one pool. Separate
storage uses twelve pools. Each TX accepts all original RX domains without
conversion. The [queue diagram](diagrams/platform_architecture.md#4-execution-lanes-and-rss)
shows the packet paths.

The kit checks the emitted placement before starting Photon, then matches
each live receiver to its plan and requires full records for the gateway.
RSS admission requires all stream observations, zero software rejections,
available buffers and at least half an equal share on every RX queue.
For Q queues on one port, each queue must satisfy
`packets * (2 * Q) >= port_total` with a positive total. This gives 1/12
for the gateway and 1/4 for the two-lane parser-QoS fixture. The occupied
test uses deltas from its drained baseline.

Per-queue storage without RSS requires the same stream, pool-pressure, and
RX-port evidence, without RSS balance or steering predicates. Run metadata records
`stream_topology`, `storage_profile`, and `binding_file`; benchmark manifests
and aggregation require the same exact selection. Stream TX counts measure
provider acceptance; external capture remains the delivery check.

These topology checks consume the [shared final observation](#61-final-statistics).
They add requirements to that observation without changing its freshness or
QoS accounting rules.

### 8.4 Traffic-driver choreography

Backends own resource setup, while the selected `BackendProfile` owns the exact
traffic driver, timestamp source, rate-control source, and nullable latency
source. Drivers publish no duplicate capability record. Their sole
choreography distinction is `requires_sustained_generation_overlap`: native
TAP requests one pre-authored tag change, while TRex keeps both tag streams
live through completion and load qualification for at least the configured
overlap interval. On success, both paths complete one start edge and one end
edge and retain exact generation-separated counts.
None of these harness facts participates in runtime provider admission.

---

## 9. standard

The standard test is the baseline packet-forwarding validation. It sends a
fixed-rate UDP flow and requires exact sender/capture accounting before the
configured loss threshold can authorize success.

**Goal.** Confirm the pipeline forwards the requested-rate packet workload end
to end with loss within threshold, while recording the achieved rate.

**Inputs.**

- Deployment: `passthrough` or `fan-in-edge-gateway` for standard forwarding.
- Packet config: PPS, count or duration, packet size, src/dst IP.
- `--max-loss` (default `1.0`%).

**Driver.** `run_packet_test(context, packet_size)` in `scenarios/standard.py`.

**Recipe.**

1. Start capture on egress with BPF filter
   `udp dst port <base_dport>`.
2. Invoke the selected traffic sender with the resolved port list and packet
   config. Native TAP uses `NativeSender.run_standard`; physical PCI uses one
   TRex stateless counter session. If `--all-sizes` is set, run one iteration
   per size in `(64, 128, 256, 512, 1024, 1514)`.
3. Sleep 2 s after the sender returns to let in-flight packets drain.
4. Stop capture.
5. Analyze the completed driver evidence. Native TAP runs the native analyzer
   on the pcap with `--expected <tx_count>` and `--stream-count <ingress_count>`;
   standard TRex validates its port
   counter sidecar without manufacturing a pcap or latency sample.
6. Compute nonnegative `loss_pct = max(0, expected - valid) / expected * 100`.
7. Require positive TX/RX, zero sender errors, exact counter/tag membership,
   and no RX count above TX. Native pcap evidence additionally requires zero
   invalid, duplicate, and within-input out-of-order frames; TRex supplies counter evidence
   and makes no packet-order claim. Then compare loss to `--max-loss`. Build a
   `TestResult` with `passed`,
   `tx_count`, `rx_count`, `loss_pct`, nullable `avg_latency_us`, and
   `throughput_pps`.

`throughput_pps` is the successful TX count divided by the traffic driver's
measured monotonic interval. It is the observed sender rate; scenario
`duration_s` also includes capture, drain, and analysis and is not its denominator.
Result JSON and CSVs retain measured rates, loss percentages, and latency values
without decimal rounding. Human-readable output preserves small nonzero values rather than
displaying them as zero.

**Coverage.** Native TAP exercises the DPDK TAP PMD, AF_PACKET injection,
tcpdump capture and pcap analyzer. Physical PCI exercises the TRex endpoint
and the bound NIC ports. Passthrough forwards packets between its two ports.
The fan-in gateway also exercises ACL, NAT44 and QoS under the bootstrap
snapshot.

**Pass criteria.** Exact evidence for the selected driver and
`loss_pct <= max_loss`. Standard TRex runs also require at least 95% of the
expected packets to be sent. Native TAP reports the achieved sender rate.
Both drivers reject sender errors and counter disagreement. Native pcap
analysis also rejects a foreign, duplicate or within-input reordered frame.
Independent fan-in inputs may interleave.

The canonical fan-in `standard` and `full` runs also perform a bounded NAT
exchange after the measured scenarios and their statistics are saved. Each
ingress sends 16 distinct private tuples; captured translations must be unique
for the remote tuple, belong to the active pool, and cover every NAT owner.
Replies enter through the other ingress and must restore the exact private
endpoint with intact payload and valid IPv4/UDP checksums. The active snapshot
must remain unchanged. This check is tied to the canonical scenario, not to
the presence of a NAT module in an arbitrary deployment.

**Artifacts.** `capture_<size>.pcap` or its TRex counter sidecar, `photon.log`,
and `packet_tests[]` in `test_results.json` (Section 17). The NAT check records
the requests, captured frames and active policy in `nat_exchange.json`.
Replay checks the plan, snapshot, owner coverage and return packets before
accepting the saved counts. The exchange stays outside throughput, latency
and RSS-balance measurements.

**Variants.**

- `--all-sizes`: one packet test per standard size.
- `--num-flows`: TRex varies UDP source port per flow; the native sender
  remains single-flow. Multi-queue tests require at least 64 flows.

### Minimum Ethernet frames on PCI

Use `--test-type minimum-frame --backend dpdk-pci` with
`--deployment passthrough` or `--deployment parser-qos` and the TRex endpoint
options. Passthrough measures forwarding between two ports. Parser/QoS
measures forwarding through the IPv4 parser and the QoS module. The default
binding uses one worker. `--stream-topology rx-rss-2` uses two workers, each
with its own RX queue, QoS context and TX queue.
Set the offered rate with `--pps`. The validation CLI accepts `--duration`
in seconds. For benchmark runs the duration is `count / pps`.

TRex first sends two copies of each of 64 untagged Ethernet frames carrying
IPv4/UDP. The kit checks the number and contents of the returned frames.
Each contains 60 supplied bytes plus the four-byte Ethernet FCS on the wire.
Parser/QoS also checks the IPv4 checksum and DSCP marking under the bootstrap
policy (10) and after Apply completes (20). The timed trial sends the same
input frames with capture disabled.

`minimum_frame.json` reports the offered and returned rates separately under
`rates.offered` and `rates.returned`. Each has `lower_pps`, `midpoint_pps`
and `upper_pps` from two counter reads during transmission. The packet
result's `throughput_pps` is the offered midpoint. Loss uses the total sent
and returned counts after drain. Passing requires at least one returned
frame, reconciled tester, NIC and worker counters, and loss within the limit.

The file also retains the frames, captures and worker binding. CPU placement
and descriptor counts come from the packed plan, link information from TRex,
and PCI driver bindings and the default route from the DUT. The benchmark
rechecks the plan, frame bytes, configuration identities and counter intervals
for every measured result, including one that exceeded the loss limit.

## 10. epoch

The epoch test establishes the intended ingress load before applying one
snapshot, retains that traffic through exact completion, then qualifies load
under the target configuration. The packet tag is a 16-bit traffic-profile
discriminator. The worker activation and boundary observations identify the DP epoch.

**Goal.** Validate loss and exact boundary completion during a live snapshot
apply under the recorded workload. Every compiled boundary must finish the
same transition with its consumed cut, open endpoints, complete edge timing
and zero new typed protocol faults. All planned workers must activate, the
execution and reader certificates must complete, and reader grace must finish.
A plan with zero DATA boundaries reports `execution_transition_validated`
and leaves `boundary_ordering_validated` false.

**Inputs.**

- Use `--deployment fan-in-edge-gateway` or `--deployment parser-qos` with
  PCI. The gateway also supports TAP. The runner rejects transition tests on
  `passthrough` before acquiring the run lock, creating the output directory,
  starting Photon or sending traffic.
- `--epoch-duration` (default `30.0` s), `--epoch-pps` (default `1000`),
  `--epoch-initial-duration` (default `5.0` s) and `--epoch-overlap-ms`
  (default `500` ms).
- `--packet-size` (default `64` bytes), shared by both traffic populations.
- Snapshots `config_snapshot.pbtxt` (already active during setup) and
  `config_snapshot_v2.pbtxt` (the Apply target).

On the PCI gateway, select `--test-type epoch`, `--stream-topology rx-rss-6`
and `--num-flows 64` with either storage profile. Ordinary traffic sends
original packets only. Each channel's DATA sequence must stay at its
starting value through the final drain. All 60 CUTs can be zero.
Use `--epoch-traffic occupied` to check actual handoffs. Leave `--src-ip`
and `--dst-ip` at their defaults. This workload uses a fixed UDP service
at `198.51.100.9:9999` and sends replies to the observed public endpoints.
Storage never selects the workload.

Before timing starts the kit admits 90,000 UDP sessions, learns 192 more
translations in three exchanges and probes return packets by destination
owner. It selects one session per directed worker pair plus two disjoint
pairs and checks both directions on both WANs. The same 32 sessions yield
64 directional flows per WAN. Both traffic tags require 256 tester counters
in total. Preparation time and packets are excluded from the scored run.

Each phase requires three consecutive qualifying intervals on every ingress
and stream. Lane targets follow the ten or eleven flows observed on that
WAN queue. Every channel must advance in each interval and satisfy
`drained_start < cut_sequence < drained_end`. The kit reconciles those
increments against actual per-flow transmissions and requires zero loss.
It samples four packets from one original and one reply stream per WAN
on each side of Apply, checking sequence, translation, checksums and DSCP
10 then 20. These samples do not establish marking on unsampled flows.

A complete Apply and a successful traffic test are separate results.
`epoch_load.json` retains the observations for replay with the plan,
transition metrics and tester counters. Missing, inconsistent or idle
channels fail the occupied test. Benchmark runs must use one population.

On `parser-qos` with `--stream-topology rx-rss-2`, the kit probes UDP keys
against the two queues and freezes 32 flows per lane.
It checks the combined offer before timing and requires three qualifying
intervals on each lane and the ingress port on both sides of Apply. During
the same offer it checks ordered marker frames on each lane, including their
IPv4 and UDP checksums and their old and new QoS marks. The tester's per-flow
counts must reconcile with the receiving queues.

Both gateway snapshots retain a 10 Gb/s per-flow QoS rate and a 4096 KiB burst
allowance; v2 changes DSCP marking from 10 to 20. Each TRex population uses the
requested aggregate PPS across ingress ports, so overlap doubles the target.
Native TAP changes its tag at unchanged aggregate PPS. Size the workload for
the rate, burst allowance and egress capacity.

**Driver.** `run_epoch_test(context)` in `scenarios/epoch.py`.

**Recipe.**

1. Read the exact current runtime/configuration identity and complete stream
   counters. Admit the target file and traffic window before starting traffic.
2. Start egress capture and the sender with the configured packet size, flow
   fields, PPS and duration. Tags 1 and 2 are pre-authored. TRex starts only the
   first population; native TAP blocks `SIGUSR1` across spawn as described in
   [Section 14.5](#145-one-way-generation-tag-signal).
3. During the initial interval, require advancing worker publications and
   positive DP ingress under the original configuration.
4. At the end of that interval, resume TRex's second population or request
   TAP's tag change. Establish a fresh DUT publication barrier and qualify
   the old configuration's ingress load using the rules below.
5. Issue Apply with the observed expected revision. Keep traffic unchanged
   while collecting its exact result, successful terminal transition and every
   boundary's matching completion. A preparation abort can consume an epoch,
   so the returned target must advance but need not be numerically adjacent.
   Record that completion in `transition_metrics.jsonl` before target-load
   qualification, which can still fail independently.
6. Establish another publication barrier after COMPLETE and qualify load under
   that exact target configuration. The early old bank published during
   activation cannot serve as the target phase's seed.
7. End overlap only after completion, target qualification and the requested
   minimum overlap have all been satisfied. TRex pauses the initial population;
   TAP closes its logical edge without sending another signal.
8. Finish the remaining traffic window, allow the bounded post-send drain,
   stop capture and analyze the selected driver's evidence.
9. Read final telemetry and require IDLE, the same runtime/plan, the exact Apply
   identity, unchanged boundary membership and capacities, matching COMPLETE
   and CUT/ACK evidence, and zero protocol-fault delta through the traffic tail.

**Load qualification.** Both phases require three consecutive complete
intervals within one runtime, plan, configuration revision/hash and epoch.
The first successful collection after the phase begins supplies its barrier;
all worker publications must move beyond it before the seed is accepted.
Repeated reads create no sample. Each interval then requires:

| Property | Requirement |
|----------|-------------|
| Owner progress | Every worker advances, including workers without I/O. |
| Owner elapsed time | Between 1 and 3 seconds for every worker. |
| Common coverage | The earliest ending publication is later than the latest starting publication. |
| Counter resolution | Summed one-count rate increments from a port's owners are at most 0.5% of that port's target. |
| Rate | Each ingress port and each RX stream with a lane target must be within 1% of its target. |

For each port, group its RX streams by owner and divide each owner's packet
delta by that owner's elapsed publication time, then sum those contributions.
On a port-only workload its RSS queues may contribute different rates.
A lane target uses the stream's owner interval and the same resolution bound.
Collection time is a freshness barrier,
not a rate denominator; TRex endpoint clocks are not subtracted from DUT clocks.

Progress, elapsed time, common coverage and resolution determine completeness.
Incomplete evidence waits. Exceeding the three-second owner ceiling breaks the
streak and starts a new interval. A complete out-of-band rate or an idle
channel in an occupied interval also breaks that streak.
Contradictory identities or regressed counters fail immediately. In particular,
a zero measured rate is a rate failure only after its interval is complete.

Each phase, including its barrier, has a 20-second observation budget. The
harness reserves the last second of the traffic window for the tail. Both the
qualifying observations and the driver's overlap commands must finish before
that tail begins. The window must contain the initial interval, both minimum
three-second qualifications, any longer requested TRex overlap, and the tail.
Scheduling delays and time spent in Apply count against the same deadline.
Before issuing Apply, the harness requires room for the minimum target phase.

If old-load qualification fails, Apply is not issued. Once Apply is accepted,
expiry or cancellation stops traffic promptly while its result is still
collected. A late success remains recorded, but cannot rescue failed workload
qualification. Timeout does not imply rollback.

**Pass criteria.** Qualified load in both phases, exact sender/capture and
two-tag accounting, loss within both `--max-loss` and the epoch ceiling (0.1%),
one exact completed transition, all boundary CUT/ACK rows, and zero protocol
faults. The `zero_loss` field remains literal `TX == RX`, even when the selected
loss tolerance permits a passing nonzero loss. Backpressure is recorded and is
not itself a failure.

Native TAP additionally requires initial-tag then next-tag packets with exactly
one change in each input. Their merged capture may contain multiple adjacent
tag changes. TRex requires its per-flow PGID evidence and makes no per-packet
ordering claim.

**What this proves.** The recorded workload, packet evidence and protocol
completion agree for this run. The rate intervals bracket the transition;
they do not establish instantaneous wire rate during it, a throughput ceiling,
or performance outside the tested workload. No runtime or build selector
weakens these checks.

**Artifacts.** `epoch_capture.pcap` or its TRex sidecar, `epoch_load.json`,
`photon.log`, the `epoch_test` result, and one `"epoch"` transition record when
its protocol proof is complete. The load artifact retains partial qualification
and an available Apply result on failure; [Section 17.5](#175-epoch_loadjson)
defines its fields.

## 11. commit-confirmed

This scenario checks confirmation under load and unconfirmed timeout rollback
as specified in `CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md`. It normalizes
the setup-provided active baseline before measuring both transitions.

**Goal.** Validate the commit-confirmed surface end to end while
traffic is flowing.

**Inputs.**

- `fan-in-edge-gateway` with its bootstrap and v2 snapshots.
- The runner uses `epoch.pps` for one continuous 30 s traffic window spanning
  both measured transitions (default `1000` PPS).
- The confirmation timeout is 5,000 ms for v2 and 1,500 ms for the
  unconfirmed return to the baseline.

**Driver.** `run_commit_confirmed_test(context)` in `scenarios/commit_confirmed.py`.

**Recipe.**

1. Re-establish the authored baseline through an exact public apply. This makes
   `full` composition independent of content left by the preceding epoch test.
   This normalization is setup choreography, not one of the two measured
   commit-confirmed records.
2. Start the selected capture abstraction and launch continuous traffic for
   30 s through its sender's `run_timed(30.0)`.
3. Within that window, wait for advancing current-epoch worker measurements
   and positive DP RX. A fixed delay or repeated cached reply cannot establish
   traffic readiness.
4. Call `KinetumCtl.apply_config_with_confirm(snapshot, 5000, expected_revision)`.
   Success must carry snapshot ID, revision, and epoch; CP
   starts the confirmation period at exact COMPLETE promotion. Apply, Confirm,
   and observations remain bounded by the 30 s traffic window; request start
   does not establish CP's deadline.
5. Take a post-transition stats snapshot and require the exact apply identity.
6. Call `KinetumCtl.confirm(snapshot_id, epoch, revision)` with that exact
   apply identity. The CLI adds one retained random retry key. Record
   `time_remaining_ms` reported by CP.
7. Observe that exact runtime, snapshot, revision, hash, and epoch through the
   remaining interval measured from receipt of Confirm. Any intervening change
   fails. After the deadline, require fresh worker publications and positive
   traffic, then append the `"commit_confirmed"` transition record. Elapsed time
   alone cannot prove survival or traffic readiness.
8. Apply the baseline with a 1500 ms confirmation timeout, do not confirm, and
   require one exact later automatic rollback to the confirmed candidate.
   Wait through retirement, then match runtime, plan, restored content, and
   the terminal record from the unconfirmed epoch to the restored epoch.
   These identity checks do not wait for another counter publication. If rollback
   completes before the first read, the successful apply reply identifies the
   unconfirmed epoch; counter deltas retain their actual earlier observation.
   After restoration, require fresh traffic before appending the
   `commit_confirmed_timeout_rollback` record with exact terminal/boundary
   evidence and the recorded counter endpoints.
9. Only after both measured transitions complete, wait for the traffic task,
   stop capture, analyze the selected driver's evidence, and record `tx_count`,
   `rx_count`, `loss_pct`, and available-or-null `avg_latency_us`.
10. Build a result carrying confirmation, timeout rollback, and the shared
    traffic-window evidence.

**What this proves.** That the commit-confirmed RPCs work
end-to-end (apply, confirm), that confirmed content remains active beyond its
deadline with continued traffic, and that an unconfirmed update rolls back.

**Pass criteria.** Confirmed survival beyond the deadline, exact timeout rollback, exact sender/capture
accounting, and `cc_loss_pct <= max_loss` must hold. The result message includes either
`COMMIT-CONFIRMED VALIDATED` or `COMMIT-CONFIRMED FAILED` with the
reason.

**Artifacts.** `commit_confirmed_capture.pcap` or its TRex counter sidecar, the
`commit_confirmed_test` block in `test_results.json`, and exactly two
`transition_metrics.jsonl` records tagged `"commit_confirmed"` and
`"commit_confirmed_timeout_rollback"`.

The survival and timeout-rollback result fields are mandatory success evidence.

## 12. rollback

Apply v1 and v2, selectively restore one module from v1, then fully roll back to
v1. Both paths follow `CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md`.

**Goal.** Validate selective and full rollback under live traffic, plus
the hybrid snapshot creation behaviour.

**Inputs.**

- Deployment with both `config_snapshot` and `config_snapshot_v2`
  (`fan-in-edge-gateway`).
- The runner uses `--epoch-pps` for one fixed 20 s traffic window and tracks
  per-transition stats deltas across four transitions.

**Driver.** `run_rollback_test(context)` in `scenarios/rollback.py`.

**Recipe.**

1. Take one exact pre-traffic stats snapshot, then start the selected capture
   abstraction (`rollback_capture.pcap` or its TRex sidecar).
2. Launch continuous traffic through the selected sender's `run_timed`.
3. Take the pre-rollback stats snapshot and require unchanged runtime/content
   identity plus a positive DP RX delta from step 1.
4. Require the traffic task still live. **Transition 1: apply v1.**
   `KinetumCtl.apply_config(v1)`. Stats
   snapshot. Append `rollback_apply_v1` record.
5. Require the same traffic task still live. **Transition 2: apply v2.**
   `KinetumCtl.apply_config(v2)`. Stats
   snapshot. Append `rollback_apply_v2` record.
6. Require the same traffic task still live. **Transition 3: selective
   rollback of `kinetum.acl` to v1.**
   `KinetumCtl.rollback()` with `module_ids = ["kinetum.acl"]` and exact active
   revision CAS. CP creates a hybrid snapshot named
   `selective_<sha256(domain,key)>` whose ACL fields come from v1 while NAT44
   and QoS stay at v2. `get-active` then proves module membership, ACL policy
   bytes/hash from v1, byte-identical NAT44/QoS from v2, generated
   ACL revision, and the exact v2 parent identity. Stats snapshot. Append
   `rollback_selective` record.
7. Require the same traffic task still live. **Transition 4: full rollback to
   v1.** `KinetumCtl.rollback()` with
   no module ids restores the entire canonical v1 snapshot. `get-active` must
   equal the previously observed v1 content in every field. The test records
   `full_rollback_success` and the resulting snapshot id. Stats snapshot.
   Append `rollback_full` record.
8. Stop traffic. Stop capture. Analyze the selected driver's evidence. Record
   `tx_count`, `rx_count`, `loss_pct`, and available-or-null `avg_latency_us`.

**What this proves.** That `Rollback` end-to-end works for both
selective and full modes, that the hybrid snapshot mechanism
correctly mixes module-scoped configs from different epochs, and that
loss stays within threshold across four transitions.

**Pass criteria.** All four transitions succeed; sender/capture accounting is
exact and loss is within threshold. The result includes both snapshot ids and the list of
modules rolled back selectively.

**Artifacts.** `rollback_capture.pcap` or its TRex counter sidecar, the
`rollback_test` block in
`test_results.json`, four `transition_metrics.jsonl` records tagged
`rollback_apply_v1`, `rollback_apply_v2`, `rollback_selective`,
`rollback_full`.

**Variants.** None at the CLI level. The set of selectively-rolled-back
modules is fixed to `["kinetum.acl"]`; changing that scenario requires a code
change.

## 13. guardrails

The guardrails scenario proves one telemetry-attributed durable automatic
rollback through the ordinary transition authority.

Traffic uses `--pps` and the configured packet size in a fixed 60 s window.
This scenario checks the sender result and DP measurements; it does not run
the forwarding capture/analyzer or apply the ordinary packet-loss threshold
to deliberately denied traffic.

1. Read exact baseline content, runtime generation, and worker counters.
2. Configure an explicit threshold policy (100 ms polling, 10,000 ms valid-time
   window, 1% drop bound, 0.99 TX ratio, and minimum population one).
3. Start one continuous 60 s traffic source. Within 30 s, require fresh positive
   ingress and the exact policy's `ARMED` publication from `guardrails show`.
   CP must have accepted at least ten real source intervals and a positive TX
   baseline. The bound never substitutes for this predicate.
4. Apply the deployment's explicit
   `config_snapshot_guardrails_degradation.pbtxt` with exact active-revision
   CAS. This snapshot differs from v2 only in snapshot identity/description and
   the ACL entry whose recomputed hash binds a rule denying the exact
   `10.0.0.100 -> 192.168.1.1 UDP/9999` validation flow.
5. Keep that source running. Read the retained attribution and verify its exact
   candidate identity, positive ingress, source-timed drop/TX rates crossing
   both thresholds, and accepted intent. This proof remains usable if rollback
   finishes before the next poll.
6. While the same source remains live, wait boundedly for a later exact
   COMPLETE transition restoring the baseline snapshot. Runtime generation
   must not change.
7. Require unchanged protocol-fault membership and zero fault delta. Retain the
   armed read, measured arming duration, and attributed decision in
   `guardrails_evaluation.json`, plus one `guardrails_rollback` transition record.
8. Disable the policy through the same keyed generation-CAS command. Failure
   cleanup retries this disable before runtime teardown, and unproved policy or
   sender cleanup makes the scenario fail.

Success records baseline/candidate/rollback snapshot IDs, strictly increasing
candidate and rollback epochs, zero protocol faults, and policy convergence.
The cumulative drop count includes the deliberately denied ACL traffic and
does not reset when rollback restores forwarding.
`full` includes this scenario after rollback has restored the authored
baseline. The harness consumes policy behavior; it does not redefine it.

---

## 14. kinetum_tap_sender

`validation/native/kinetum_tap_sender.cpp` generates local TAP traffic.
`NativeSender` in `traffic/tap/sender.py` launches it asynchronously and
parses stdout JSON.

### 14.1 CLI Surface

| Flag | Notes |
|------|-------|
| `--mode` | `standard`, `generation-tagged`, or `timed`. |
| `--ports` | One to 64 unique comma-separated TAP interface atoms (round-robin if more than one). |
| `--pps` | Positive target packets per second in `1..1000000000`. |
| `--duration` | Positive finite seconds. |
| `--packet-size` | Bytes. |
| `--src-ip` | Source IPv4. |
| `--dst-ip` | Destination IPv4. |
| `--sport` | Base source UDP port. |
| `--dport` | Destination UDP port. |
| `--initial-generation-tag` | Initial 16-bit packet-profile tag; valid only in generation-tagged mode. |
| `--next-generation-tag` | Distinct 16-bit packet-profile tag selected after SIGUSR1; valid only in generation-tagged mode. |
| `--help` | Print native sender usage. |

The native sender validates every argument before opening sockets.
Unknown flags, missing values, malformed integers/floats, invalid IPv4
addresses, empty port lists, misplaced generation-tag flags, and
generation-tagged mode without both distinct tag values fail with exit code `2`.
`--packet-size` is constrained to `64..9000`, packet rate to the range above,
tags to the uint16 payload field (`0..65535`), and `pps * duration` to the
nonempty uint32 sequence domain. No zero-rate burst mode, minimum-frame repair, or rate
fallback survives.

### 14.2 Frame Layout

Each generated packet is an Ethernet + IPv4 + UDP frame followed by a
fixed Kinetum payload header. `--packet-size` counts these supplied frame bytes,
excluding NIC-added FCS, preamble/SFD, and inter-frame gap. The default sweep
ends at 1514 bytes: a 14-byte Ethernet header plus the examples' 1500-byte IP
MTU. Larger explicit sizes require bindings with a sufficient MTU and packet
storage capacity. The constants are:

| Constant | Value | Notes |
|----------|-------|-------|
| `MAGIC` | `KINETUM` | 7 bytes. |
| `MAGIC_LEN` | 7 | Length of the magic prefix. |
| `HEADER_SIZE` | 21 | `MAGIC(7) + SEQ(4) + TAG(2) + TIMESTAMP(8)`. |
| `ETH_HDR_LEN` | 14 | Standard. |
| `IP_HDR_LEN` | 20 | No IP options. |
| `UDP_HDR_LEN` | 8 | Standard. |
| `MIN_PKT_SIZE` | 63 | `ETH + IP + UDP + HEADER`; CLI admission is the stricter 64-byte Ethernet minimum. |

Payload layout, byte-by-byte from the start of UDP payload:

- bytes 0..6: `MAGIC` (`K I N E T U M`).
- bytes 7..10: big-endian uint32 process-wide sequence number, monotonically
  increasing from 0 across successful sends. With `N` ordered ingress ports,
  packet `q` belongs to input `q % N`; a failed send advances neither identity
  nor port. The analyzer receives the same `N` explicitly.
- bytes 11..12: big-endian uint16 generation tag.
- bytes 13..20: big-endian double TX timestamp (seconds from
  `std::chrono::system_clock`).
- bytes 21..: `0x58` (`X`) padding to reach `--packet-size`.

The analyzer reads these fields in lockstep to compute loss, latency, and
per-tag counts. A frame must first satisfy the complete Ethernet/IPv4/UDP
length and profile contract; any failure increments `invalid` and excludes the
frame from valid counters.

### 14.3 Modes

- **`standard`.** Emit packets with `tag = 0`. Used by the standard
  test. The native sender is duration-based; for count-based standard
  tests the Python wrapper converts `count / pps` into a duration
  before launching the binary. Reports `tx_count`, `error_count`, and
  the total elapsed. A steady-clock deadline governs emission and supplies the
  elapsed interval used for TX rate. Wall timestamps provide provenance and
  sender/analyzer latency correlation. Only an exact full-
  frame packet-socket send advances sequence and TX count; an impossible
  positive short send is fatal rather than partial success. Multi-port
  rotation uses a predicted wrap branch, not a packet-rate integer divide.
- **`generation-tagged`.** Start with `--initial-generation-tag`, observe one
  `SIGUSR1` request in the sender loop, and then use the immutable
  `--next-generation-tag` for every later packet. Both values are validated
  before signal setup or socket creation. The handler writes only one
  `volatile sig_atomic_t` flag; it does not perform I/O, allocation, logging,
  or clock work. Per-tag counts retain the exact emitted distribution.
- **`timed`.** Same fixed-tag duration loop as `standard`, used by the
  commit-confirmed and rollback tests to make the continuous-traffic
  window explicit in the orchestrator.

### 14.4 Output

The sender prints a single JSON object to stdout on completion. Its field
layout is shown below using type placeholders:

```text
{
  "tx_count": <uint64>,
  "error_count": <uint64>,
  "start_time": <double, system-clock seconds>,
  "end_time": <double>,
  "duration_s": <double, elapsed steady-clock seconds>,
  "actual_pps": <double>,
  "generation_tag_counts": { "<tag>": <count>, ... }
}
```

Anything else printed by the binary goes to stderr and is forwarded to
the runner's log stream. A non-zero exit code, empty stdout, or
invalid JSON is a hard `RuntimeError` in the wrapping
`NativeSender._run`. The wrapper independently checks executable, interface,
packet, address, port, rate, duration, and sequence-domain facts before it
launches the child. The native image emits its complete lifecycle record
before opening a packet socket and stops before traffic if that record cannot
be delivered. Final JSON and any rate warning are composed completely and
published through the shared process-output authority; partial or failed
stdout/stderr delivery returns exit code `1`.

### 14.5 One-Way Generation-Tag Signal

The Python wrapper validates one distinct initial/next pair before creating the
generation task. It blocks `SIGUSR1` on the spawning thread, starts the native
sender with both immutable values, and restores the parent's exact prior mask
after either successful or failed spawn. The child verifies that it inherited
the blocked signal, installs its `sigaction` handler, and only then unblocks
`SIGUSR1`, all before opening packet sockets. A signal delivered during child
startup therefore remains pending instead of taking the default action.

`start_generation_overlap(next_tag)` requires the exact bound tag and one live
owned child, then sends `SIGUSR1` exactly once. Duplicate edges reject before a
second signal. The handler sets one `volatile sig_atomic_t` flag; the tight loop
observes that flag and selects the already validated next tag. There is no
cross-language atomic object, mapped control file, mutable tag payload, or
mid-run retargeting interface.

Signal delivery and process scheduling do not have a synthetic one-packet-time
bound. The captured packet sequence and packet timestamps are the observation
of when the next tag actually became visible; documentation does not infer that
delay from configured PPS.

## 15. tcpdump Capture and kinetum_tap_analyzer

One `NativeTapTrafficDriver` owns tcpdump capture. The runner has no second
capture process or private pcap parser.

### 15.1 tcpdump Invocation

The native TAP traffic driver wraps tcpdump with:

```text
tcpdump -i <egress-tap> -w <pcap-file> --immediate-mode -B 131072 -s <frame-bound> <bpf-filter>
```

- `-B 131072` requests a 128 MiB kernel capture buffer. It reduces capture
  pressure; observed kernel drops still invalidate evidence.
- `--immediate-mode` delivers packets without waiting for a capture block to
  fill or time out. It does not replace the completion checks below.
- `<frame-bound>` covers both `--packet-size` and the largest selected sweep
  size. It keeps every configured frame in full while bounding Linux's fixed
  capture slots; an oversized or truncated frame fails native analysis.
- The BPF filter for forwarding tests is
  `udp dst port <base_dport>` (default `9999`). The runner picks the
  filter so that NAT-rewritten source ports do not exclude packets.

### 15.2 Capture Lifecycle

1. Start tcpdump as a child process with stdout to `/dev/null` and
   stderr to a streaming task.
2. Race tcpdump's own listening line against child exit and output-task
   failure under one five-second bound; elapsed sleep is not readiness
   evidence.
3. The sender runs.
4. Allow the scenario's bounded post-send drain (1-2 s) for in-flight packets.
   Elapsed time alone does not prove that capture is complete.
5. SIGTERM tcpdump. Wait up to 5 s. SIGKILL on timeout. A nonzero exit or an
   output task that cannot drain after process exit fails the capture. After
   retirement, retain the exit code, parsed counters, and any completion error
   in `<capture-stem>.capture.json`, including on failure.
6. Require valid captured, received-by-filter, and kernel-drop counts. Captured
   must equal received-by-filter, and any reported kernel or interface drop
   fails independently of packet-loss tolerance. Missing, malformed, or
   regressing counts fail; zero kernel drops alone cannot prove completion.
7. Consume that exact completed capture through one native-analyzer pass.
   Its `total_rx` must equal tcpdump's captured count before packet-loss,
   ordering, tag, or latency evidence can be accepted. The driver cannot analyze
   a running, failed, unrelated, or already-consumed capture.

Readiness, retirement, and post-send drain bounds are not CLI tuning.

### 15.3 kinetum_tap_analyzer

`validation/native/kinetum_tap_analyzer.cpp` is the native pcap analyzer. The
Python `PacketAnalyzer` in `traffic/tap/analyzer.py` is a thin
`subprocess.run` wrapper.

CLI:

| Flag | Notes |
|------|-------|
| `--pcap` | Required absolute exact regular-file path. |
| `--expected` | Required exact successful-send count in the uint32 sequence domain. |
| `--stream-count` | Required ordered ingress population, 1 through 64, matching the sender's `--ports`. |
| `--no-latency` | Skip latency computation. |
| `--help` | Print native analyzer usage. |

Behaviour:

- Require an exact pcap 2.4 Ethernet header whose global snap length can hold
  the 63-byte validation envelope. Each record's captured length must not
  exceed that advertised value, and both captured and original lengths are
  independently capped at 65,535 bytes. Record lengths must be coherent, the
  final header and payload complete, and timestamps in the microsecond domain.
- Walk every captured frame. For each, check the frame is at least
  `ETH_HDR_LEN + IP_HDR_LEN + UDP_HDR_LEN + HEADER_SIZE` bytes long.
- Require an unfragmented Ethernet/IPv4/IHL-5/UDP frame whose captured,
  original, IP-total, and UDP lengths agree exactly, then verify the magic. A
  nonmatching packet increments `invalid` and is skipped.
- Read the sequence, tag, and TX timestamp; a sequence outside the supplied
  expected population is invalid.
- Count unique valid IDs in `valid` and repeated IDs in `duplicates`.
  `total_rx = valid + invalid + duplicates`.
- Recover each packet's input from `sequence % stream_count`. A unique arrival
  below that input's highest received ID is out of order. Other inputs do not
  advance its ordering reference.
- After capture, compute `missing_count = expected - valid` and `max_gap`, the
  longest actually absent ID interval, including missing prefixes and suffixes.
  A gap filled by a later arrival is not loss.
- Unless the standalone `--no-latency` diagnostic mode is selected, require
  one finite positive TX timestamp and one finite positive bounded latency for
  every unique valid frame, then compute
  `latency_us = (capture_time - tx_time) * 1e6`. Track avg, min, max, p50, and
  p99. Percentiles use nearest rank: the sorted sample at one-based position
  `ceil(p * n / 100)`. Duplicate packets contribute no latency sample.
  The validation harness always uses this measured native mode.
- Track unique per-tag counts, first/last tags, and adjacent tag changes per
  input. Root counts sum those rows; root `transition_seq` is the lowest observed
  input-change ID, or `-1` when absent. Empty inputs remain explicit rows.
- Compute nonnegative `loss_pct` from the supplied expected count; excess
  observations remain duplicate/error evidence rather than negative loss.
  With no expected packets, the percentage is undefined and is JSON null.
- Emit a single JSON object to stdout. Malformed CLI arguments return
  exit code `2`; corrupted or truncated pcap structure returns exit
  code `1`. The complete locale-independent JSON object is rendered before its
  first output byte, and incomplete delivery also returns `1`.

The wrapper uses `subprocess.run` with a 300 s timeout after capture stops.
This is the sole synchronous post-run step. Success requires empty stderr and
strict UTF-8 stdout before JSON validation.

### 15.4 Analyzer Output

The analyzer emits one JSON object with this field layout (type placeholders):

```text
{
  "total_rx": <int>,
  "valid": <int>,
  "invalid": <int>,
  "duplicates": <int>,
  "out_of_order": <int>,
  "missing_count": <int>,
  "max_gap": <int>,
  "loss_pct": <double or null>,
  "transition_seq": <int>,
  "tag_transition_count": <int>,
  "tag_counts": { "<tag>": <count>, ... },
  "streams": [{
    "stream_index": <int>,
    "expected_count": <int>,
    "valid": <int>,
    "duplicates": <int>,
    "out_of_order": <int>,
    "missing_count": <int>,
    "transition_seq": <int>,
    "tag_transition_count": <int>,
    "first_tag": <int or null>,
    "last_tag": <int or null>,
    "tag_counts": { "<tag>": <count>, ... }
  }, ...],
  "latency": {
    "count": <int>,
    "avg": <double>,
    "min": <double>,
    "max": <double>,
    "p50": <double>,
    "p99": <double>
  }
}
```

The `latency` object is null when there are no measured latency samples,
including standalone `--no-latency` diagnostics. Its values otherwise use
microseconds. The Python `AnalysisResult` accepts one
validated native-analyzer latency publication in `_latency_stats_cache` and
returns copies of that cache. Without such a publication, `latency_stats()`
returns unavailable; it neither recomputes nor manufactures zeros.
The wrapper requires all declared input rows and reconciles their totals with
the root. Counter-only TRex results have no input-order or tag-change measurement.

---

## 16. Per-Run Files

A single `python3 -m kinetum_validation` invocation writes everything under
one newly created `--output-dir` (default `/tmp/kinetum_validation`). A fixed
crash-released `flock` at `/run/kinetum_validation.lock` excludes another
physical run. Existing output is never deleted or reused. The exact set
of files depends on the test type; the table below covers every
possible artifact.

| File | When written | Source |
|------|--------------|--------|
| `runtime_bundle/` | every successful setup, including dry-run | Complete self-verified output from the installed `kinetum_pack`; existing output rejects instead of being overwritten. |
| `run_metadata.json` | after dry-run bundle production or successful live traffic setup | Exact installed roots, bundle/plan paths, selected bindings/profile, resolved ports, installed build-feature evidence, and nullable observed TRex identity including per-port counter capabilities. A setup failure before live publication may omit it. |
| `photon.log` | non-dry-run startup | Combined Photon ownership-tree stream, including child output. |
| `logs/` | non-dry-run startup | Platform-owned Photon/CP/DP files, role locks, and bounded rotations. See [Logging](LOGGING.md). |
| `cp_store/` | non-dry-run startup | Fresh durable CP authority retained as run evidence after shutdown. |
| `capture_<size>.pcap` or `capture_<size>.trex_stats.json` | per `standard` size | Native-TAP pcap or exact TRex counter sidecar. |
| `minimum_frame.json` | `minimum-frame` finalization | Frame preflight, forwarding measurements and host checks, or the observations gathered before failure. |
| `epoch_capture.pcap` or `epoch_capture.trex_stats.json` | `epoch` test | Native-TAP pcap or generation/PGID TRex sidecar. |
| `epoch_load.json` | epoch finalization after initial runtime identity is admitted, including failed qualification | Bounded old/target source observations, barriers, policy, Apply result and failure diagnostic. |
| `commit_confirmed_capture.pcap` or matching TRex sidecar | `commit_confirmed` test | Traffic-window evidence. |
| `rollback_capture.pcap` or matching TRex sidecar | `rollback` test | Traffic-window evidence. |
| `<capture-stem>.capture.json` | each stopped native-TAP capture, including failed completion | tcpdump exit code, reported captured/filter/drop counters, and nullable completion error. Missing counters remain absent. |
| `<capture-stem>.traffic.json` | each capture completion attempt with a completed sender result | Driver identity and sender counts/errors/times survive capture or analysis failure; `analysis` is then `null`. Successful analysis retains counts, gaps, per-input ordering/tags, and nullable latency. TRex input rows and packet-order measurements are `null`. |
| `test_results.json` | setup rejection, dry-run completion, or completed scenario collection | `RunArtifacts.save_test_results`; an exception or unretired cleanup owner can prevent final publication. |
| `guardrails_evaluation.json` | after exact arming, accepted attribution, and baseline restoration are observed | Retained `armed` and `decision` responses plus measured arming duration; see Section 17.1. |
| `nat_exchange.json` | after a canonical NAT exchange returns its verdict, including failure | Sent/captured packet bytes, observed context/snapshot identity when available, and the exchange verdict. |
| `dp_stats.txt` | when final observations reach the artifact writer | Human-readable statistics, or a status-only note if the writer receives an unsuccessful result. Collection failure before writing can leave this file absent. |
| `dp_stats.json` | successful final telemetry collection and serialization | Validated final observations with unavailable values represented as null. Collection failure produces no JSON. |
| `transition_metrics.jsonl` | per measured transition step | One exact newline-terminated JSON record per scenario-owned transition; appended. Successful scenarios require the exact type multiset below. |
| `transition_summary.json` | after successful stats save, when transition records exist | Overall metric distributions and the per-type subsets defined in Section 17.4. |

No stale-cleanup target or recursive delete exists. Direct runs own exactly the
requested fresh root. Failed final descriptor admission removes only the exact
empty directory that the same attempt created; a failure after ownership is
established preserves its partial evidence. The benchmark owner creates `run_NNN/` children through
its retained root descriptor and keeps the same global lock through all runs,
manifest completion, aggregation, and initial CSV publication.

## 17. Artifact Schemas

Artifact readers must follow these field contracts.

Each returned scenario verdict has one `[RESULT - <name>]` console banner,
including failures. Verified confirmation and rollback steps remain recorded
when a later traffic measurement fails; they do not make the overall test pass.

`run_metadata.json` is validated before its first byte is written. It binds the
internal deployment/profile spellings, resolved driver, exact runtime and
validation roots (they must be disjoint in both containment directions),
bundle/plan relation, installed release metadata, resolved
port identities, nullable profile-owned latency source, and complete traffic
endpoint (including the exact remote Python path). Duplicate JSON keys,
unknown/missing fields, indirect paths,
foreign capabilities, conflicting port identities, and scalar coercion reject.
Recorded TRex IDs and explicit overrides define that run's port mapping;
the observed capability membership must agree with the effective IDs.
After live setup reads the worker bindings, `run_metadata.json` records
their runtime generation, worker count and ordered rows under `worker_topology`.
Dry runs omit this field.

Release metadata comes from the successful held `kinetum-info --check --json`
response admitted in [Section 6](#6-test-lifecycle). Its `build_features` must
contain exactly the two MLIR booleans, and `platform_capabilities` must match
the sorted descriptive set. Capabilities never select runtime admission or
relax evidence. The reader requires successful command completion and strict
UTF-8 JSON before consuming the response.

### 17.1 test_results.json

Written by `RunArtifacts.save_test_results` for a completed suite result.
An interrupted or failed cleanup can leave only partial run evidence. Top-level fields:

| Field | Type | Notes |
|-------|------|-------|
| `timestamp` | string (canonical ISO 8601 UTC) | `datetime.now(timezone.utc).isoformat()`. |
| `deployment` | string | `passthrough`, `parser_qos` or `fan_in_edge_gateway`. |
| `test_type` | string | `standard`, `minimum_frame`, `epoch`, `commit_confirmed`, `rollback`, `guardrails`, `full`. |
| `backend` | string | Physical validation profile (`dpdk_tap` or `dpdk_pci`), not runtime provider authority. |
| `traffic_driver` | string | Selected traffic mechanism. |
| `timestamp_source` | string | Evidence timestamp authority supplied by the selected profile. |
| `rate_control_source` | string | Evidence rate-control authority supplied by the selected profile. |
| `latency_source` | string or null | `kernel_af_packet_pcap` for measured local TAP latency; null when the selected profile has no latency mechanism. |
| `total_duration_s` | float | Rounded to 2 decimals. |
| `setup_failed` | bool | `true` if setup raised before any test ran. |
| `dry_run` | bool | `true` when bundle construction/verification completed without process startup. |
| `all_passed` | bool | Aggregate verdict; a dry-run passes when setup completed even though it executes zero packet tests. |
| `total_tests` | int | Scenario results plus the final-statistics check when required. |
| `passed_tests` | int | |
| `failed_tests` | int | |
| `stats_validation` | object | Required topology and built-in QoS accounting evidence, its verdict, and a bounded message. |
| `packet_tests` | array | One entry per packet size that ran. |
| `nat_exchange` | object or null | Canonical standard/full NAT verdict, mapping/return/context counts, duration, and message. |
| `epoch_test` | object or null | Present if epoch test ran. |
| `commit_confirmed_test` | object or null | Present if commit-confirmed test ran. |
| `rollback_test` | object or null | Present if rollback test ran. |
| `guardrails_test` | object or null | Present if guardrails test ran. |

The examples below illustrate native-TAP result fields; their numbers are not
benchmark measurements. For TRex,
`latency_source` and every `avg_latency_us` value are JSON null. A successful
native-TAP row requires a positive measured average; a numeric TRex value is a
contract violation. Missing latency never becomes zero.

A failed scenario keeps unobserved measurements as null; an observed zero
remains numeric zero. A successful scenario requires all measurements used by
its verdict. Loss percentage and the epoch `zero_loss` fact are null when no
packets were sent, because there is no positive population to compare.

A `packet_tests[]` entry:

```json
{
  "packet_size": 64,
  "passed": true,
  "tx_count": 1000,
  "rx_count": 1000,
  "loss_pct": 0.00,
  "avg_latency_us": 134.21,
  "throughput_pps": 999.83,
  "duration_s": 1.02,
  "message": "Loss: 0.00%"
}
```

The `epoch_test` block, illustrating a 30-second native-TAP window:

```json
{
  "passed": true,
  "duration_s": 32.40,
  "total_sent": 30000,
  "total_received": 30000,
  "initial_generation_sent": 5000,
  "next_generation_sent": 25000,
  "initial_generation_received": 5000,
  "next_generation_received": 25000,
  "generation_tag_transition_seq": 5000,
  "loss_pct": 0.00,
  "avg_latency_us": 142.5,
  "zero_loss": true,
  "transitions_observed": 1,
  "boundary_count": 2,
  "completed_boundaries": 2,
  "protocol_faults_observed": 0,
  "backpressure_events": 23,
  "execution_transition_validated": true,
  "boundary_ordering_validated": true,
  "load_qualified": true,
  "message": "..."
}
```

The `commit_confirmed_test` block:

```json
{
  "passed": true,
  "duration_s": 31.10,
  "confirm_success": true,
  "confirm_snapshot_id": "snap-...",
  "confirm_time_remaining_ms": 4473,
  "confirmed_survived_deadline": true,
  "confirmed_survival_elapsed_ms": 5520,
  "timeout_rollback_occurred": true,
  "timeout_rollback_snapshot_id": "snap-...",
  "tx_count": 30000,
  "rx_count": 30000,
  "loss_pct": 0.0,
  "avg_latency_us": 141.2,
  "message": "COMMIT-CONFIRMED VALIDATED: ..."
}
```

The `rollback_test` block:

```json
{
  "passed": true,
  "duration_s": 21.55,
  "full_rollback_success": true,
  "full_rollback_snapshot_id": "snap-...",
  "selective_rollback_success": true,
  "selective_rollback_modules": ["kinetum.acl"],
  "selective_rollback_snapshot_id": "selective_<sha256(domain,key)>",
  "tx_count": 20000,
  "rx_count": 20000,
  "loss_pct": 0.0,
  "avg_latency_us": 140.8,
  "message": "..."
}
```

The `guardrails_test` block carries exact baseline, candidate, and rollback
snapshot IDs; candidate and later rollback epochs; policy-configuration truth;
protocol-fault delta; duration; and verdict message. A successful row requires
the rollback ID to equal the baseline, a strictly later rollback epoch, and
zero protocol faults.

`guardrails_evaluation.json` retains the actual `armed` and `decision`
GetGuardrails responses plus `arming_elapsed_s`. It makes the source-sample
floor and authored arming bound reviewable without treating polling frequency
as measurement frequency.

### 17.2 dp_stats.json

Written after the [final-observation checks](#61-final-statistics) succeed,
before the optional NAT exchange and runtime shutdown.
The harness requests stage, module metric/health, worker, region, boundary,
stream, storage, port, steering, module-context and worker binding rows in one
call and records the validated result. Both final projections retain the mandatory
worker-counter rows. Required topology checks are reported separately in `stats_validation`;
the presence of `dp_stats.json` alone does not establish their verdict.

The artifact is a dataclass projection of the validated protobuf JSON, not a
second wire schema. Optional wire values become JSON `null` when absent so
availability remains explicit. It never infers protocol settlement from
counter equality.

A transition phase that consumes active snapshot identity requires that one
response to be successful and to carry a nonempty snapshot ID plus nonzero
epoch. Selective and full rollback additionally require the observed active ID
to equal the operation result or requested target. Failed/default observations
cannot authorize a validation verdict.

Top-level fields:

| Field | Type | Notes |
|-------|------|-------|
| `success` | bool | Always true; file existence itself follows successful exact collection. |
| `error` | string | Empty on the only writable success path. |
| `rx_packets` | uint64 | DP total RX from the data path. |
| `tx_packets` | uint64 | Packets accepted by the TX provider. Wire delivery is measured at the receiving port. |
| `dropped_packets` | uint64 | Packets retired as drops, counted once. |
| `rx_bytes`, `tx_bytes`, `fanout_overflow` | uint64 | Exact engine byte totals and refused fan-out branches. |
| `runtime_generation`, `status_publication_generation` | uint64 | Exact counter/status namespace. |
| `collection_monotonic_ns`, `latest_bank_publication_monotonic_ns` | uint64 | Cold collection and newest included bank times. |
| `active_epoch`, `minimum_retained_epoch`, `last_activated_epoch` | uint64 | Coherent runtime epoch truth. |
| `active_workers`, `expected_workers`, `skipped_publications` | integer | Worker readiness and visible telemetry skips. |
| `active_revision` | int | Revision id of the active snapshot. |
| `active_snapshot_id` | string | |
| `transition_*`, high watermarks, participant counts | scalar | Complete coordinator identity and membership projection. |
| `active_transaction`, `latest_terminal`, `certificate`, `grace` | object or null | Presence-qualified transition evidence. |
| `transition_success_blocked`, `protocol_fault_counts`, `first_protocol_fault` | mixed | Sticky safety latch, complete typed counters, and immutable first fault. |
| `stage_stats` | array | One entry per pipeline stage. |
| `module_counter_stats`, `module_histogram_stats`, `module_epoch_mismatch_stats`, `module_health_stats` | array | Complete selected module observations. |
| `worker_epoch_stats`, `region_epoch_stats`, `boundary_epoch_stats` | array | Exact ownership, cold aggregation, and protocol evidence. |
| `worker_counters` | array | Mandatory observations with `worker_index`, `observation_epoch`, `publication_generation`, `published_monotonic_ns`, and cumulative counters. |
| `stream_stats` | array | One entry per compiled executable I/O stream with `published_monotonic_ns`, transferred `packets`/`bytes`, and `rejected_packets`. |
| `storage_domain_stats` | array | Compiled capacity plus typed optional occupancy. |
| `port_stats` | array | Exact logical/driver identity plus typed optional native counter tuple. |
| `traffic_steering_stats` | array | One entry per compiled traffic-steering profile. |
| `module_context_domains` | array | Exact module ID and ordered context IDs for each compiled population. |
| `packet_bindings` | object when selected | One row per worker in index order. Its inputs name each RX stream and representation. Local inputs also name their TX stream and original storage domain. |

The following excerpts show selected row fields.

Stage entry:

```json
{
  "stage_id": "parse",
  "in_packets": 1000,
  "out_packets": 1000,
  "dropped_packets": 0,
  "in_bytes": 64000,
  "out_bytes": 64000
}
```

Compiled-topology entries are collected using the stream, storage-domain,
port, and combined topology flags. They
record the exact materialized plan identities used by the run. Stream rows use
`io_stream_id`, compact `worker_index`, and exact `driver_queue_id`; storage
rows use `storage_domain_id` and preserve optional NUMA presence; port rows use
`io_driver_instance_id` plus `driver_port_id`. No native lcore, physical port
number, pool scope, or provider-local stream index crosses the generic
artifact.

Port and storage-domain rows carry `observation_state`. Exact/approximate states carry
the complete optional value tuple and observation time; `UNSUPPORTED` and
`READ_FAILED` serialize those values as `null`. Missing native telemetry never
looks like clean zero activity.

Boundary epoch entry:

```json
{
  "boundary_id": "boundary.acl0@lane_0.nat@lane_0",
  "boundary_index": 0,
  "transition_generation": 11,
  "from_epoch": 7,
  "to_epoch": 8,
  "cut_sequence": 1000,
  "data_enqueued_sequence": 1000,
  "data_dequeued_sequence": 1000,
  "sender_phase": "BOUNDARY_SENDER_PHASE_OPEN",
  "receiver_phase": "BOUNDARY_RECEIVER_PHASE_OPEN",
  "cut_delivery_duration_ns": 1200,
  "cut_drain_duration_ns": 42000,
  "ack_gate_duration_ns": 142000
}
```

Region entry:

```json
{
  "region_id": 0,
  "worker_count": 1,
  "minimum_active_epoch": 8,
  "maximum_active_epoch": 8,
  "minimum_source_epoch": 8,
  "maximum_source_epoch": 8,
  "active_unretired": 0,
  "future_unretired": 0,
  "activated_participants": 1,
  "fanout_overflow": 0
}
```

### 17.3 transition_metrics.jsonl

One JSON record per exactly validated transition, appended to the file.
Records are written by `RunArtifacts.write_transition_metrics`; an incomplete transition
produces no record. This is the primary structured artifact consumed by the
benchmark aggregator.

Post-transition records consume one exact stats response. Every measured
transition requires a positive same-runtime `rx_packets_delta`, proving that
the dataplane admitted traffic during its evidence interval. They make no
marker-derived settlement claim; exact sequence-CUT convergence, terminal
outcome, and fault deltas come from the final telemetry contract.
`counter_observations` records the actual before/after snapshot identities,
collection provenance, worker population, and worker measurement endpoints.
Counter deltas describe that recorded interval, which may include an earlier
apply when automatic rollback wins the observation race. Boundary timings
remain bound to the exact named terminal transition.
For an epoch run, the counter window begins before source admission and ends
at the COMPLETE observation. It includes initial traffic and old-load
qualification. That record survives a subsequent target-load or traffic
failure; it does not by itself establish a passing workload.
The final traffic-tail observation passes the same counter and membership
checks without appending another transition record.
Summary and benchmark readers require identical fault, boundary, region, and
stage membership across every record, including stable boundary ID/index
pairs. All three row families are nonempty for an admitted transition scenario.
Missing fault codes and missing numeric fields reject; neither reader supplies
zero or an implicit default.

A successful run must contain exactly this transition-type multiset:

| Test type | Required records |
|-----------|------------------|
| `standard` | none |
| `epoch` | `epoch` |
| `commit_confirmed` | `commit_confirmed`, `commit_confirmed_timeout_rollback` |
| `rollback` | `rollback_apply_v1`, `rollback_apply_v2`, `rollback_selective`, `rollback_full` |
| `guardrails` | `guardrails_rollback` |
| `full` | all eight records above |

`test_results.json`, the terminal benchmark manifest, the merger, and raw
exporter each recheck that relation. A missing, extra, duplicate, malformed, or
wrong-run record invalidates the success artifact.

Per record:

| Field | Type | Notes |
|-------|------|-------|
| `transition_type` | string | `epoch`, `commit_confirmed`, `commit_confirmed_timeout_rollback`, `rollback_apply_v1`, `rollback_apply_v2`, `rollback_selective`, `rollback_full`, or `guardrails_rollback`. |
| `runtime_generation` | uint64 | Must match both snapshots. |
| `transition_generation` | uint64 | Exact terminal mutation sequence shared by every boundary row. |
| `from_epoch`, `to_epoch` | uint64 | Exact transition endpoints. |
| `transition_state`, `transition_success_blocked` | typed/string + bool | Terminal coordinator and safety-latch truth. |
| `counter_observations` | object | Expected worker count and exact before/after source endpoints. |
| `rx_packets_delta` | positive uint64 | DP ingress observed across the measured transition interval. |
| `tx_packets_delta` | uint64 | |
| `dropped_packets_delta` | uint64 | Exactly-once terminal retirement delta. |
| `protocol_fault_deltas` | object | Complete code-to-same-generation delta map. |
| `boundary_epoch_stats` | array | Per-boundary identity, sequence, timing, and backpressure deltas. |
| `region_epoch_stats` | array | Per-region epoch/credit truth and fan-out delta. |
| `stage_stats` | array | Per-stage deltas (see below). |

Boundary delta:

```json
{
  "boundary_id": "boundary.acl0@lane_0.nat@lane_0",
  "boundary_index": 0,
  "transition_generation": 11,
  "from_epoch": 7,
  "to_epoch": 8,
  "cut_sequence": 1000,
  "sender_phase": "BOUNDARY_SENDER_PHASE_OPEN",
  "receiver_phase": "BOUNDARY_RECEIVER_PHASE_OPEN",
  "data_enqueued_sequence_delta": 1000,
  "data_dequeued_sequence_delta": 1000,
  "data_backpressure_events_delta": 23,
  "cut_delivery_duration_ns": 1200,
  "cut_drain_duration_ns": 42000,
  "ack_gate_duration_ns": 142000
}
```

Region delta:

```json
{
  "region_id": 0,
  "minimum_active_epoch": 8,
  "maximum_active_epoch": 8,
  "minimum_source_epoch": 8,
  "maximum_source_epoch": 8,
  "active_unretired": 0,
  "future_unretired": 0,
  "activated_participants": 1,
  "worker_count": 1,
  "fanout_overflow_delta": 0
}
```

Stage delta:

```json
{
  "stage_id": "parse",
  "in_packets_delta": 1000,
  "out_packets_delta": 1000,
  "dropped_packets_delta": 0
}
```

### 17.4 transition_summary.json

`RunArtifacts.write_transition_summary` reads validated transition records after
the final statistics are written. It checks stable fault, boundary, region,
and stage membership, then emits this derived summary when records exist:

| Field | Content |
|-------|---------|
| `transition_count` | Number of validated records. |
| `boundary_cut_delivery_ns`, `boundary_cut_drain_ns`, `boundary_ack_gate_ns` | Timing distributions keyed by boundary ID. |
| `boundary_backpressure_events` | Backpressure-delta distributions keyed by boundary ID. |
| `region_fanout_overflow` | Overflow-delta distributions keyed by decimal region ID. |
| `stage_drops` | Drop-delta distributions keyed by stage ID. |
| `per_type` | Each transition type's record `count`, `boundary_ack_gate_ns`, and `region_fanout_overflow` distributions. |

Each distribution contains `{min, p50, p95, max, count}`; percentiles use
nearest rank. The benchmark aggregator reads the raw JSONL and computes its own
distributions across runs. This file is a run-local summary, not a replacement
for the original transition records.

### 17.5 epoch_load.json

The epoch scenario retains its qualification evidence independently of final
packet conservation. A failed run can therefore have qualified load, or a
completed Apply with an unqualified target phase. A successful epoch result
requires `load_qualified` and this artifact's matching successful verdict.

| Field | Content |
|-------|---------|
| `run_root` | Exact absolute run directory; readers reject a proof copied from another run. |
| `old`, `new` | Phase evidence, or null if that phase was never constructed. |
| `apply` | The collected Apply result, including a late result after the traffic deadline, or null if unavailable. |
| `execution` | The observed completion, worker activations, boundary owners, certificate and reader grace. Present after completion. |
| `rss` | On two-lane `parser-qos`, the measured flow map, commissioning counts, sampled frames and DUT counter endpoints gathered during the run. |
| `ordinary` | On the six-lane gateway, flows per WAN and drained DATA sequences before and after traffic. |
| `occupied` | On the six-lane gateway, session setup, captured translations, measured paths, scored counters, CUT sequences and sampled frames. |
| `load_qualified` | Both phases completed the required streak under the exact advancing Apply identity. |
| `failure` | Empty on scenario success; otherwise its diagnostic, including retirement failure. |

Each phase contains its runtime/configuration identity, port and stream targets, policy
bounds, barrier read, up to four qualifying endpoints and their rates, latest
observation, and last rejected interval. Endpoints retain the worker and stream
fields used in the calculation. Common coverage and counter resolution establish
completeness before rate classification, as defined in [Section 10](#10-epoch).
The last old and first target observations bracket the configuration change;
their cross-epoch delta contributes to neither phase's rate verdict. The file
is bounded by the shared JSON size limit and contains no polling history.
Writers and readers recompute the interval verdicts from those endpoints.
For RSS runs they also match each tag's sent and received counts to the
tester record. Benchmark aggregation and export check the offer and ingress
population against the manifest.

---

## 18. kinetum_benchmark

The benchmark harness runs the physical-I/O validation suite N times under
matched conditions, writes per-run artifacts under `run_NNN/`, aggregates the
results, and emits CSVs, markdown tables, and SVG figures. The selected
validation profile may be local TAP or physical DPDK PCI/TRex.

### 18.1 Invocation

The `kinetum_benchmark` module is installed by the same private wheel. With the
environment from Section 3, invoke it as
`/var/tmp/kinetum-validation/bin/python3 -I -B -X utf8 -m kinetum_benchmark`.
Use `sudo` for a live `run` and to post-process its root-owned artifacts.
A fresh `run` uses the same exact installed-root admission, bundle construction,
Photon startup, and selected scenario choreography as the validation runner.
The source-only `validation/run_benchmark.sh` wrapper uses the same protected
Bash and project Python environment described in Section 5.2. The module's
root parser and every subcommand parser likewise reject
abbreviated long options.
Aggregation, export, and reporting remain usable on existing artifacts without
starting the runtime. Every live validation scenario can be repeated; compare
only runs with matching runtime, profile, host, and instrument identities.

Subcommands:

| Subcommand | Notes |
|------------|-------|
| `run` | Execute N benchmark runs. Auto-aggregates and auto-exports CSV at the end. |
| `aggregate` | Validate the terminal manifest and exact per-run membership, then create the merged ledger and summary once. |
| `export-csv` | Validate the complete aggregate and create CSVs once. |
| `report` | Require the immutable aggregate's inclusion policy, then create raw CSVs, markdown tables, and SVG figures under one fresh `<input-dir>/artifacts/`. |

### 18.2 run

Benchmark-specific options:

| Flag | Default | Notes |
|------|---------|-------|
| `--runs`, `-n` | `30` | Number of iterations in `1..999`. |
| `--variant` | `default` | Required printable UTF-8 manifest label, at most 128 bytes. |
| `--inclusion-policy` | `passed-only` | `passed-only` or `all-runs`. Drives which runs are included in the aggregated distributions. |
| `--no-all-sizes` | off | Standard benchmarks sweep all sizes by default. Pass this flag to use only `--packet-size`. Minimum-frame always uses 64 bytes on the wire. |
| `--output-dir` | `/tmp/kinetum_benchmark` | Must be an absent absolute final path. |

These options use the defaults and meanings from
[Section 5.1](#51-python-module-entry):

| Group | Options |
|-------|---------|
| Scenario | `--deployment` (`-d`), `--test-type` (`-t`) |
| Profile | `--backend`, `--stream-topology`, `--storage-profile` |
| Traffic endpoint | `--traffic-host`, `--traffic-ssh-port`, `--traffic-python`, `--traffic-work-dir` |
| TRex | `--trex-server`, `--trex-api-path`, `--trex-port` |
| Packet generation | `--pps`, `--count`, `--packet-size`, `--num-flows` |
| Epoch traffic | `--epoch-traffic`, `--epoch-duration`, `--epoch-pps`, `--epoch-initial-duration`, `--epoch-overlap-ms` |
| Installation | `--runtime-root` (required), `--validation-root` |
| Runtime DEBUG logs and diagnostic detail | `--verbose` (`-v`) |

Standard benchmark traffic is count-based; `run` has no `--duration` option.
It uses the default source/destination IPs and loss threshold from the
validation configuration.

The benchmark admits the complete selected example-file set before acquiring
its run owner. That owner then holds the global lock from fresh batch-root creation through all
descriptor-created `run_NNN/` children, terminal manifest validation,
aggregation, and initial CSV export. Every JSON reader uses duplicate-key and
non-finite rejection plus exact schema validation. Optional artifact absence
means no directory entry; a dangling or direct symlink is contradictory input,
never absence. A failed test verdict permits the next iteration. An execution
or cleanup exception stops the batch; interruption also stops it. The terminal
manifest records attempted runs before the error propagates, unless publication
itself fails. Those partial batches require explicit aggregation after resolving
the failure. The exit code is 0 if every run passed, 1 for failure, and 130 for
SIGINT.

### 18.3 aggregate

`--input-dir` (`-i`) defaults to `/tmp/kinetum_benchmark` for `aggregate`,
`export-csv`, and `report`. `aggregate` and `report` also accept
`--inclusion-policy`, default `passed-only`.

Reads `<input-dir>/run_NNN/transition_metrics.jsonl` and
`<input-dir>/run_NNN/test_results.json` across the exact terminal-manifest
membership. Every available run-metadata record must agree with the manifest's
deployment profile, release, roots, traffic endpoint, and immutable port
identity; a run that passed setup cannot omit it. A manifest success without
exact results or the scenario's exact transition multiset rejects, while a
failed run may contribute only a duplicate-free subset of that same multiset.
Only the merged ledger adds `_run` to identify each record's source directory;
per-run records remain unchanged.
The command creates `merged_transitions.jsonl` and `benchmark_summary.json`;
pre-existing aggregate output rejects rather than being overwritten. The
summary retains the complete scenario identity, including the nullable latency
source, plus the nullable observed TRex identity. Every TRex run selected for
one distribution must report the same identity; different versions, drivers,
counter capabilities, or filtering modes reject rather than being averaged.
The summary records `epoch_traffic` and `epoch_pps`. Unsupported latency
has no distribution. A standalone aggregate must use the terminal
manifest's inclusion policy.

Benchmark percentiles use the same nearest-rank rule as the native analyzer,
over observations from selected runs. Null measurements contribute no sample.
Each distribution retains its own count, so partial failed runs cannot inflate
another metric's population. Latency percentiles summarize the per-run means;
they are not percentiles over all captured packets pooled together.

### 18.4 export-csv

Both export and reporting replay the run evidence, check the full merged
ledger against its source records, and recompute the selected distributions.
A missing or altered observation that changes the verdict or summary stops
publication. Existing CSV output is never overwritten.

### 18.5 report

Requires an existing validated aggregate whose inclusion policy equals the
requested policy, then writes the following into a newly created direct
`<input-dir>/artifacts/` child:

- Raw CSVs from `raw_export.export_raw`.
- Markdown tables from `tables.generate_tables`, including
  `ordered_cut_boundary_proof.md` and full ACK-gate distributions.
- SVG figures from `plotter.generate_figures`; the epoch-latency CDF exists
  only when at least two real latency samples are available, and an ACK-gate
  CDF exists only when at least one boundary has two samples. SVG IDs use one
  fixed salt and volatile creation dates are omitted, so identical admitted
  inputs under the recorded report environment produce identical bytes.
  Per-transition-type ACK figures retain the complete observed range; no
  fixed physical-latency clipping threshold is applied.

Unavailable measurements remain empty CSV cells and appear as `n/a` in tables;
sample counts distinguish traffic, loss, and measured latency populations.

CDFs are empirical steps, with each observation contributing `1 / n` of the
population. Boxplots use nearest-rank p25, p50, and p75; whiskers reach the
outermost observations within 1.5 times the interquartile range, and points
beyond the whiskers remain visible.

The noninteractive Matplotlib backend is a required report dependency and is
preflighted before the artifact child is created. Pip installs Matplotlib as a
declared dependency of the private package; absence is a command failure, never a
successful report without figures.

### 18.6 Inclusion Policy

Two command-line values are supported. They normalize once to the named
underscore-delimited value stored in the immutable manifest and summary:

- **`passed-only`** (artifact value `passed_only`, default). Only runs whose
  `test_results.json` has
  `all_passed == true` contribute to the aggregated distributions.
  This is the right policy when the goal is to characterize the
  platform's normal-operation distribution.
- **`all-runs`** (artifact value `all_runs`). Include valid observations from
  both passing and failing runs. Missing measurements remain absent; they do
  not become zero samples. Use this policy for failure analysis.

The policy is stamped into the aggregated output so downstream
consumers cannot mix policies by accident.

---

## 19. TAP vs DPDK PCI

The local TAP profile and physical DPDK PCI profile exercise the same runtime
contracts through different traffic and capture mechanisms. The diagram below
highlights what differs on the wire and why physical performance claims cannot
be read directly from TAP runs.

```{uml}
@startuml
skinparam linetype ortho
node "Local TAP validation" as TAP {
    rectangle "neb_rx\nkernel TAP" as T_RX
    component "DPDK TAP PMD" as T_DPDK
    component "kinetum_dp" as T_DP
    component "DPDK TAP PMD" as T_DPDK2
    rectangle "neb_tx\nkernel TAP" as T_TX
    component "AF_PACKET inject" as T_INJ
    component "tcpdump capture" as T_TCP
}
node "Physical DPDK PCI validation" as PHYS {
    component "NIC ingress\nPCI bound" as P_NIC1
    component "kinetum_dp" as P_DP
    component "NIC egress\nPCI bound" as P_NIC2
    component "wire ingress" as P_LINE1
    component "wire egress" as P_LINE2
}

T_RX --> T_DPDK
T_DPDK --> T_DP
T_DP --> T_DPDK2
T_DPDK2 --> T_TX
T_INJ --> T_RX
T_TX --> T_TCP
P_NIC1 --> P_DP
P_DP --> P_NIC2
P_LINE1 --> P_NIC1
P_NIC2 --> P_LINE2
@enduml
```

The key deltas:

| Concern | Local TAP validation | Physical DPDK PCI validation |
|---------|-----|---------------------|
| Ingress | AF_PACKET write into TAP, copy through TAP PMD | NIC RX through the configured provider queues |
| Egress | TAP PMD write into kernel TAP, tcpdump copy | NIC TX through the configured provider queues |
| Capture | tcpdump pcap on kernel TAP | TRex PGID and port-counter sidecar |
| Latency evidence | Measured local sender-to-kernel-capture path; includes scheduling and copies | Unavailable; the TRex workload has no latency stream |
| Throughput ceiling | bounded by AF_PACKET, tcpdump, kernel ring | bounded by NIC line rate and CPU |
| Kernel forwarding | must be explicitly disabled (see Section 8) | not applicable |
| Bindings | Typed TAP attachments in exact `DeploymentBindings` | Typed PCI-BDF attachments in exact `DeploymentBindings`, e.g. `fan_in_edge_gateway_cloudlab_d430_bindings.pbtxt` |
| Provider graph | Explicit DPDK facility, driver, storage, execution, queue-zero stream, and stage bindings | The same roles, with exact PCI ports and optionally explicit multi-queue RSS |
| Reproducibility | host-only, no NIC required | requires a NIC under test |

What is **the same**:

- The pipeline source (`*.axiom.pbtxt`).
- The plan compilation chain: Axiom admission followed by Gluon lowering
  inside the installed `kinetum_pack` process.
- The same provider-contract, compiled-topology, materialization, packet-record,
  snapshot, module-hosting, and Ordered-CUT Boundary Protocol authorities.
  Different bindings can change attachments, queues, storage, and worker placement.
- The CP RPC surface and the snapshot file schema.
- The module ABI and the SDK contract.
- The stats schema and the boundary telemetry counters.

Use local TAP results for correctness and local-path characterization; its
latency includes kernel scheduling and copies and is not wire-latency evidence.
Use the physical DPDK PCI/TRex profile on a real-NIC deployment prepared under
Section 3 for PPS and throughput claims. Kinetum makes no physical
TRex packet-latency claim. Such a claim requires a separately owned TRex
latency mechanism and its own physical qualification.

---

## 20. Process Lifecycle

The `AsyncProcessSupervisor` in `process/supervisor.py` manages exactly one
installed Photon process. The harness never starts DP or CP directly. Photon
owns the complete child pair, while the harness owns one readiness predicate,
one combined ownership-tree log, and one shutdown handle.

### 20.1 Start

`start_runtime(bundle_root, debug_logging=...)` follows this pattern:

1. Reject a second ownership tree, an indirect, nonregular or non-executable Photon image,
   a nonexact bundle, or a non-owned output root.
2. Under the run lock, create or verify a private role directory under
   `/run/kinetum_validation/` for each selected default socket.
   Explicit socket overrides require preprovisioned, distinct role directories.
   Create `<output-dir>/cp_store` and `<output-dir>/logs` exactly once with mode
   `0700`; retain them as run evidence.
3. Create `photon.log` before spawning the exact installed Photon image with `--bundle`,
   `--cp-listen`, `--dp-endpoint`, `--config-store-dir`, `--log-dir`, and
   `--log-console`, plus the selected `--log-level`. No plan, module,
   provider, root, key, or child-image override is present. Its stdin is `/dev/null`
   and it starts in a separate session so terminal signals cannot bypass the
   harness's shutdown ordering. Cancellation during spawn waits for process and
   pipe ownership before entering cleanup.
4. Pipe stdout and stderr into one `_stream_output` task. Flush each nonempty
   line to `photon.log` and pass it to the configured callback or stderr, with
   no duplicate in-memory history.
5. Wait at most `PROCESS_READY_TIMEOUT_S` (30 seconds) for both installed child
   roles, CP `STATUS_SERVING` and DP `STATE_PACKET_READY`. Health commands
   have bounded subprocess lifetimes and are retired on cancellation. Child
   exit, malformed successful evidence, output-service failure, or timeout
   is a hard setup failure.

### 20.2 Stop

`stop(name)` and `stop_all()`:

1. If the process is still running, send SIGTERM via
   `process.terminate()`.
2. Keep draining the combined output pipe while waiting up to
   `PROCESS_SHUTDOWN_TIMEOUT_S` (30 s) for the process to
   exit cleanly.
3. On timeout, log a warning and send SIGKILL via `process.kill()`.
4. Await the log task after process exit, then record the final exit code and
   drop the Photon entry. Canceling the pipe reader before shutdown is
   forbidden because a full pipe can deadlock child cleanup.

A Photon process already exited when harness-owned stop begins is a lifecycle
failure even when its exit code is zero. The supervisor still drains output and
releases local ownership before reporting that failure; an independently ended
runtime cannot be relabeled clean teardown.

Ctrl+C cancels the harness task. Its asynchronous subprocesses use separate
sessions: traffic retirement runs before backend cleanup and Photon shutdown.
Clean interruption exits `130`; an actual cleanup failure remains an error and
reports the originating exception type as well as the cleanup failure.

Cleanup is idempotent and never deletes the run's CP store or artifacts.

### 20.3 Bundle and Module Ownership

`_create_runtime_bundle()` creates `<output-dir>/runtime_bundle` exactly once.
For module-bearing deployments, it passes the installed real directory
`<runtime-root>/lib/modules` to `kinetum_pack`. The packer resolves the plan's
exact module set, copies regular link-closed images, writes the canonical
bootstrap snapshot and plan, seals the manifest, and self-verifies the complete
tree. Existing output, symbolic-link input, absent module, extra or missing
closure member, malformed snapshot, or plan mismatch rejects. The harness
creates no module symlink, overlay directory, loose-image lookup, or
warning-and-continue path.

### 20.4 Provider Plan and Native Facility Composition

The canonical plan inside the verified bundle owns runtime wiring. Photon
passes that bundle to DP; the harness selects deployment inputs before planning.

Changing cores, storage, TAP interfaces, or PCI attachments means changing the
owning inventory or deployment bindings and recompiling the plan. The harness
consumes the resulting identities; it never reconstructs an EAL command line.
[Gluon bindings](GLUON.md#7-deployment-binding-resolution) define those inputs,
and [DPDK provider construction](PROVIDERS.md#13-dpdk) defines native setup.

For validation hosts that need 2 MB hugepages, the private kit includes
`<validation-root>/scripts/dpdk_hugepages.sh` as an explicit setup
helper. Run it before plan generation, then keep the selected hardware
inventory and storage/facility requirements aligned with the host state used
for that run. A malformed host count or allocation below the requested count
is failure; neither reaches the helper's success result.

### 20.5 CP Store

`start_runtime` creates a fresh per-run CP store directory under
`<output-dir>/cp_store/` and passes it to Photon. Photon passes the
same path to every CP instance in that supervised generation, including a
pair-scoped restart. This guarantees that each validation invocation begins
without prior durable authority while preserving exact restart admission
inside the run. Production deployments keep their store across supervisor
invocations; validation retains its store so the run's durable identities can
be audited after cleanup.

---

## 21. Failure Modes

Use these failure paths with console output, preserved `photon.log` records,
and platform role files under `logs/` to locate faults.

### 21.1 Setup Failures

| Symptom | Likely cause | Where to look |
|---------|--------------|---------------|
| `runtime root must be absolute` / `validation root must be absolute` | A relative source/development path was supplied. | `process/installation.py`; install and select exact roots. |
| `... must not contain symlink indirection` | An installed root or a consumed `bin/`, `lib/`, or `examples/` path component is a symbolic link. | Exact installed-layout admission rejects before bundle or process effects. |
| `installed runtime binary not found as an executable regular file` | The finalized runtime is missing an exact required image. | `<runtime-root>/bin`; no build-tree or `PATH` fallback exists. |
| `validation helper not found as an executable regular file` | The private kit is incomplete. | `<validation-root>/bin/kinetum_tap_sender` and `kinetum_tap_analyzer`. |
| Runtime and private kit roots are not disjoint | The selected roots are equal or one contains the other. | Install/select validation resources outside the runtime prefix; no runtime-parent inference or relocation fallback exists. |
| Runtime information-image protection, self-check, or version rejection during run admission | The selected runtime is incomplete, indirect, writable by another UID, multiply linked, unsigned, or differs from the kit version. | Install the matching finalized runtime. The held information image must pass `--check --json` before its response can become run metadata; rejection prevents bundle construction and traffic. |
| `Pipeline source not found as a regular file: ...` | The installed pipeline input is missing or indirect. | `_create_runtime_bundle` in `orchestrator.py`. |
| `Hardware inventory not found as a regular file: ...` | The selected installed hardware inventory is missing or indirect. | `_create_runtime_bundle` in `orchestrator.py`. |
| `Deployment bindings not found as a regular file: ...` | The exact installed binding input is missing or indirect. | `_create_runtime_bundle` in `orchestrator.py`. |
| `Bootstrap snapshot not found as a regular file: ...` | The deployment lacks its mandatory initial snapshot. | `_create_runtime_bundle`; no synthesized default exists. |
| `validation output root already exists` | The requested run root is not fresh. | Choose a new exact output path; the harness never removes prior evidence. |
| `kinetum_pack failed` | Axiom, Gluon, module closure, plan/snapshot identity, or completed-manifest admission rejected. | The bounded packer diagnostic included in setup output. |
| `another physical-validation run owns the global lock` | Another live run holds `/run/kinetum_validation.lock`. | Wait for that owner to finish; process death releases the lock. |
| TAP link-state or forwarding-control failure | A provider-created TAP is not up, its flags cannot be read, or kernel forwarding controls cannot be set. | `DPDKTapBackend._verify_interfaces` and `_disable_kernel_forwarding`; the link must be up, and `forwarding` and `accept_local` must read back as zero. |
| `Timeout waiting for interfaces: neb_rx, ...` | The pair reached readiness but the expected TAP surface is absent or mismatched. | `photon.log` for materialization/EAL evidence and `DPDKTapBackend._wait_for_interfaces`. |
| `kinetum_photon failed to reach ready state` | The pair did not complete typed readiness within 30 seconds. | `logs/` and `photon.log`; inspect CP serving and DP packet-ready health at their configured endpoints. |
| Runtime rejects its installation root or signed provider inventory | A loose build-tree image, package indirection, unsigned candidate, wrong owner/mode, or incomplete finalized root was launched. | Use the release prepare/finalize/install ceremony. There is no root, inventory, key, or unsigned override. |

### 21.2 Runtime Failures

| Symptom | Likely cause | Where to look |
|---------|--------------|---------------|
| Standard test: high `loss_pct` on `neb_tx` | Sender/receiver deficit; the percentage alone does not locate it. | Check sender and capture integrity first, then DP port, stage, and module counters. Capture drops invalidate the evidence independently of the loss tolerance. |
| Standard test: `missing_count`, `duplicates`, or `out_of_order` nonzero | Absent IDs, repeated IDs, or reordering within one ingress. | Per-input rows in `<capture-stem>.traffic.json` plus the pcap. |
| Standard test: `invalid` count high | Frames fail the complete Ethernet/IPv4/UDP generation-envelope contract: protocol/fragment/length coherence, magic, bounded sequence/tag, or valid timestamp evidence. ARP, ICMP, truncated packets, and foreign UDP all fail this gate. | Tighten the BPF filter and inspect the egress pcap for non-test or malformed traffic. |
| Native TAP: `latency` is null | No valid timestamped Kinetum frames were accepted, or `--no-latency` was used when invoking the analyzer directly. | Check `valid`, `invalid`, and the pcap timestamps; measured latency requires capture time to follow TX time. |
| Epoch test: `transitions_observed == 0` | The final configuration did not match the completed Apply result. | Final runtime identity and the exact CLI result; traffic tags are separate evidence. |
| Epoch test: load qualification exhausted its window | Rate was outside the band, or source publications, common coverage or counter resolution remained insufficient. | `epoch_load.json`, its last rejected interval and the recorded policy. Apply is withheld until old-load qualification succeeds. |
| Epoch test: `loss_pct > 0.1%` | Observed loss exceeded the epoch tolerance. | Check driver evidence, port errors, stage drops, QoS causes, and boundary deltas; a loss total alone does not identify a protocol fault. |
| Epoch test: incomplete boundary rows or nonzero protocol-fault delta | CUT/ACK identity, drain, timing, or ownership safety did not converge exactly. | Inspect `boundary_epoch_stats`, `protocol_fault_deltas`, and the first-fault record; never infer success from packet loss alone. |
| Commit-confirmed test: `confirm_success == false` | CP rejected snapshot/epoch/revision/key identity or the durable deadline won. | `photon.log` and the exact CLI result. |
| Rollback test: `selective_rollback_success == false` | CP rejected target, module membership, CAS, or transition identity. | `photon.log` and the exact CLI result. |
| Guardrails test did not restore baseline | Valid-time evidence was insufficient, attribution suppressed action, or the durable transition failed. | Policy result, `guardrails_evaluation.json` when present, transition metrics, and `photon.log`. |
| Final statistics failed or `dp_stats.json` is absent | Collection failed, worker publications did not advance, or required accounting contradicted the plan. | `stats_validation.message`, console diagnostics, and the final-observation rules in Section 6.1. |

### 21.3 Cleanup Failures

| Symptom | Likely cause | Where to look |
|---------|--------------|---------------|
| `force killing tcpdump...` | tcpdump did not exit on SIGTERM within 5 s. | Forced capture exit is non-clean and fails the run; inspect the pcap and capture host. |
| `force killing kinetum_photon...` | The Photon-owned pair did not exit within 30 seconds after SIGTERM. | The nonzero forced exit fails cleanup; investigate pair teardown, DP drain, and logger retirement in `logs/` and `photon.log`. |
| Leftover TAP interfaces after a run | DP crashed before un-registering its vdev. | Run `ip link delete <selected-tap-interface>` for each retained interface, or reboot. |
| Existing run root after failure | The run intentionally preserves exact partial evidence. | Inspect it and choose a different root for the next run. |

---

## 22. Capability Boundaries

This section summarizes the exact validation-profile and evidence boundaries.

| Surface | Evidence and limits |
|---------|---------------------|
| Dry run | Bundle construction, verification, and metadata only; no live packet or transition evidence. |
| Standard and transition scenarios | The recipes in Sections 9-13 define each verdict. `full` composes them under the shared lifecycle; a successful run qualifies only its recorded workload and environment. |
| Local TAP | Packet identity, loss, per-input ordering, and local sender-to-capture latency. Native generation is single-flow. |
| Physical PCI/TRex | Port counters and aggregate rates, per-generation flow counters for epoch traffic, and byte-checked captures for minimum frames. The two-lane `parser-qos` and occupied gateway epochs also verify sampled marker sequences. Per-packet latency is unavailable. |
| Unavailable latency | TRex artifacts carry null latency, aggregation omits its distributions, tables show `n/a`, and no latency figure is emitted. |
| RSS and per-queue storage | [Section 8.3](#83-dpdkpcibackend) requires exact topology and final stream/pool/port evidence. This does not establish a throughput ceiling. |
| Runtime wiring and launch | The verified plan owns runtime resources; installed Photon owns DP/CP. [Section 20](#20-process-lifecycle) defines the harness's process ownership. |
| Final DP statistics | One complete validated observation, subject to [freshness and accounting checks](#61-final-statistics). Optional provider values retain their availability state. |

---

## 23. Where to Go Next

| If you need to ... | Read |
|--------------------|------|
| Run a production deployment | [`GETTING_STARTED.md`](GETTING_STARTED.md) |
| Understand the platform vocabulary used in this guide | [`CONCEPTS.md`](CONCEPTS.md) |
| Drive CP from `kinetumctl` directly (apply, confirm, rollback) | [`KINETUMCTL.md`](KINETUMCTL.md) |
| Understand the snapshot, guardrails, and rollback model in CP | [`CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md`](CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md) |
| Trace what DP does during a two-phase apply | [`DATA_PLANE.md`](DATA_PLANE.md) |
| Inspect the Ordered-CUT Boundary Protocol | [`DATA_PLANE.md`](DATA_PLANE.md) and [`diagrams/ordered_cut_boundary_protocol.md`](diagrams/ordered_cut_boundary_protocol.md) |
| Understand the module ABI the test loads | [`MODULE_SDK.md`](MODULE_SDK.md) |
| See the built-in module config fields exercised by the snapshots | [`../src/modules/README.md`](../src/modules/README.md) |
| Wire scripts against the platform's gRPC | [`GRPC_API.md`](GRPC_API.md) |
| Produce or verify deployment bundles | [`KINETUM_PACK.md`](KINETUM_PACK.md) |
