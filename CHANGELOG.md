# Changelog

## 0.2.0

Kinetum 0.2.0 targets Ubuntu 24.04 on x86-64 and AArch64.

### Platform

- Batched forwarding from parsers and passive modules with one unconditional
  successor group. Each worker binds its RX inputs independently. Eligible
  inputs use a local provider view. Worker boundaries carry full packet records.
- Reduced full packet records from 192 to 128 bytes. Worker staging uses the
  worker's NUMA node and packet pools use their storage domain's node.
- Fixed host packet-pool returns under contention. Lifecycle allocations now
  request transparent huge pages where Linux policy allows them.

### Live configuration

- CP binds its operator listeners before opening the configuration store or
  bootstrapping DP. Operator RPCs return `UNAVAILABLE` until CP publishes its
  reconciled state.
- The gateway epoch test now checks ingress load before Apply and after
  completion. It verifies worker activation and CUT/ACK at each planned boundary.

### Modules and providers

- Module ABI `0.2.0` adds the worker's monotonic timestamp to each packet
  batch. QoS uses it to meter each flow by its exact key, preserves fractional
  byte credit, and reports drops by cause.
- Rebuild external modules against the matching SDK and provider components
  against the updated provider ABI. The C++ SDK's `cuckoo_map` and
  `sliding_window` are noncopyable and nonmovable. `sliding_window` requires
  an explicit memory resource.
- DPDK PCI requires used adapter functions bound to `vfio-pci` and unused
  siblings unbound. It verifies the programmed RSS key and queue mapping and
  rejects symmetric RSS. The PCI gateway examples use 2,048 RX and TX
  descriptors. DPDK TAP now configures the paired queues required for one-way ports.

### Observation and policy

- `kinetumctl stats --topology-stats` reports the packet representation for
  each RX input. Update statistics clients and the validation kit with the runtime.
- Guardrails calculate rates from successive worker counter publications.
  Only time covered by all workers advances the evaluation window.

### Tools and distribution

- Photon starts CP and DP on protected Unix sockets. Use `sudo kinetumctl stats`
  for default local access. For remote administration, configure Photon's
  `--cp-listen` with mutual TLS. Changing the listener or its trusted operator
  CA requires restarting the pair and pauses forwarding. DP accepts local
  connections only.
- Repack `0.1.0` deployment bundles with the matching `kinetum_pack` and start
  Photon with `--config-store-dir` pointing to a fresh directory for the new
  plan hash. Snapshot history and guardrails policy remain in the old store.

### Validation

The PCI kit exercises 64-byte wire frames on `passthrough` and `parser-qos`.
The two-lane `parser-qos` epoch test verifies packet order and the QoS marking
change on captured markers from each lane.

The validation and benchmark CLIs replace `--epoch-transition-time` with
`--epoch-initial-duration`. The default epoch traffic window is now 30 seconds.
Benchmark reports distinguish unavailable measurements from measured zeros.

## 0.1.0 (Experimental)

Initial experimental release for Ubuntu 24.04 on x86-64 and AArch64.

### Platform

- Added Axiom pipeline authoring and strict semantic validation, deterministic
  Gluon deployment planning, Quark Linux host-evidence validation, Photon pair
  supervision, a durable control plane, and a provider-neutral data plane.
- Made the deployment plan the sole runtime wiring authority for facilities,
  I/O, packet storage, execution, ports, queues, steering, workers, services,
  and bounded capacities.
- Added exact runtime-bundle admission with canonical plan and bootstrap
  snapshot identity.

### Live configuration

- Added durable two-phase snapshot updates with exact retry identity,
  commit-confirmed operation, full and selective rollback, and restart
  reconciliation.
- Added the sequence-defined Ordered-CUT Boundary Protocol (DATA/CUT/ACK),
  worker ownership ledgers, exact reader grace, and certificate-gated reclamation
  for passive and active pipelines.
- Added owner-worker active timers, control delivery, pull readiness, retained
  packets, tracked foreign work, cancellation, and same-instance
  recirculation under one bounded conservation model.

### Modules and providers

- Added an exact C11/C++20 module ABI with bounded packet batches and lifecycle
  services, generation-scoped immutable configuration, owner-worker telemetry
  and health, and link-closed image policy.
- Added ACL, NAT44, and QoS built-in modules as ordinary SDK consumers.
- Added a fixed C provider-component ABI, canonical typed provider contracts,
  authenticated installed inventory, and transactional host/DPDK provider
  materialization.
- Added per-queue RX storage bindings and multi-domain TX admission with
  reclamation through each record's original storage owner.
- Pinned the DPDK provider to the exact source-built 24.11.7 static closure,
  with tuple-specific configuration, archive/PMD membership, and generated
  source attribution.

### Observation and policy

- Added one shared all-or-none telemetry schema over completed owner banks,
  coherent transition and health state, protocol-fault evidence, and typed
  provider observations.
- Added explicit guardrails policy, valid-observation-time evaluation,
  attribution, and durable automatic rollback intent through the existing
  mutation authority.
- Added bounded service logging, file rotation/reopen, and explicit
  diagnostic-loss health observations.

### Tools and distribution

- Added `kinetumctl`, runtime bundle production and verification, and runtime
  and SDK packages with checksums, installers, and installation verification.
- Made deployment manifests canonical and version-exact: metadata is required,
  paths are strictly sorted, alternate textual spellings reject, and producer
  count/byte bounds equal parser bounds.
- Added a self-contained Sphinx/MyST website with static PlantUML SVG,
  Doxygen public SDK reference, Apache-2.0 licensing, and package-specific
  third-party notices.

### Validation

Native builds, C++ and Python tests, and package verification passed on
x86-64 and AArch64.
