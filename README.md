# Kinetum (0.2.0)

Kinetum is a Linux packet-processing platform. You define a pipeline and its
I/O and storage resources; Kinetum plans the work across CPU cores and runs it
as a dataplane. DPDK provides production packet I/O. Built-in ACL, NAT44, and
QoS modules provide filtering, address translation, and rate control; the SDK
supports custom modules. A separate control plane manages live configuration
changes and rollback.

Kinetum provides a common runtime and control plane for custom packet-processing
applications composed from reusable pipeline stages. It separates application
policy from execution, resource management, and live configuration coordination,
reducing the infrastructure each application must implement.

> **Epoch-transition status:** In four `fan-in-edge-gateway` profiles on an
> x86-64 CloudLab d430, every worker activated the new configuration while
> traffic continued. All boundaries completed the update with zero protocol
> faults, and every test frame returned. With `rx-rss-6` and shared storage,
> each of the 60 cross-worker channels carried replies before and after its CUT.
> Before and after each update, the two inputs together carried about 800,000
> packets/s with 1,514-byte frames before FCS (98.4% of the 10 Gb/s output
> including Ethernet overhead). In a separate two-lane `parser-qos` test,
> captured markers from each lane carried DSCP 10 before the update and 20
> afterward. Per-packet latency measurements use local TAP captures.
> [Ordered-CUT Boundary Protocol](docs/diagrams/ordered_cut_boundary_protocol.md) |
> [Test method](docs/VALIDATION_GUIDE.md#10-epoch)

## Status

Kinetum builds with GCC and Clang on Ubuntu 24.04.

- The production runtime ships the DPDK provider for packet I/O and storage
  and the host provider for CPU execution and host-memory storage.
- The UDP I/O provider supports development without DPDK devices.

> **Physical tests** on x86-64 verified forwarding and live configuration
> updates with the passive ACL, NAT44, and QoS modules. The **full native test suite**
> runs on x86-64 and AArch64 and includes cases for passive and active stages,
> tracked asynchronous work, and timers.

## Benchmarks

<p>
  <a href="docs/_static/fan-in-edge-gateway-forwarding.png"><img
    src="docs/_static/fan-in-edge-gateway-forwarding.png" width="400"
    alt="The six-worker fan-in-edge-gateway example used six RSS queues per ingress port and one shared packet pool. It returned 10.58 million packets/s at an offered rate of 13.98 million packets/s."></a>
  <a href="docs/_static/passthrough-forwarding.png"><img
    src="docs/_static/passthrough-forwarding.png" width="400"
    alt="The single-worker passthrough example forwarded packets from one RX queue to one TX queue using a shared packet pool. It returned 14.84 million packets/s at an offered rate of 14.86 million packets/s."></a>
</p>

## Get Started

- Build, plan, and run: [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)
- Architectural overview: [`docs/CONCEPTS.md`](docs/CONCEPTS.md)

## Documentation

| Topic                                | Doc                                                                |
| ------------------------------------ | ------------------------------------------------------------------ |
| Architectural overview               | [`docs/CONCEPTS.md`](docs/CONCEPTS.md)                             |
| End-to-end walkthrough               | [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)               |
| Pipeline definition and validation   | [`docs/AXIOM.md`](docs/AXIOM.md)                                   |
| Planning and binding                 | [`docs/GLUON.md`](docs/GLUON.md)                                   |
| Host CPU/NUMA compatibility          | [`docs/QUARK.md`](docs/QUARK.md)                                   |
| Supervisor                           | [`docs/PHOTON.md`](docs/PHOTON.md)                                 |
| Control plane, guardrails, rollback  | [`docs/CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md`](docs/CONTROL_PLANE_AND_GUARDRAILS_AND_ROLLBACK.md) |
| Dataplane                            | [`docs/DATA_PLANE.md`](docs/DATA_PLANE.md)                           |
| Provider contracts and integration   | [`docs/PROVIDERS.md`](docs/PROVIDERS.md)                           |
| Module SDK                           | [`docs/MODULE_SDK.md`](docs/MODULE_SDK.md)                         |
| gRPC API                             | [`docs/GRPC_API.md`](docs/GRPC_API.md)                             |
| `kinetumctl` reference               | [`docs/KINETUMCTL.md`](docs/KINETUMCTL.md)                         |
| Service logging and retention       | [`docs/LOGGING.md`](docs/LOGGING.md)                               |
| Bundle format                        | [`docs/KINETUM_PACK.md`](docs/KINETUM_PACK.md)                     |
| Physical-I/O validation runner       | [`docs/VALIDATION_GUIDE.md`](docs/VALIDATION_GUIDE.md)             |
| Diagrams                             | [`docs/diagrams/`](docs/diagrams/)                                 |

## Repository Layout

**Contracts**
- `proto/kinetum/axiom/`     pipeline IR
- `proto/kinetum/gluon/`     plan and bindings
- `proto/kinetum/control/`   control API, snapshots, and private durable state
- `proto/kinetum/dataplane/` dataplane RPC wrappers and readiness contracts
- `proto/kinetum/hw/`        hardware inventory schema
- `proto/kinetum/common/`    shared types
- `proto/kinetum/telemetry/` shared operator telemetry
- `proto/kinetum/{provider,facility,io,storage,execution,transition}/` typed provider contracts
- `proto/kinetum/release/`   installed-provider and release evidence

**Core components**
- `src/axiom/`   pipeline definition and validation
- `src/gluon/`   planner and binding resolution
- `src/quark/`   host topology probe and strict runtime compatibility gate
- `src/photon/`  single-node supervisor
- `src/cp/`      control plane
- `src/dp/`      provider-neutral dataplane runtime and packet mechanisms
- `src/provider/` provider contracts, admission, and component implementations

**Tooling and SDK**
- `src/ctl/`     `kinetumctl` CLI
- `src/pack/`    bundle pack and verify
- `include/kinetum/` public module SDK and algorithm headers
- `src/sdk/`     private host-side module ABI text validation
- `src/modules/` built-in SDK modules (`acl`, `nat44`, `qos`)
- `sdk/`         pkg-config install template (`kinetum.pc.in`)

**Support**
- `include/kinetum/algo/`    algorithm primitives (`cuckoo_map`, `timer_wheel`, hash utilities)
- `src/common/`  shared status, identity, file, protobuf, logging, and time utilities
- `cmake/`       build helpers and the SDK CMake install template
- `third_party/dpdk/` exact source-build policy and imported-target template
- `tooling/environment/` source-build bootstrap, Python dependency locks, and exact DPDK producer
- `tooling/release/` packaging, installation verification, and website production
- `tooling/format.sh` C/C++ source formatting
- `validation/`  private validation and benchmark code, native helpers, lab profiles, and wheel packaging
- `scripts/`     operator-invoked hugepage and TRex shell helpers

**Examples and tests**
- `examples/fan_in_edge_gateway/`    multi-ingress DAG with one or three regions
- `examples/passthrough/`            minimal RX-to-TX pipeline
- `tests/`                            unit and integration tests
- `tooling/tests/`                    Python tests for environment and release tooling
- `validation/tests/`                 validation, benchmark, and private wheel tests
- `docs/`                             platform documentation

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for bug reports, proposals and pull requests.

## License

Kinetum is licensed under Apache-2.0. See [`LICENSE`](LICENSE),
[`NOTICE`](NOTICE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
