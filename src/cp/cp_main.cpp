// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file cp_main.cpp
 * @brief Control plane entry point.
 * @author Fleming Patel
 *
 * CP serves snapshot publication, listing and rollback, guardrails policy,
 * health and statistics. Photon supervises CP and DP as one process pair.
 *
 * @par Startup and publication
 * Establish signal and log ownership before gRPC starts threads. Bind the operator
 * socket and any mutual-TLS listener before opening the persistent configuration
 * store or contacting DP. Restore a CONTROL_READY DP or reconcile the durable
 * snapshot and transition state with a surviving PACKET_READY DP. Until the
 * reconciled owners are published, all nine operator RPCs return UNAVAILABLE.
 * Control-only startup keeps the configuration writer stopped.
 *
 * @par Guardrails and shutdown
 * Admit an explicit --guardrails policy before store or DP effects and persist it
 * after reconciliation. The packet-ready runner owns commit-confirmed deadlines
 * and evaluates the configured rollback policy. On termination, drain gRPC before
 * retiring the store, control loop and evaluator borrowed by its handlers.
 */

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include <grpcpp/grpcpp.h>

#include "gen/kinetum/dataplane/v1/dataplane.grpc.pb.h"
#include "src/common/file_io.hpp"
#include "src/common/grpc_logging.hpp"
#include "src/common/log.hpp"
#include "src/common/log_service.hpp"
#include "src/common/pbtxt.hpp"
#include "src/common/control_socket.hpp"
#include "src/common/version.hpp"
#include "src/cp/bootstrap_startup.hpp"
#include "src/cp/config_store.hpp"
#include "src/cp/control_loop.hpp"
#include "src/cp/cp_grpc.hpp"
#include "src/cp/cp_termination_signal.hpp"
#include "src/cp/dataplane_bootstrap.hpp"
#include "src/cp/guardrails.hpp"
#include "src/cp/guardrails_policy.hpp"

namespace fs = std::filesystem;

// =============================================================================
// Command-Line Interface
// =============================================================================

/**
 * @brief Print usage information and exit.
 * @param argv0 Invoked program name rendered in command examples.
 * @param exit_code Process result after complete usage emission.
 */
[[noreturn]] static void usage(const char *argv0, int exit_code)
{
	std::cerr << "Kinetum Control Plane Server - " << kinetum::common::KINETUM_VERSION_STRING << "\n"
		  << "============================================\n\n"
		  << "Usage: " << argv0 << " [options]\n\n"
		  << "Core Options:\n"
		  << "  --listen-addr <address>    CP listener (once per kind: Unix path and numeric mTLS address)\n"
		  << "                             Local default: " << kinetum::common::CP_SOCKET_ENDPOINT << "\n"
		  << "  --dp-addr <unix:/path>     DP socket (default: " << kinetum::common::DP_SOCKET_ENDPOINT << ")\n"
		  << "  --config-store-dir <dir>   Snapshot storage directory (default: /tmp/kinetum_cp_store)\n"
		  << "  --bootstrap-snapshot <path> Canonical bootstrap ConfigSnapshot path\n"
		  << "  --bootstrap-plan-content-hash <hex>  Exact bootstrap DeploymentPlan SHA-256\n"
		  << "  --guardrails <pbtxt>       Explicit GuardrailsPolicy pbtxt file\n"
		  << "\n"
		  << "Network CP listener (all three absolute paths required):\n"
		  << "  --tls-cert <pem>           Server certificate chain (PEM format)\n"
		  << "  --tls-key <pem>            Server private key (PEM format)\n"
		  << "  --tls-ca <pem>             Dedicated issuer bundle for operator certificates\n";
	std::cerr << kinetum::common::log_option_help();
	std::exit(exit_code);
}

// =============================================================================
// Main Entry Point
// =============================================================================

/**
 * @brief Run the complete Control Plane process lifecycle.
 * @param argc Command-line argument count.
 * @param argv Command-line argument vector.
 * @return Zero after clean service shutdown; nonzero on admission/startup failure.
 */
int main(int argc, char **argv)
try {
	kinetum::common::set_command_log_identity("kinetum_cp");

	// Configuration defaults
	kinetum::common::log_options logging_options;
	kinetum::common::log_option_parser logging_parser(logging_options);
	kinetum::common::control_access_arguments access;
	std::string config_store_dir = "/tmp/kinetum_cp_store";
	std::string bootstrap_snapshot_path;
	std::string bootstrap_plan_content_hash;
	std::string guardrails_path;

	// Argument parsing
	int i = 1;

	auto require_value = [&](const char *flag) -> std::string {
		if (i + 1 >= argc) {
			std::cerr << "ERROR: Missing value for " << flag << "\n\n";
			usage(argv[0], 2);
		}
		return argv[++i];
	};

	for (; i < argc; ++i) {
		auto log_option = logging_parser.consume(i, argc, argv);
		if (!log_option.is_ok()) {
			std::cerr << log_option.error().message() << '\n';
			return 2;
		}
		if (log_option.value()) {
			continue;
		}
		const std::string arg = argv[i];

		auto consumed = access.consume(i, argc, argv, "--listen-addr", "--dp-addr");
		if (!consumed.is_ok()) {
			std::cerr << consumed.error().message() << '\n';
			return 2;
		}
		if (*consumed) {
			continue;
		}
		if (arg == "--config-store-dir") {
			config_store_dir = require_value("--config-store-dir");
		} else if (arg == "--bootstrap-snapshot") {
			bootstrap_snapshot_path = require_value("--bootstrap-snapshot");
		} else if (arg == "--bootstrap-plan-content-hash") {
			bootstrap_plan_content_hash = require_value("--bootstrap-plan-content-hash");
		} else if (arg == "--guardrails") {
			guardrails_path = require_value("--guardrails");
		} else if (arg == "--help" || arg == "-h") {
			usage(argv[0], 0);
		} else {
			std::cerr << "ERROR: Unknown argument: " << arg << "\n\n";
			usage(argv[0], 2);
		}
	}

	auto listeners = access.listeners();
	if (!listeners.is_ok()) {
		std::cerr << listeners.error().message() << '\n';
		return 2;
	}
	const auto dp_path = kinetum::common::control_socket_path(access.dp_endpoint());
	if (!dp_path.is_ok()) {
		std::cerr << dp_path.error().message() << '\n';
		return 2;
	}
	const auto logging_status = kinetum::common::validate_log_options(logging_options);
	if (!logging_status.is_ok()) {
		std::cerr << logging_status.message() << '\n';
		return 2;
	}

	// Establish process termination ownership before any persistent, remote, or
	// thread-producing effect. Every later thread inherits the blocked mask.
	auto termination_or = kinetum::cp::cp_termination_signal::create();
	if (!termination_or.is_ok()) {
		std::cerr << "FATAL: Failed to establish Control Plane termination authority: "
			  << termination_or.error().message() << "\n";
		return 1;
	}
	auto termination = std::move(termination_or).value();
	auto logging_or = kinetum::common::log_service::start(logging_options, "kinetum_cp");
	if (!logging_or.is_ok()) {
		std::cerr << "Failed to initialize logging: " << logging_or.error().message() << '\n';
		return 1;
	}
	auto logging = std::move(logging_or).value();
	auto grpc_logging_or = kinetum::common::grpc_logging::create();
	if (!grpc_logging_or.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.grpc_logging.failed", "{}", grpc_logging_or.error().message());
		return 1;
	}
	auto grpc_logging = std::move(grpc_logging_or).value();

	// Admit the bootstrap snapshot and plan identity before opening the store.
	auto bootstrap_authority_or =
		kinetum::cp::admit_bootstrap_startup_authority(bootstrap_snapshot_path, bootstrap_plan_content_hash);
	if (!bootstrap_authority_or.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.bootstrap.invalid", "Invalid bootstrap startup authority: {}",
				  bootstrap_authority_or.error().message());
		return 2;
	}
	auto bootstrap_authority = std::move(bootstrap_authority_or).value();
	if (bootstrap_authority.has_value()) {
		KINETUM_LOG_INFO("cp", "cp.bootstrap.snapshot", "Bootstrap snapshot designated: {}",
				 bootstrap_authority->snapshot_source.path().string());
		KINETUM_LOG_INFO("cp", "cp.bootstrap.plan", "Bootstrap plan identity: {}",
				 bootstrap_authority->plan_content_hash);
	} else {
		KINETUM_LOG_INFO("cp", "cp.control_only", "Control-only startup: no bootstrap authority supplied");
	}

	// Validate the optional guardrails policy before store or DP effects.
	std::optional<kinetum::control::v1::GuardrailsPolicy> startup_guardrails_policy;
	if (!guardrails_path.empty()) {
		KINETUM_LOG_INFO("cp", "cp.guardrails.loading", "Loading guardrails policy: {}", guardrails_path);
		kinetum::control::v1::GuardrailsPolicy guardrails_policy;
		const auto status = kinetum::common::read_pbtxt_file(
			guardrails_path, kinetum::common::DEFAULT_MAX_FILE_SIZE, &guardrails_policy);
		if (!status.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.guardrails.parse_failed",
					  "Failed to parse guardrails policy {}: {}", guardrails_path,
					  status.message());
			return 2;
		}
		auto canonical_or = kinetum::cp::canonicalize_guardrails_policy(guardrails_policy);
		if (!canonical_or.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.guardrails.invalid", "Invalid guardrails policy: {}",
					  canonical_or.error().message());
			return 2;
		}
		startup_guardrails_policy = std::move(guardrails_policy);
	}

	// Declare the dependencies before the server so an early return drains gRPC while they are still alive.
	std::shared_ptr<kinetum::dataplane::v1::DataplaneService::Stub> dp_stub;
	std::unique_ptr<kinetum::cp::config_store> store;
	std::optional<kinetum::cp::control_loop> loop_owner;
	std::unique_ptr<kinetum::cp::guardrails_runner> guardrails;
	kinetum::cp::control_service_impl control_service;
	auto socket = kinetum::common::control_socket::acquire(listeners->local, kinetum::common::control_role::CP);
	if (!socket.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.socket.failed", "{}{}{}", socket.error().message(),
				  socket.error().details().empty() ? "" : ": ", socket.error().details());
		return 1;
	}
	auto bound = std::move(*socket).start(control_service, listeners->network);
	if (!bound.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.server.failed", "{}{}{}", bound.error().message(),
				  bound.error().details().empty() ? "" : ": ", bound.error().details());
		return 1;
	}
	auto server = std::move(*bound);

	// A failed bind must leave the durable store untouched.
	KINETUM_LOG_INFO("cp", "cp.store.opening", "Initializing config store: {}", config_store_dir);
	auto store_or = kinetum::cp::config_store::open(fs::path(config_store_dir));
	if (!store_or.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.store.failed", "Failed to initialize config store: {}",
				  store_or.error().message());
		return 1;
	}
	store = std::move(store_or).value();

	// Connect to the private DP socket under the startup deadline.
	const auto startup_reconciliation_deadline =
		std::chrono::steady_clock::now() + kinetum::cp::DATAPLANE_STARTUP_RECONCILIATION_TIMEOUT;
	auto channel = kinetum::common::wait_for_control_socket(*dp_path, kinetum::common::control_role::DP,
								startup_reconciliation_deadline);
	if (!channel.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.dataplane.connect_failed", "{}", channel.error().message());
		return 1;
	}
	// Bootstrap, the control loop, guardrails and statistics share this DP connection.
	dp_stub = kinetum::dataplane::v1::DataplaneService::NewStub(*channel);
	if (!dp_stub) {
		KINETUM_LOG_ERROR("cp", "cp.dataplane.client_failed", "Failed to construct Data Plane client");
		return 1;
	}

	// Restore the fixed epoch or rejoin a packet-ready DP before publishing CP.
	auto restored_or = kinetum::cp::bootstrap_dataplane_from_store(
		*store, *dp_stub, bootstrap_authority.has_value() ? &*bootstrap_authority : nullptr,
		startup_reconciliation_deadline);
	if (!restored_or.is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.bootstrap.failed", "Failed to restore Data Plane bootstrap: {}{}{}",
				  restored_or.error().message(), restored_or.error().details().empty() ? "" : ": ",
				  restored_or.error().details());
		return 1;
	}
	bootstrap_authority.reset();
	if (restored_or.value() != kinetum::cp::dataplane_bootstrap_outcome::CONTROL_ONLY) {
		KINETUM_LOG_INFO("cp", "cp.bootstrap.ready",
				 "Data Plane and durable Control Plane authority are packet-ready");
	} else {
		KINETUM_LOG_INFO("cp", "cp.control_only",
				 "Control-only startup: durable store has no active bootstrap");
	}

	// Reconcile the sole control loop before starting any mutation writer.
	auto &loop = loop_owner.emplace(store.get(), dp_stub);
	if (!loop.initialization_status().is_ok()) {
		KINETUM_LOG_ERROR("cp", "cp.control.initialization_failed",
				  "Failed to initialize control-loop state: {}",
				  loop.initialization_status().message());
		return 1;
	}
	const bool packet_configuration_available = restored_or.value() !=
						    kinetum::cp::dataplane_bootstrap_outcome::CONTROL_ONLY;
	if (packet_configuration_available) {
		const auto startup_status = loop.reconcile_startup(
			restored_or.value() == kinetum::cp::dataplane_bootstrap_outcome::PACKET_READY_REJOINED,
			startup_reconciliation_deadline);
		if (!startup_status.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.control.reconciliation_failed",
					  "Failed to reconcile durable transition state: {}", startup_status.message());
			return 1;
		}
	}
	if (startup_guardrails_policy.has_value()) {
		const auto policy_status = loop.configure_startup_guardrails_policy(*startup_guardrails_policy);
		if (!policy_status.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.guardrails.persist_failed",
					  "Failed to persist startup guardrails policy: {}", policy_status.message());
			return 1;
		}
	}

	if (packet_configuration_available) {
		const auto start_status = loop.start();
		if (!start_status.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.control.start_failed",
					  "Failed to start packet-configuration mutation authority: {}",
					  start_status.message());
			return 1;
		}
		KINETUM_LOG_INFO("cp", "cp.mutation.available", "Packet-configuration mutation authority available");
	} else {
		KINETUM_LOG_INFO("cp", "cp.mutation.unavailable",
				 "Packet-configuration mutation authority unavailable in control-only mode");
	}

	if (packet_configuration_available) {
		try {
			guardrails = std::make_unique<kinetum::cp::guardrails_runner>(store.get(), dp_stub, loop);
		} catch (const std::bad_alloc &) {
			KINETUM_LOG_ERROR("cp", "cp.guardrails.allocation_failed",
					  "Failed to allocate the guardrails owner");
			return 1;
		}
		const auto guardrails_status = guardrails->start();
		if (!guardrails_status.is_ok()) {
			KINETUM_LOG_ERROR("cp", "cp.guardrails.start_failed",
					  "Failed to start guardrails and commit-confirmed owner: {}",
					  guardrails_status.message());
			return 1;
		}
	}

	// Publish the reconciled state to admit operator RPCs.
	control_service.publish(*store, dp_stub, loop, guardrails.get());
	logging->startup_complete();
	KINETUM_LOG_INFO("cp", "cp.server.ready", "Control Plane ready on {}{}{} (packet_configuration={})",
			 listeners->local, listeners->network ? " and " : "",
			 listeners->network ? listeners->network->address : "",
			 packet_configuration_available ? "available" : "unavailable");
	KINETUM_LOG_INFO("cp", "cp.shutdown.instructions", "Press Ctrl+C to shutdown");

	// Consume termination on the main thread, then close gRPC admission there.
	int termination_signal = 0;
	kinetum::common::status signal_status;
	for (;;) {
		auto signal_or = termination->wait();
		if (!signal_or.is_ok()) {
			signal_status = std::move(signal_or).error();
			break;
		}
		if (signal_or.value() == SIGUSR1) {
			logging->request_reopen();
			continue;
		}
		termination_signal = signal_or.value();
		break;
	}
	server->Shutdown();
	server->Wait();

	// Stop guardrails before stopping the control loop it uses.
	if (guardrails != nullptr) {
		guardrails->stop();
	}
	loop.stop();

	if (signal_status.is_ok()) {
		KINETUM_LOG_INFO("cp", "cp.shutdown.complete", "received signal {}, Control Plane shutdown complete",
				 termination_signal);
	} else {
		KINETUM_LOG_ERROR("cp", "cp.shutdown.signal_failed",
				  "termination signal observation failed after Control Plane shutdown: {}",
				  signal_status.message());
	}
	return signal_status.is_ok() ? 0 : 1;
} catch (const std::bad_alloc &) {
	std::fputs("Control Plane exhausted memory during startup or shutdown\n", stderr);
	return 1;
} catch (const std::length_error &) {
	std::fputs("Control Plane exceeded a size limit during startup or shutdown\n", stderr);
	return 1;
}
