// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file cp_grpc.hpp
 * @brief Control plane gRPC service implementation.
 * @author Fleming Patel
 *
 * This module implements the Control Plane's gRPC API, which provides configuration
 * management, snapshot operations, and guardrails for the Kinetum platform.
 *
 * @par Core responsibilities
 * - Configuration snapshot lifecycle (apply, list, inspect, rollback)
 * - Fail-closed admission for exact Data Plane transitions
 * - Guardrails policy configuration and monitoring
 * - Health and statistics reporting
 *
 * @par Exact transition boundary
 * The permanent CP-to-DP wire carries a CP-allocated epoch, mutation sequence,
 * validation hash, and idempotency identity through Prepare, Activate, Abort,
 * and Status. Exact Bootstrap restores a fresh CONTROL_READY runtime;
 * surviving PACKET_READY startup instead requires a durable-content telemetry
 * fence before typed Status reconciliation.
 *
 * The CP host starts its mutation authority only after exact DP PACKET_READY.
 * A control-only host keeps it stopped and rejects before queue, persistence,
 * or transport effects. A started authority advances durable phases and active
 * content only from typed exact DP observations.
 * If allocation or representation limits prevent construction of a final
 * response, the handler returns transport `UNAVAILABLE` without publishing a
 * partial application payload. Mutation callers reconcile the same retained
 * idempotency identity. Any other exception at this process boundary is
 * terminate-class.
 *
 * @par Thread safety
 * - All RPC handlers are thread-safe (gRPC may invoke handlers concurrently)
 * - All config mutations are serialized through the shared control_loop
 * - Guardrails policy is propagated via versioned_rcu_buffer (pinned reader views)
 * - config_store write operations are serialized through control_loop
 *
 */

#include <atomic>
#include <chrono>
#include <optional>
#include <memory>
#include <string>

#include "gen/kinetum/control/v1/control.grpc.pb.h"
#include "gen/kinetum/dataplane/v1/dataplane.grpc.pb.h"
#include "src/common/status.hpp"
#include "src/cp/config_store.hpp"
#include "src/cp/control_loop.hpp"

namespace kinetum::cp
{

class guardrails_runner;

/**
 * @brief Control Plane gRPC service implementation.
 *
 * Implements the ControlService interface defined in control.proto, providing
 * all configuration management and monitoring capabilities for the platform.
 *
 * @par Service Responsibilities
 * After publication the service holds these dependencies.
 * - A reference to the persistent config_store for snapshots and guardrails policy
 * - An optional shared Data Plane stub for GetStats
 * - A reference to the single control_loop for snapshot and guardrails mutations
 * - An optional guardrails_runner for evaluation observations
 *
 * Mutation handlers require the shared control loop to be running. When the
 * host exposes only its control surface, they return `UNAVAILABLE` before
 * constructing or enqueueing a mutation. Read-only RPCs remain independent of
 * that packet-configuration admission boundary.
 *
 * @par Snapshot/Epoch Lifecycle
 * Packet-ready production starts the shared control loop. Snapshot mutations
 * canonicalize and allocate one durable identity, persist PREPARED only after
 * exact DP preparation, persist COMPLETION_PENDING before Activate, and
 * publish active content only after typed DP COMPLETE. Control-only startup
 * keeps the loop stopped and rejects before mutation construction.
 *
 * @par Lifecycle
 * Bind the service before store admission. All nine RPCs return UNAVAILABLE until publish()
 * installs the reconciled owners. The method contracts below apply after publication.
 * Drain the server before retiring those owners.
 *
 * @see config_store For snapshot persistence
 * @see guardrails_runner For automatic rollback monitoring
 */
class control_service_impl final : public kinetum::control::v1::ControlService::Service {
    public:
	// Service publication

	/**
	 * @brief Publish the reconciled state once from the sole startup thread.
	 * @param store Durable authority that outlives all admitted calls.
	 * @param dp_stub DP client, optionally absent for unavailable DP-backed reads.
	 * @param loop Sole configuration writer, possibly stopped in control-only mode.
	 * @param guardrails Optional evaluator that outlives admitted calls.
	 */
	void publish(config_store &store, std::shared_ptr<kinetum::dataplane::v1::DataplaneService::Stub> dp_stub,
		     control_loop &loop, const guardrails_runner *guardrails);

	// Configuration snapshot operations

	/**
	 * @brief Set (or create) a configuration snapshot and make it active.
	 *
	 * The request is admitted before one exact mutation is transferred to the
	 * control loop. That sole writer persists the transition before contacting
	 * DP and returns only after exact convergence.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Complete ConfigSnapshot mutation request.
	 * @param response Cleared destination for status and exact success identity.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @par Thread Safety
	 * Concurrent gRPC calls serialize mutation through the one control loop.
	 */
	grpc::Status SetConfigSnapshot(grpc::ServerContext *context,
				       const kinetum::control::v1::SetConfigSnapshotRequest *request,
				       kinetum::control::v1::SetConfigSnapshotResponse *response) override;

	/**
	 * @brief Return one bounded immutable page of configuration snapshots.
	 *
	 * The opaque continuation binds the exact corpus and active authority. A
	 * changed listing invalidates the token rather than returning an empty or
	 * mixed page.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Positive page bound and optional exact continuation token.
	 * @param response One sorted page, total count, continuation, and status.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @par Thread Safety
	 * Thread-safe. Reads one coherent store authority under its shared lock.
	 */
	grpc::Status ListSnapshots(grpc::ServerContext *context,
				   const kinetum::control::v1::ListSnapshotsRequest *request,
				   kinetum::control::v1::ListSnapshotsResponse *response) override;

	/**
	 * @brief Get the currently active configuration snapshot.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Empty request.
	 * @param response Cleared destination for the coherent active snapshot.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented. NOT_FOUND is
	 *         an application result when no active authority exists.
	 *
	 * @par Thread Safety
	 * Thread-safe. The complete snapshot is copied under one store read lock.
	 */
	grpc::Status GetActiveSnapshot(grpc::ServerContext *context,
				       const kinetum::control::v1::GetActiveSnapshotRequest *request,
				       kinetum::control::v1::GetActiveSnapshotResponse *response) override;

	/**
	 * @brief Roll back to retained content through a new monotonic epoch.
	 *
	 * Epoch 1 content may become active again at Epoch 3 after Epoch 2, but no
	 * old epoch or pointer is restored in place. Exact retained content enters
	 * the same durable Prepare/Activate path as every other mutation.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Target snapshot, optional module subset, key, and CAS.
	 * @param response Cleared destination for status and exact success identity.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @par Thread Safety
	 * Thread-safe. Mutation is serialized through the one control loop.
	 *
	 * @see guardrails_runner For automatic rollback based on health metrics.
	 */
	grpc::Status Rollback(grpc::ServerContext *context, const kinetum::control::v1::RollbackRequest *request,
			      kinetum::control::v1::RollbackResponse *response) override;

	// Commit-confirmed updates

	/**
	 * @brief Confirm a pending configuration, preventing auto-rollback.
	 *
	 * When a configuration is applied with confirm_timeout_ms > 0, it enters
	 * a "pending confirm" state. This RPC confirms the config is working correctly
	 * and durably retains one exact success result until the next successful
	 * epoch allocation clears it atomically.
	 *
	 * @par Usage Pattern
	 * 1. Apply config with SetConfigSnapshot(..., confirm_timeout_ms=300000)
	 * 2. Verify the configuration is working as expected
	 * 3. Call ConfirmConfig with exact snapshot, epoch, revision, and one retry key
	 * 4. If not confirmed before timeout, guardrails triggers auto-rollback
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Complete snapshot, epoch, revision, and retry identity.
	 * @param response Cleared destination for status, exact echo, and remaining time.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented. Application
	 *         FAILED_PRECONDITION identifies absent/mismatched confirmation;
	 *         DEADLINE_EXCEEDED means the durable deadline or intent won.
	 *
	 * @par Thread Safety
	 * Thread-safe. Confirmation is serialized through the one control loop.
	 */
	grpc::Status ConfirmConfig(grpc::ServerContext *context,
				   const kinetum::control::v1::ConfirmConfigRequest *request,
				   kinetum::control::v1::ConfirmConfigResponse *response) override;

	// Guardrails operations

	/**
	 * @brief Configure the guardrails policy for automatic rollback.
	 *
	 * Guardrails consume coherent Data Plane observations. The request carries
	 * one complete nested policy, exact expected generation, and one retained
	 * retry key; the control loop persists and publishes it as one mutation.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Complete policy, expected generation, and retry identity.
	 * @param response Cleared destination for status and exact policy identity.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @note This RPC submits one set_guardrails_policy mutation to the shared
	 *       control loop, whose versioned publication is consumed by
	 *       guardrails_runner.
	 *
	 * @warning Setting overly aggressive thresholds (e.g., max_drop_ratio=0.001)
	 *          may cause false-positive rollbacks during normal traffic bursts.
	 *
	 * @par Thread Safety
	 * Thread-safe. Policy mutation is serialized through the control loop.
	 *
	 * @see guardrails_runner For the monitoring implementation
	 */
	grpc::Status ConfigureGuardrails(grpc::ServerContext *context,
					 const kinetum::control::v1::ConfigureGuardrailsRequest *request,
					 kinetum::control::v1::ConfigureGuardrailsResponse *response) override;

	/**
	 * @brief Get current guardrails policy via gRPC.
	 *
	 * Returns the current guardrails configuration including:
	 * - Whether guardrails are enabled
	 * - Polling and evaluation intervals
	 * - Threshold values for rollback
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Empty request.
	 * @param response Cleared destination for optional policy, its identity and matching evaluator evidence.
	 * @return Transport OK with application status in @p response, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @par Thread Safety
	 * The evaluation must name the durable policy generation. A second policy read checks its generation and hash.
	 * If the evaluation names an active snapshot, that identity must match both reads bracketing the copy.
	 */
	grpc::Status GetGuardrails(grpc::ServerContext *context,
				   const kinetum::control::v1::GetGuardrailsRequest *request,
				   kinetum::control::v1::GetGuardrailsResponse *response) override;

	// Service health

	/**
	 * @brief Check control-plane service health and readiness.
	 *
	 * Serving means the gRPC surface can answer; it does not attest mutation
	 * authority or Data Plane packet readiness.
	 *
	 * @param context Borrowed gRPC server context.
	 * @param request Empty request.
	 * @param response Destination for serving state, version, uptime and process logging status.
	 * @return Transport OK with one exact health projection, transport
	 *         INVALID_ARGUMENT for a null request or response or a malformed request, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * @par Thread Safety
	 * Concurrent calls read the service start time and the process logging observation.
	 */
	grpc::Status HealthCheck(grpc::ServerContext *context, const kinetum::control::v1::HealthCheckRequest *request,
				 kinetum::control::v1::HealthCheckResponse *response) override;

	// Monitoring and statistics

	/**
	 * @brief Get one all-or-none Control Plane and Data Plane observation.
	 *
	 * @param context Live incoming gRPC context carrying deadline and cancellation.
	 * @param request Explicit shared selection forwarded exactly to Data Plane.
	 * @param response Cleared destination for status, active identity, and
	 *                 selected telemetry.
	 * @return Transport OK with the aggregate application outcome, transport
	 *         INVALID_ARGUMENT for a null direct invocation, or transport
	 *         UNAVAILABLE when the response cannot be represented.
	 *
	 * CP and DP fields are published only when transport, DP application status,
	 * runtime telemetry, and both active-authority fence reads all agree. Every
	 * failure leaves a status-only response. One downstream call inherits caller
	 * cancellation and the earlier of its deadline and the local 30-second cap.
	 *
	 * @par Thread Safety
	 * Thread-safe. No platform lock is held across the Data Plane callback.
	 */
	grpc::Status GetStats(grpc::ServerContext *context, const kinetum::control::v1::StatsRequest *request,
			      kinetum::control::v1::StatsResponse *response) override;

    private:
	/** @brief Immutable set of RPC dependencies retained through server drain. */
	struct service_state {
		config_store &store;						     ///< Durable snapshots.
		std::shared_ptr<kinetum::dataplane::v1::DataplaneService::Stub> dp;  ///< DP stats client.
		control_loop &loop;						     ///< Sole mutation writer.
		const guardrails_runner *guardrails;				     ///< Optional evaluator.
	};

	/**
	 * @brief Acquire the published authorities before reading an RPC request.
	 * @param[out] state Borrowed authorities for this call, or null during startup.
	 * @return Transport admission for the running service.
	 */
	[[nodiscard]] grpc::Status admit_call_(const service_state *&state) const;

	// Handlers acquire published_ before borrowing the references held in state_.
	std::optional<service_state> state_;			 ///< Startup-owned storage.
	std::atomic<const service_state *> published_{nullptr};	 ///< Null until publication.

	std::chrono::steady_clock::time_point start_time_{std::chrono::steady_clock::now()};  ///< Uptime origin.
};

}  // namespace kinetum::cp
