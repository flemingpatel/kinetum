// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file readiness.hpp
 * @brief Exact bounded Data Plane readiness observation for Photon startup.
 * @author Fleming Patel
 *
 * Photon uses two ordered readiness gates. A newly spawned DP must report
 * exactly CONTROL_READY before CP starts, and must later report exactly
 * PACKET_READY before ordinary supervision begins. Elapsed time,
 * channel connectivity, and a numerically later enum value are never readiness
 * evidence.
 *
 * The observer is a cold-path interface. Its virtual dispatch, protobuf
 * messages, gRPC calls, strings, and sleeps are prohibited from packet workers.
 *
 * @par Thread Safety
 * A readiness wait, observer, and clock have one startup-thread owner. Distinct
 * sets may run concurrently. A progress callback may safely inspect
 * atomics or independently synchronized child state.
 */

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

#include "gen/kinetum/dataplane/v1/dataplane.grpc.pb.h"
#include "src/common/dataplane_health_contract.hpp"
#include "src/common/status.hpp"
#include "src/common/status_or.hpp"

namespace kinetum::photon
{

/** @brief Maximum duration of one DP Health RPC attempt. */
inline constexpr std::chrono::milliseconds READINESS_RPC_TIMEOUT{250};

/** @brief Delay between incomplete or transient readiness observations. */
inline constexpr std::chrono::milliseconds READINESS_POLL_INTERVAL{100};

/** @brief Overall deadline for newly spawned DP control readiness. */
inline constexpr std::chrono::milliseconds CONTROL_READY_TIMEOUT{30'000};

/** @brief Overall deadline for exact bootstrap and packet readiness. */
inline constexpr std::chrono::milliseconds PACKET_READY_TIMEOUT{60'000};

static_assert(READINESS_RPC_TIMEOUT.count() > 0, "readiness RPC timeout must be positive");
static_assert(READINESS_POLL_INTERVAL.count() > 0, "readiness poll interval must be positive");
static_assert(READINESS_RPC_TIMEOUT < CONTROL_READY_TIMEOUT,
	      "readiness RPC timeout must be shorter than the CONTROL_READY deadline");
static_assert(READINESS_POLL_INTERVAL < CONTROL_READY_TIMEOUT,
	      "readiness poll interval must be shorter than the CONTROL_READY deadline");
static_assert(READINESS_RPC_TIMEOUT < PACKET_READY_TIMEOUT,
	      "readiness RPC timeout must be shorter than the PACKET_READY deadline");
static_assert(READINESS_POLL_INTERVAL < PACKET_READY_TIMEOUT,
	      "readiness poll interval must be shorter than the PACKET_READY deadline");

/**
 * @brief Ordered DP readiness gate owned by Photon startup.
 */
enum class readiness_gate : uint8_t {
	CONTROL,  ///< Wait for exact CONTROL_READY before CP construction.
	PACKET,	  ///< Wait for exact PACKET_READY before packet supervision.
};

/**
 * @brief Result of classifying one valid application-level Health response.
 */
enum class readiness_progress : uint8_t {
	WAIT,	///< The sole declared pre-state was observed; poll again.
	READY,	///< The exact gate state was observed.
};

/**
 * @brief Coherent timing policy for one exact readiness gate.
 *
 * Every duration is positive. `rpc_timeout` and `poll_interval` must each be
 * strictly shorter than `overall_timeout` so no individual action can consume
 * the complete startup budget.
 */
struct readiness_wait_policy {
	std::chrono::milliseconds rpc_timeout;	    ///< Deadline applied to each Health RPC.
	std::chrono::milliseconds poll_interval;    ///< Delay between retryable observations.
	std::chrono::milliseconds overall_timeout;  ///< Steady-clock deadline for the complete gate.
};

/**
 * @brief Monotonic time and waiting used by one cold readiness operation.
 *
 * Observations, progress checks, and retry waits are measured in this one time
 * domain. A completed wait may resume after its requested delay.
 * The caller retains this dependency for the complete readiness operation.
 */
class readiness_clock {
    public:
	/** @brief Release clock-owned resources after all readiness callers retire. */
	virtual ~readiness_clock() = default;
	/** @return Current monotonic time in the domain used by sleep_for(). */
	[[nodiscard]] virtual std::chrono::steady_clock::time_point now() const noexcept = 0;
	/** @param duration Positive delay before the next readiness observation. */
	virtual void sleep_for(std::chrono::milliseconds duration) = 0;
};

/** @brief Production readiness timing through the standard monotonic clock and thread wait. */
class steady_readiness_clock final : public readiness_clock {
    public:
	/** @copydoc readiness_clock::now */
	[[nodiscard]] std::chrono::steady_clock::time_point now() const noexcept override;
	/** @copydoc readiness_clock::sleep_for */
	void sleep_for(std::chrono::milliseconds duration) override;
};

/** @brief Production policy for the first exact readiness gate. */
inline constexpr readiness_wait_policy CONTROL_READY_WAIT_POLICY{
	READINESS_RPC_TIMEOUT,
	READINESS_POLL_INTERVAL,
	CONTROL_READY_TIMEOUT,
};

/** @brief Production policy for the second exact readiness gate. */
inline constexpr readiness_wait_policy PACKET_READY_WAIT_POLICY{
	READINESS_RPC_TIMEOUT,
	READINESS_POLL_INTERVAL,
	PACKET_READY_TIMEOUT,
};

/**
 * @brief Validate one complete readiness timing policy.
 *
 * @param policy Candidate timing relations.
 * @return OK when all durations are positive and each individual operation is
 *         shorter than the overall timeout; INVALID_ARGUMENT otherwise.
 *
 * @par Thread Safety
 * Pure function with no shared state.
 */
[[nodiscard]] kinetum::common::status validate_readiness_wait_policy(const readiness_wait_policy &policy);

/**
 * @brief Classify one exact DP Health state for an ordered startup gate.
 *
 * Gate one retries only STARTING and accepts only CONTROL_READY. Gate two
 * retries only CONTROL_READY and accepts only PACKET_READY. Every other known
 * state, an unknown future enum value, a skipped phase, or a regression is an
 * immediate FAILED_PRECONDITION result.
 *
 * @param gate Ordered readiness gate currently owned by Photon.
 * @param observed Exact Health state received from DP.
 * @return WAIT for the gate's sole declared pre-state, READY for its exact
 *         target, or FAILED_PRECONDITION for every other value.
 *
 * @par Thread Safety
 * Pure function with no shared state.
 */
[[nodiscard]] kinetum::common::status_or<readiness_progress>
classify_readiness_state(readiness_gate gate, kinetum::dataplane::v1::HealthResponse::State observed);

/**
 * @brief Abstract one bounded DP Health observation.
 *
 * Test observers may return deterministic responses without a socket. The
 * production implementation performs one unary gRPC call with the supplied
 * deadline.
 */
class dp_health_observer {
    public:
	/** @brief Release observer-owned transport resources. */
	virtual ~dp_health_observer() = default;

	/**
	 * @brief Observe one DP Health response.
	 *
	 * @param child_pid Exact supervised DP process.
	 * @param rpc_timeout Positive per-call deadline.
	 * @return Complete Health response, or a socket, peer-identity or transport error.
	 */
	[[nodiscard]] virtual kinetum::common::status_or<kinetum::dataplane::v1::HealthResponse>
	observe(int child_pid, std::chrono::milliseconds rpc_timeout) = 0;
};

/**
 * @brief Production unary-gRPC DP Health observer.
 *
 * Each observation connects to the private socket and checks its peer PID
 * against the supervised child. The same connected descriptor backs the
 * generated stub for the bounded call.
 */
class grpc_dp_health_observer final : public dp_health_observer {
    public:
	/**
	 * @brief Construct a local-process Health observer for the configured DP socket.
	 *
	 * @param endpoint Private DP Unix endpoint shared with CP.
	 */
	explicit grpc_dp_health_observer(std::string endpoint);

	/**
	 * @brief Perform one bounded unary Health RPC.
	 *
	 * @param child_pid Exact supervised DP process.
	 * @param rpc_timeout Positive per-call deadline.
	 * @return Complete response on wire success, or the local admission or RPC error.
	 */
	[[nodiscard]] kinetum::common::status_or<kinetum::dataplane::v1::HealthResponse>
	observe(int child_pid, std::chrono::milliseconds rpc_timeout) override;

    private:
	std::string endpoint_;	///< DP socket used for each child-PID check and Health call.
};

/**
 * @brief Callback that verifies startup may continue before and after an RPC.
 *
 * Returning an error cancels the wait immediately. Photon uses this hook to
 * observe shutdown intent and reap any DP/CP child that exits during startup.
 */
using readiness_progress_check = std::function<kinetum::common::status()>;

/**
 * @brief Wait for one exact DP readiness state under a bounded policy.
 *
 * Only transport UNAVAILABLE/DEADLINE_EXCEEDED and the gate's declared
 * pre-state are retried. Application-level Health errors, unknown states,
 * terminal states, skipped phases, regressions, and progress-check failures are
 * terminal. One caller-owned monotonic clock measures the overall deadline
 * and retry waits; each gRPC attempt is capped to the remaining budget.
 *
 * @param observer Single-owner Health observation source.
 * @param child_pid Expected identity on the connected local socket.
 * @param gate Exact ordered gate to satisfy.
 * @param policy Coherent per-RPC, polling, and overall timing policy.
 * @param clock Monotonic timing dependency retained through the complete wait.
 * @param progress_check Optional child-liveness/cancellation check. An empty
 *        callback means no external cancellation source.
 * @return Exact target readiness identity, or the first terminal,
 *         cancellation, liveness, policy, or DEADLINE_EXCEEDED result.
 *
 * @par Thread Safety
 * One startup thread owns the wait and observer. The callback owns any
 * synchronization needed for state it reads.
 *
 * @par Performance
 * Cold startup path. This function performs gRPC, protobuf, string, and sleep
 * operations and must never execute on a packet worker.
 */
[[nodiscard]] kinetum::common::status_or<kinetum::common::dataplane_health_identity>
wait_for_exact_readiness(dp_health_observer &observer, int child_pid, readiness_gate gate,
			 const readiness_wait_policy &policy, readiness_clock &clock,
			 const readiness_progress_check &progress_check = {});

}  // namespace kinetum::photon
