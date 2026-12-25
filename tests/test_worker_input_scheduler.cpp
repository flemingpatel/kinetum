// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_worker_input_scheduler.cpp
 * @brief Exact input binding, NUMA ownership, and carried-allowance lifecycle tests.
 * @author Fleming Patel
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <string>

#include "src/dp/worker_packet_staging.hpp"
#include "src/dp/worker_input_scheduler.hpp"
#include "src/provider/compiled_provider_topology.hpp"
#include "src/quark/host_probe.hpp"
#include "tests/packet_staging_test_harness.hpp"

namespace kinetum::dp
{
namespace
{

/** @brief One cold RX stream with a real queue row and stable identity for domain binding. */
struct test_rx_stream {
	/**
	 * @param id Distinct stream name used in binding diagnostics.
	 * @param multiple Required request granularity on this queue.
	 */
	test_rx_stream(const char *id, uint16_t multiple)
	{
		facts.io_stream_id = id;
		facts.rx_storage_domain_index = 0u;
		queue.state = &facts;
		queue.receive_burst = [](void *, packet_record **, uint16_t) noexcept -> packet_rx_burst_result {
			return {};
		};
		queue.maximum_burst = 64u;
		queue.request_multiple = multiple;
	}

	provider::compiled_provider_io_stream facts;  ///< Compiled input for worker zero unless reassigned.
	packet_rx_burst_operations queue{};	      ///< Queue operations borrowed during binding.
};

/** @brief Require real allocatable NUMA evidence before constructing worker state. */
class WorkerInputSchedulerTest : public ::testing::Test {
    protected:
	/** @brief Resolve one process-available memory node; unavailable proof fails the test. */
	void SetUp() override
	{
		const auto host = quark::probe_host();
		ASSERT_TRUE(host.valid);
		ASSERT_FALSE(host.memory_numa_nodes.empty());
		numa_node_ = host.memory_numa_nodes.front();
	}
	int32_t numa_node_{-1};	 ///< Exact host memory node proved by SetUp.
};

}  // namespace

/** @brief Invalid identities, quanta, ordering, and NUMA input reject before allocation. */
TEST(worker_input_scheduler, malformed_bindings_reject)
{
	constexpr worker_input_binding VALID{{worker_input_kind::RX_STREAM, 0u}, 64u};
	EXPECT_FALSE(worker_input_scheduler::create({}, -1).is_ok());
	const std::array<worker_input_binding, 5> invalid{{
		{{static_cast<worker_input_kind>(0u), 0u}, 64u},
		{{worker_input_kind::RX_STREAM, std::numeric_limits<uint32_t>::max()}, 64u},
		{{worker_input_kind::RX_STREAM, 0u}, 0u},
		{{worker_input_kind::RX_STREAM, 0u}, 65u},
		{{static_cast<worker_input_kind>(3u), 0u}, 64u},
	}};
	for (const auto &binding : invalid) {
		EXPECT_FALSE(worker_input_scheduler::create({&binding, 1u}, 0).is_ok());
	}
	const std::array<worker_input_binding, 2> duplicate{VALID, VALID};
	EXPECT_FALSE(worker_input_scheduler::create(duplicate, 0).is_ok());
	const std::array<worker_input_binding, 2> reversed{{{{worker_input_kind::BOUNDARY, 0u}, 64u}, VALID}};
	EXPECT_FALSE(worker_input_scheduler::create(reversed, 0).is_ok());
}

/** @brief Every legal maximum and divisor selects the largest request that fits both limits. */
TEST_F(WorkerInputSchedulerTest, receive_sizes_respect_queue_allowance_and_storage)
{
	constexpr std::array<packet_work_key, 1> KEYS{{{0u, packet_work_phase::RX_DELIVER, {}}}};
	const std::array<worker_packet_staging_domain, 1> DOMAINS{{{0u, 64u, std::nullopt, KEYS}}};
	auto storage = worker_packet_staging::create(DOMAINS, numa_node_);
	ASSERT_TRUE(storage.is_ok()) << storage.error().message();
	const auto &staging = storage.value()->domains().front();
	const common::compiled_transition_worker worker{};
	const provider::compiled_packet_storage_domain domain{};
	test_rx_stream input("input", 1u);
	for (uint16_t maximum = 1u; maximum <= 64u; ++maximum) {
		input.queue.maximum_burst = maximum;
		for (uint16_t multiple = 1u; multiple <= maximum; ++multiple) {
			if (maximum % multiple != 0u) {
				continue;
			}
			rx_domain_binding binding;
			input.queue.request_multiple = multiple;
			const auto sizes = binding.bind(worker, domain, input.facts, input.queue, staging);
			ASSERT_TRUE(sizes.is_ok()) << sizes.error().message();
			for (uint16_t limit = 0; limit <= 64u; ++limit) {
				const auto expected = std::min(maximum, limit) / multiple * multiple;
				EXPECT_EQ(sizes.value().fit(maximum, limit), expected);
				EXPECT_EQ(sizes.value().fit(limit, std::numeric_limits<std::size_t>::max()), expected);
			}
		}
	}
}

/** @brief Only inputs of the same worker and storage domain must agree on request granularity. */
TEST_F(WorkerInputSchedulerTest, rx_domain_checks_peer_multiples_and_per_stream_protection)
{
	constexpr std::array<packet_work_key, 2> KEYS{
		{{0u, packet_work_phase::RX_DELIVER, {}}, {1u, packet_work_phase::RX_DELIVER, {}}}};
	const std::array<worker_packet_staging_domain, 3> DOMAINS{{
		{0u, 16u, 16u, KEYS},
		{1u, 16u, 16u, KEYS},
		{2u, 4u, std::nullopt, KEYS},
	}};
	auto storage = worker_packet_staging::create(DOMAINS, numa_node_);
	ASSERT_TRUE(storage.is_ok()) << storage.error().message();
	const auto staging = storage.value()->domains();
	common::compiled_transition_worker worker;
	worker.worker_id = "worker_a";
	provider::compiled_packet_storage_domain domain;
	domain.storage_domain_id = "pool_a";
	test_rx_stream first("left", 8u);
	test_rx_stream second("right", 1u);
	second.queue.maximum_burst = 16u;
	second.facts.io_stream_index = 1u;
	second.facts.stage_instance_index = 1u;
	ASSERT_EQ(first.queue.receive_burst, second.queue.receive_burst);
	for (const bool reverse : {false, true}) {
		rx_domain_binding binding;
		const auto &a = reverse ? second : first;
		const auto &b = reverse ? first : second;
		ASSERT_TRUE(binding.bind(worker, domain, a.facts, a.queue, staging[0]).is_ok());
		const auto conflict = binding.bind(worker, domain, b.facts, b.queue, staging[0]);
		ASSERT_FALSE(conflict.is_ok());
		for (const auto *name : {"worker_a", "pool_a", "left", "right", "(8)", "(1)"}) {
			EXPECT_NE(conflict.error().message().find(name), std::string::npos);
		}
	}

	rx_domain_binding shared;
	const auto left = shared.bind(worker, domain, first.facts, first.queue, staging[0]);
	ASSERT_TRUE(left.is_ok());
	second.queue.request_multiple = 8u;
	second.facts.admission_reserve = 8u;
	const auto right = shared.bind(worker, domain, second.facts, second.queue, staging[0]);
	ASSERT_TRUE(right.is_ok());
	EXPECT_EQ(left.value().fit(64u, staging[0].active_available()), 16u);
	EXPECT_EQ(right.value().fit(16u, staging[0].future_available(second.facts.admission_reserve)), 8u);
	for (const uint32_t reserve : {9u, 16u, UINT32_MAX}) {
		second.facts.admission_reserve = reserve;
		const auto denied = shared.bind(worker, domain, second.facts, second.queue, staging[0]);
		ASSERT_FALSE(denied.is_ok());
		EXPECT_NE(denied.error().message().find("right active"), std::string::npos);
	}

	second.facts.admission_reserve = 0u;
	second.queue.request_multiple = 1u;
	rx_domain_binding other_domain;
	domain.storage_domain_index = 1u;
	second.facts.rx_storage_domain_index = 1u;
	EXPECT_TRUE(other_domain.bind(worker, domain, second.facts, second.queue, staging[1]).is_ok());
	rx_domain_binding tiny;
	domain.storage_domain_index = 2u;
	first.facts.rx_storage_domain_index = 2u;
	EXPECT_FALSE(tiny.bind(worker, domain, first.facts, first.queue, staging[2]).is_ok());
	second.facts.rx_storage_domain_index = 2u;
	EXPECT_TRUE(tiny.bind(worker, domain, second.facts, second.queue, staging[2]).is_ok());

	auto other_storage = worker_packet_staging::create(std::span(DOMAINS).first(1u), numa_node_);
	ASSERT_TRUE(other_storage.is_ok()) << other_storage.error().message();
	rx_domain_binding other_worker;
	worker.worker_index = 1u;
	worker.worker_id = "worker_b";
	domain.storage_domain_index = 0u;
	second.facts.worker_index = 1u;
	second.facts.rx_storage_domain_index = 0u;
	EXPECT_TRUE(
		other_worker.bind(worker, domain, second.facts, second.queue, other_storage.value()->domains().front())
			.is_ok());
}

/** @brief A blocked grouped input preserves its turn while DATA can still claim one slot. */
TEST_F(WorkerInputSchedulerTest, blocked_receive_allows_data_and_short_work_clears_carry)
{
	constexpr std::array<packet_work_key, 2> KEYS{
		{{0u, packet_work_phase::RX_DELIVER, {}}, {1u, packet_work_phase::EXECUTE, {}}}};
	const std::array<worker_packet_staging_domain, 1> DOMAINS{{{0u, 16u, 16u, KEYS}}};
	auto storage = worker_packet_staging::create(DOMAINS, numa_node_);
	ASSERT_TRUE(storage.is_ok()) << storage.error().message();
	auto &staging = storage.value()->domains().front();
	test::packet_staging_cleanup cleanup(*storage.value());
	test_rx_stream input("grouped", 8u);
	input.queue.maximum_burst = 16u;
	rx_domain_binding binding;
	const auto sizes = binding.bind({}, {}, input.facts, input.queue, staging);
	ASSERT_TRUE(sizes.is_ok()) << sizes.error().message();
	const std::array<worker_input_binding, 2> bindings{{
		{{worker_input_kind::RX_STREAM, 0u}, input.queue.maximum_burst},
		{{worker_input_kind::BOUNDARY, 0u}, 1u},
	}};
	auto scheduler = worker_input_scheduler::create(bindings, numa_node_);
	ASSERT_TRUE(scheduler.is_ok()) << scheduler.error().message();
	ASSERT_TRUE(staging.reserve_active(15u));
	uint32_t received = 0u;
	uint32_t boundary = 0u;
	/** @brief Simulate rejected RX work and a one-slot DATA transfer sharing the same staging capacity. */
	const auto visit = [&](const worker_input_endpoint &endpoint, uint16_t allowance) noexcept {
		if (endpoint.kind == worker_input_kind::BOUNDARY) {
			if (staging.reserve_active()) {
				++boundary;
				staging.release_active_reservation();
				return algo::service_result{1u, algo::service_disposition::RETAINED};
			}
			return algo::service_result{0u, algo::service_disposition::RETAINED};
		}
		const auto grant = sizes.value().fit(allowance, staging.active_available());
		if (grant == 0u) {
			return algo::service_result{0u, algo::service_disposition::RETAINED};
		}
		if (!staging.reserve_active(grant)) {
			ADD_FAILURE() << "legal RX grant exceeds staging capacity";
			return algo::service_result{};
		}
		// Model provider-owned rejections. They spend service allowance but retain no slot.
		staging.release_active_reservation(grant);
		++received;
		if (received == 1u) {
			EXPECT_EQ(grant, 8u);
			return algo::service_result{grant, algo::service_disposition::RETAINED};
		}
		if (received == 2u) {
			EXPECT_EQ(allowance, 8u);
			return algo::service_result{3u, algo::service_disposition::YIELDED};
		}
		EXPECT_EQ(allowance, 16u);
		return algo::service_result{};
	};
	scheduler.value()->service(visit);
	EXPECT_EQ(received, 0u);
	EXPECT_EQ(boundary, 1u);
	staging.release_active_reservation(7u);
	scheduler.value()->service(visit);
	EXPECT_EQ(received, 1u);
	staging.release_active_reservation(8u);
	ASSERT_TRUE(staging.activation_ready());
	staging.rotate_after_activation();
	scheduler.value()->service(visit);
	EXPECT_EQ(received, 2u);
	scheduler.value()->service(visit);
	EXPECT_EQ(received, 3u);
	EXPECT_TRUE(staging.empty());
}

/** @brief Input-free workers retain a valid owner and perform no admission call. */
TEST_F(WorkerInputSchedulerTest, empty_schedule_performs_no_service)
{
	auto owner_or = worker_input_scheduler::create({}, numa_node_);
	ASSERT_TRUE(owner_or.is_ok()) << owner_or.error().message();
	uint32_t calls = 0u;
	owner_or.value()->service([&](const worker_input_endpoint &, uint16_t) noexcept {
		++calls;
		return algo::service_result{};
	});
	EXPECT_EQ(calls, 0u);
}

/** @brief RX and boundary ordinals share fair admission without losing their distinct namespaces. */
TEST_F(WorkerInputSchedulerTest, mixed_inputs_preserve_identity_and_exact_burst_limits)
{
	constexpr std::array<worker_input_binding, 3> BINDINGS{{
		{{worker_input_kind::RX_STREAM, 0u}, 4u},
		{{worker_input_kind::RX_STREAM, 1u}, 7u},
		{{worker_input_kind::BOUNDARY, 0u}, 3u},
	}};
	auto owner_or = worker_input_scheduler::create(BINDINGS, numa_node_);
	ASSERT_TRUE(owner_or.is_ok()) << owner_or.error().message();
	std::array<uint32_t, 3> totals{};
	for (uint32_t turn = 0u; turn < 140u; ++turn) {
		uint16_t capacity = 1u;
		owner_or.value()->service([&](const worker_input_endpoint &input, uint16_t offered) noexcept {
			const uint32_t index = input.kind == worker_input_kind::RX_STREAM ? input.ordinal : 2u;
			EXPECT_EQ(input.kind, BINDINGS[index].endpoint.kind);
			EXPECT_EQ(input.ordinal, BINDINGS[index].endpoint.ordinal);
			EXPECT_LE(offered, BINDINGS[index].quantum);
			const uint16_t accepted = std::min(capacity, offered);
			capacity = static_cast<uint16_t>(capacity - accepted);
			totals[index] += accepted;
			return algo::service_result{accepted, algo::service_disposition::RETAINED};
		});
		EXPECT_EQ(capacity, 0u);
	}
	EXPECT_EQ(totals, (std::array<uint32_t, 3>{40u, 70u, 30u}));
}

/** @brief Role rotation and STOP cannot let allowance bookkeeping own, execute, or erase staged values. */
TEST_F(WorkerInputSchedulerTest, carried_allowance_survives_role_swap_and_retires_on_stop)
{
	constexpr std::array<worker_input_binding, 2> BINDINGS{{
		{{worker_input_kind::RX_STREAM, 0u}, 8u},
		{{worker_input_kind::BOUNDARY, 0u}, 8u},
	}};
	auto owner_or = worker_input_scheduler::create(BINDINGS, numa_node_);
	ASSERT_TRUE(owner_or.is_ok()) << owner_or.error().message();
	constexpr std::array<packet_work_key, 1> KEYS{{{0u, packet_work_phase::RX_DELIVER, {}}}};
	const std::array<worker_packet_staging_domain, 1> DOMAINS{{{0u, 8u, 8u, KEYS}}};
	std::array<packet_record, 32> records{};
	std::size_t next_record = 0u;
	std::array<uint16_t, 4> grants{};
	std::size_t grant_count = 0u;
	auto staging_or = worker_packet_staging::create(DOMAINS, numa_node_);
	ASSERT_TRUE(staging_or.is_ok()) << staging_or.error().message();
	auto &staging = staging_or.value()->domains().front();
	test::packet_staging_cleanup cleanup(*staging_or.value());
	test_rx_stream input("rotating", 4u);
	input.queue.maximum_burst = BINDINGS.front().quantum;
	rx_domain_binding binding;
	const auto sizes = binding.bind({}, {}, input.facts, input.queue, staging);
	ASSERT_TRUE(sizes.is_ok()) << sizes.error().message();
	for (uint32_t index = 0u; index < 4u; ++index) {
		ASSERT_TRUE(staging.reserve_active());
		auto &record = records[next_record++];
		record.metadata.epoch = 1u;
		staging.commit_active(0u, &record);
	}
	uint32_t active_epoch = 1u;
	uint32_t source_epoch = 1u;
	uint16_t source_remaining = 16u;
	bool stopping = false;
	uint16_t last_rx_allowance = 0u;
	/** @brief Stage only the legal prefix for the current source role. */
	const auto admit = [&](const worker_input_endpoint &endpoint, uint16_t allowance) noexcept {
		if (endpoint.kind == worker_input_kind::BOUNDARY || stopping) {
			return algo::service_result{};
		}
		last_rx_allowance = allowance;
		const bool future = source_epoch != active_epoch;
		const auto available = future ? staging.future_available() : staging.active_available();
		const auto requested = sizes.value().fit(allowance, available);
		if (grant_count >= grants.size()) {
			ADD_FAILURE() << "unexpected RX visit";
			return algo::service_result{};
		}
		grants[grant_count++] = requested;
		uint16_t admitted = 0u;
		while (admitted < std::min(requested, source_remaining)) {
			if (next_record == records.size()) {
				ADD_FAILURE() << "input fixture exhausted its authored packet records";
				break;
			}
			const bool reserved = future ? staging.reserve_future() : staging.reserve_active();
			if (!reserved) {
				break;
			}
			auto &record = records[next_record++];
			record.metadata.epoch = source_epoch;
			if (future) {
				staging.commit_future(0u, &record);
			} else {
				staging.commit_active(0u, &record);
			}
			++admitted;
		}
		source_remaining = static_cast<uint16_t>(source_remaining - admitted);
		return algo::service_result{admitted, admitted < requested ? algo::service_disposition::YIELDED :
									     algo::service_disposition::RETAINED};
	};
	owner_or.value()->service(admit);
	EXPECT_EQ(last_rx_allowance, 8u);
	std::array<uint64_t, 8> values{};
	/** @brief Observe exact packet epochs while resolving every dequeued capacity claim. */
	const auto consume = [&]() noexcept {
		std::array<packet_record *, 8> scratch{};
		std::size_t count = 0u;
		staging.service_active(scratch,
				       [&](const packet_work_key &key, std::span<packet_record *const> batch) noexcept {
					       EXPECT_EQ(key.phase, packet_work_phase::RX_DELIVER);
					       for (auto *record : batch) {
						       values[count++] = record->metadata.epoch;
						       staging.release_active_reservation();
					       }
				       });
		return count;
	};
	EXPECT_EQ(consume(), 8u);
	EXPECT_TRUE(std::all_of(values.begin(), values.end(), [](uint64_t epoch) { return epoch == 1u; }));
	source_epoch = 2u;
	source_remaining = 8u;
	owner_or.value()->service(admit);
	EXPECT_TRUE(staging.active_empty());
	EXPECT_FALSE(staging.future_empty());
	ASSERT_TRUE(staging.activation_ready());
	staging.rotate_after_activation();
	active_epoch = 2u;
	EXPECT_TRUE(staging.future_empty());
	stopping = true;
	owner_or.value()->service(admit);
	EXPECT_EQ(consume(), 8u);
	EXPECT_TRUE(std::all_of(values.begin(), values.end(), [](uint64_t epoch) { return epoch == 2u; }));
	EXPECT_TRUE(staging.empty());

	// STOP is terminal for this owner; only a newly constructed generation resumes RX.
	owner_or.value().reset();
	auto replacement_or = worker_input_scheduler::create(BINDINGS, numa_node_);
	ASSERT_TRUE(replacement_or.is_ok()) << replacement_or.error().message();
	stopping = false;
	source_remaining = 1u;
	replacement_or.value()->service(admit);
	EXPECT_EQ(last_rx_allowance, 8u);
	EXPECT_EQ(grants, (std::array<uint16_t, 4>{4u, 4u, 4u, 8u}));
}

}  // namespace kinetum::dp
