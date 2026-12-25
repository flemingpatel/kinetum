// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_local_packet.cpp
 * @brief Verify local receipt, FIFO, epoch and reclamation ownership with the real worker roles.
 * @author Fleming Patel
 */

#include <array>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <memory>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <sys/mman.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include "src/dp/epoch/worker_epoch_ledger.hpp"
#include "src/dp/local_packet.hpp"
#include "src/dp/worker_packet_staging.hpp"
#include "tests/numa_test_support.hpp"
#include "tests/worker_telemetry_test_fixture.hpp"

namespace kinetum::dp
{
namespace
{
static_assert(!std::is_convertible_v<local_packet *, packet_record *>);
static_assert(!std::is_invocable_v<decltype(&packet_epoch_input_staging::commit_active), packet_epoch_input_staging &,
				   uint32_t, local_packet *>);
constexpr int EXPECTED_HANDOFF_FAULT = 86;  ///< Identifies termination at the specific injected transfer.

/** @brief Give only a deliberately malformed callback return the expected child exit status. */
void arm_transfer_fault() noexcept
{
	std::set_terminate([] { std::_Exit(EXPECTED_HANDOFF_FAULT); });
}

/** @brief Native buffer witnesses and explicit accepted-prefix behavior for a single worker. */
struct test_queues {
	/** @brief Map one independently protectable page for each received buffer. */
	test_queues()
	{
		const auto page = ::sysconf(_SC_PAGESIZE);
		if (page <= 0) {
			throw std::runtime_error("test requires the system page size");
		}
		page_size = static_cast<std::size_t>(page);
		void *mapping =
			::mmap(nullptr, 3u * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (mapping == MAP_FAILED) {
			throw std::runtime_error("native receipt test mapping failed");
		}
		pages = static_cast<uint8_t *>(mapping);
	}
	test_queues(const test_queues &) = delete;
	test_queues &operator=(const test_queues &) = delete;
	/** @brief Reclaim the mapping, including any pages already made inaccessible at TX. */
	~test_queues()
	{
		(void)::munmap(pages, 3u * page_size);
	}
	/** @param index Original packet ordinal. @return Its independently protected range. */
	[[nodiscard]] uint8_t *page(uint16_t index) const noexcept
	{
		return pages + index * page_size;
	}

	uint8_t *pages{nullptr};       ///< Three native buffers in independent virtual pages.
	std::size_t page_size{0u};     ///< Length and stride of each mapping.
	uint16_t accepted{0u};	       ///< TX prefix consumed by the queue.
	uint16_t checked{0u};	       ///< Suffix population verified by storage.
	uint16_t released{0u};	       ///< Suffix population retired by storage.
	bool valid_observation{true};  ///< Transfer and callback order agreed with the configured queue.
	bool change_start{false};      ///< Change the first refused view at constant length.
	bool move_storage{false};      ///< Shift the provider's live range without changing the submitted receipt.
	std::array<uint16_t, 3> offsets{1u, 1u, 1u};  ///< Current data offset of each provider buffer.
	bool suffix_dirty{false};		      ///< Publish an ownership witness beyond the returned RX prefix.

	/**
	 * @param state Test queue owner.
	 * @param[out] out Requested output slots, already clear on entry.
	 * @param capacity Four for the populated poll, one for its empty successor.
	 * @return Transfers and rejections for this request.
	 */
	static kinetum_packet_rx_burst_result receive(void *state, kinetum_packet_native_view *out,
						      uint16_t capacity) noexcept
	{
		auto &owner = *static_cast<test_queues *>(state);
		if (capacity == 1u) {
			owner.valid_observation &= out[0].handle == nullptr && out[0].data_start == nullptr &&
						   out[0].length == 0u;
			return {};
		}
		if (capacity != 4u) {
			owner.valid_observation = false;
			return {};
		}
		for (uint16_t i = 0u; i < 3u; ++i) {
			out[i] = {owner.page(i), owner.page(i) + 1u, 60u, 0u};
		}
		if (owner.suffix_dirty) {
			out[3].length = 1u;
			arm_transfer_fault();
		}
		return {3u, 1u};
	}
	/**
	 * @param state Queue specifying the acceptance boundary.
	 * @param views Borrowed FIFO offer. Each accepted buffer page becomes inaccessible before return.
	 * @param count Number of offered views.
	 * @return Configured accepted prefix.
	 */
	static uint16_t transmit(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
	{
		auto &owner = *static_cast<test_queues *>(state);
		if (count != 3u) {
			owner.valid_observation = false;
			return 0u;
		}
		for (uint16_t i = 0u; i < count; ++i) {
			owner.valid_observation &= views[i].handle == owner.page(i) &&
						   views[i].data_start == owner.page(i) + 1u;
			if (i < owner.accepted) {
				if (::mprotect(owner.page(i), owner.page_size, PROT_NONE) != 0) {
					std::terminate();
				}
			}
		}
		if (owner.change_start || owner.move_storage) {
			owner.offsets[owner.accepted] = 2u;
		}
		if (owner.change_start) {
			// Deliberately violate the provider's borrowed-array contract in this death test.
			const_cast<kinetum_packet_native_view &>(views[owner.accepted]).data_start =
				owner.page(owner.accepted) + 2u;
			arm_transfer_fault();
		}
		return owner.accepted;
	}
	/**
	 * @param state Original storage owner.
	 * @param views Retained suffix.
	 * @param count Number of views still owned by storage.
	 * @return One if each original data start and length agrees.
	 */
	static uint8_t verify(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
	{
		auto &owner = *static_cast<test_queues *>(state);
		owner.checked = count;
		if (owner.change_start) {
			// A changed receipt must fail before the worker consults storage.
			std::_Exit(EXIT_SUCCESS);
		}
		for (uint16_t i = 0u; i < count; ++i) {
			const auto *original = owner.page(static_cast<uint16_t>(owner.accepted + i));
			if (views[i].handle != original ||
			    views[i].data_start != original + owner.offsets[owner.accepted + i] ||
			    views[i].length != 60u) {
				if (owner.move_storage) {
					arm_transfer_fault();
				}
				return 0u;
			}
		}
		return 1u;
	}
	/** @param state Original storage owner. @param count Number of verified buffers being reclaimed. */
	static void release(void *state, const kinetum_packet_native_view *, uint16_t count) noexcept
	{
		auto &owner = *static_cast<test_queues *>(state);
		if (owner.move_storage) {
			std::_Exit(EXIT_SUCCESS);  // A failed verification cannot authorize release.
		}
		owner.valid_observation &= owner.checked == count && owner.released == 0u;
		owner.released = count;
	}
};

/** @param queues Backing allocations and transfer observations. @return The fixture's original storage domain. */
kinetum_packet_storage_domain_operations storage_operations(test_queues &queues)
{
	kinetum_packet_storage_domain_operations storage{};
	storage.state = &queues;
	storage.acquire_burst = [](void *, packet_record **, uint16_t) noexcept -> uint16_t { return 0u; };
	storage.clone_writable = [](void *, const packet_record *) noexcept -> packet_record * { return nullptr; };
	storage.copy_origins_burst = [](void *, const kinetum_packet_origin_view *, packet_record **,
					uint16_t) noexcept -> uint16_t { return 0u; };
	storage.release_burst = [](void *, packet_record *const *, uint16_t) noexcept { std::terminate(); };
	storage.observe_statistics = [](void *, kinetum_provider_storage_observation *,
					kinetum_provider_diagnostic *) noexcept {
		return KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION;
	};
	storage.capabilities = packet_storage_capabilities::CURRENT_CPU_RECORD_REQUIRED;
	storage.maximum_packet_length = 1500u;
	storage.domain_index = 2u;
	storage.generation = 1u;
	return storage;
}

/** @tparam index Queue pair's buffer. @param storage Common allocation owner.
 * @return A synchronous grant which only maps and releases this pair's view.
 */
template <uint16_t index>
kinetum_packet_native_storage_operations queue_grant(const kinetum_packet_storage_domain_operations &storage)
{
	return {
		.owner = &storage,
		.verify = [](void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept -> uint8_t {
			auto &owner = *static_cast<test_queues *>(state);
			return count == 1u && views[0].handle == owner.page(index) &&
			       views[0].data_start == owner.page(index) + 1u;
		},
		.release =
			[](void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept {
				auto &owner = *static_cast<test_queues *>(state);
				owner.valid_observation &= count == 1u && views[0].handle == owner.page(index);
				++owner.released;
			},
		.map_writable = [](void *state, const kinetum_packet_native_view *views, uint16_t count,
				   uint8_t **bytes) noexcept -> uint8_t {
			auto &owner = *static_cast<test_queues *>(state);
			if (count != 1u || views[0].handle != owner.page(index)) {
				return 0u;
			}
			bytes[0] = owner.page(index) + 1u;
			return 1u;
		},
	};
}

/** @param queues Provider with the specified acceptance and corruption behavior.
 * @param future Admit into the inert role and promote it before service.
 */
void exercise_transfer(test_queues &queues, bool future)
{
	const auto node = test::required_memory_numa_node();
	constexpr std::array<packet_work_key, 2> KEYS{{
		{0u, packet_work_phase::RX_DELIVER, {}},
		{1u, packet_work_phase::EXECUTE, {}},
	}};
	constexpr std::array<uint8_t, 2> LOCAL{1u, 1u};
	const std::array<worker_packet_staging_domain, 1> domains{{{2u, 4u, 4u, KEYS, LOCAL}}};
	auto staging = worker_packet_staging::create(domains, node);
	ASSERT_TRUE(staging.is_ok());
	auto ledger = worker_epoch_ledger::create(0u, 1u, 8u, node);
	ASSERT_TRUE(ledger.is_ok());
	test::worker_telemetry_test_owner counters;
	auto channel = worker_telemetry_channel::create(0u, 0u, node, node);
	ASSERT_TRUE(channel.is_ok());
	counters.channel = std::move(channel).value();
	constexpr std::array<uint32_t, 2> INDICES{0u, 1u};
	auto telemetry = worker_runtime_telemetry::create(1u, 0u, node, INDICES, INDICES, 1000u, *counters.channel);
	ASSERT_TRUE(telemetry.is_ok());
	counters.telemetry = std::move(telemetry).value();
	counters.telemetry->bind_bootstrap_epoch(1u, 1u);
	auto &credits = *ledger.value();
	credits.bind_bootstrap_epoch(1u);
	auto &role = staging.value()->domains().front();
	auto storage = storage_operations(queues);
	const kinetum_packet_native_storage_operations owner{&storage, test_queues::verify, test_queues::release,
							     nullptr};
	kinetum_packet_rx_burst_operations rx{};
	rx.state = &queues;
	rx.logical_port = 1u;
	rx.receive_burst = [](void *, packet_record **, uint16_t) noexcept { return kinetum_packet_rx_burst_result{}; };
	rx.receive_native = test_queues::receive;
	rx.native_storage = &owner;
	rx.maximum_burst = 4u;
	rx.request_multiple = 1u;
	kinetum_packet_tx_burst_operations tx{};
	tx.state = &queues;
	tx.transmit_burst = [](void *, packet_record *const *, uint16_t) noexcept -> uint16_t { return 0u; };
	tx.flush = [](void *) noexcept {};
	tx.maybe_flush = [](void *) noexcept -> uint8_t { return 0u; };
	tx.transmit_native = test_queues::transmit;
	tx.native_storage = &owner;
	tx.maximum_burst = 4u;
	ASSERT_TRUE(kinetum_provider_packet_storage_operations_are_valid(&storage));
	ASSERT_TRUE(kinetum_provider_rx_operations_are_valid(&rx));
	ASSERT_TRUE(kinetum_provider_tx_operations_are_valid(&tx));
	std::array<local_packet, 8> slots{};
	std::array<local_packet *, 8> free{};
	const worker_packet_input_binding binding{.rx_stream = 0u,
						  .domain = 2u,
						  .rx = &rx,
						  .representation = worker_packet_representation::DIRECT_NATIVE,
						  .tx_stream = 1u,
						  .tx = &tx,
						  .tx_counter = 1u,
						  .storage = &owner};
	local_packet_pool pool(storage, role, credits, *counters.telemetry, slots, free, {}, 0u);
	if (future) {
		ASSERT_TRUE(counters.telemetry->reserve_target_epoch(1u, 2u).is_ok());
		credits.bind_future_epoch(2u);
		credits.advance_source_epoch(2u);
	}
	const auto epoch = credits.source_epoch();
	ASSERT_TRUE(future ? role.reserve_future(4u) : role.reserve_active(4u));
	uint64_t bytes = 0u;
	const auto result = pool.receive(
		binding, {.epoch = epoch, .timestamp = 10u, .key = 0u, .capacity = 4u, .future = future}, bytes);
	EXPECT_EQ(result.transferred_count, 3u);
	if (queues.suffix_dirty) {
		std::_Exit(EXIT_SUCCESS);
	}
	EXPECT_EQ(result.rejected_count, 1u);
	EXPECT_EQ(bytes, 180u);
	if (future) {
		role.release_future_reservation(1u);
		EXPECT_TRUE(role.active_empty());
		role.rotate_after_activation();
		credits.promote_future_epoch(epoch);
		counters.telemetry->activate_target_epoch(1u, epoch, 2u);
		runtime_telemetry_bank_token token{};
		ASSERT_TRUE(counters.channel->take_completed(token));
		counters.telemetry->complete_aggregation(token);
		counters.telemetry->mark_epoch_aggregated(1u);
		ASSERT_TRUE(counters.telemetry->retire_epoch(1u, epoch).has_value());
		ASSERT_TRUE(counters.channel->take_returned(token));
		counters.telemetry->accept_returned(token);
	} else {
		role.release_active_reservation(1u);
	}
	std::array<packet_record *, 4> records{};
	std::array<local_packet *, 4> local{};
	role.service_active(records, local, [&](const packet_work_key &key, auto prefix) noexcept {
		if constexpr (std::is_same_v<decltype(prefix), std::span<local_packet *const>>) {
			queues.valid_observation &= key == KEYS[0];
			for (auto *packet : prefix) {
				queues.valid_observation &= packet->timestamp_ns == 10u && packet->epoch == epoch;
			}
			pool.transmit(binding, prefix, 1u);
		} else {
			std::terminate();
		}
	});
	if (queues.change_start || queues.move_storage) {
		std::_Exit(EXIT_SUCCESS);
	}
	EXPECT_TRUE(pool.empty());
	EXPECT_TRUE(credits.empty());
	EXPECT_TRUE(role.empty());
	EXPECT_EQ(queues.checked, 3u - queues.accepted);
	EXPECT_EQ(queues.released, 3u - queues.accepted);
	ASSERT_TRUE(role.reserve_active());
	const auto empty = pool.receive(
		binding, {.epoch = epoch, .timestamp = 11u, .key = 0u, .capacity = 1u, .future = false}, bytes);
	EXPECT_EQ(empty.transferred_count, 0u);
	EXPECT_EQ(empty.rejected_count, 0u);
	EXPECT_TRUE(queues.valid_observation);
	EXPECT_EQ(bytes, 0u);
	role.release_active_reservation();
	ASSERT_TRUE(counters.telemetry->preflight_shutdown(epoch));
	counters.telemetry->publish_shutdown(epoch, 12u);
	runtime_telemetry_bank_token token{};
	ASSERT_TRUE(counters.channel->take_completed(token));
	auto bank = counters.telemetry->completed_bank(token);
	if (bank.is_ok() && bank->stages.size() == 2u && bank->streams.size() == 2u) {
		EXPECT_EQ(bank->stages[1].out_packets, queues.accepted);
		EXPECT_EQ(bank->stages[1].dropped_packets, 3u - queues.accepted);
		EXPECT_EQ(bank->streams[1].packets, queues.accepted);
		EXPECT_EQ(bank->streams[1].bytes, queues.accepted * 60u);
		EXPECT_EQ(bank->streams[1].rejected_packets, 3u - queues.accepted);
		EXPECT_EQ(bank->engine.dropped_packets, 3u - queues.accepted);
	} else {
		ADD_FAILURE() << "native forwarding did not publish the expected stage and stream populations";
	}
	counters.telemetry->complete_aggregation(token);
	counters.telemetry->mark_epoch_aggregated(epoch);
	EXPECT_FALSE(counters.telemetry->retire_epoch(epoch, 0u).has_value());
}
}  // namespace

/** @brief Every accepted prefix and both source roles conserve receipts, reservations and credits. */
TEST(local_packet_pool, complete_and_partial_transfers_preserve_original_storage)
{
	for (const bool future : {false, true}) {
		for (uint16_t accepted = 0u; accepted <= 3u; ++accepted) {
			test_queues queues;
			queues.accepted = accepted;
			exercise_transfer(queues, future);
		}
	}
}

/** @brief Independent queue pairs share capacity while each maps and retires through its own grant. */
TEST(local_packet_pool, separate_native_grants_share_one_allocation_domain)
{
	const auto node = test::required_memory_numa_node();
	constexpr std::array<packet_work_key, 2> KEYS{
		{{0u, packet_work_phase::RX_DELIVER, {}}, {1u, packet_work_phase::RX_DELIVER, {}}}};
	constexpr std::array<uint8_t, 2> LOCAL{1u, 1u};
	const std::array<worker_packet_staging_domain, 1> domains{{{2u, 2u, std::nullopt, KEYS, LOCAL}}};
	auto staging = worker_packet_staging::create(domains, node);
	ASSERT_TRUE(staging.is_ok());
	auto &role = staging.value()->domains().front();
	auto ledger = worker_epoch_ledger::create(0u, 1u, 2u, node);
	ASSERT_TRUE(ledger.is_ok());
	ledger.value()->bind_bootstrap_epoch(1u);
	auto counters = test::worker_telemetry_test_owner::create(0u, 1u, node, {});
	ASSERT_TRUE(counters.is_ok());
	counters.value()->telemetry->bind_bootstrap_epoch(1u, 1u);
	test_queues queues;
	auto storage = storage_operations(queues);
	const std::array grants{queue_grant<0>(storage), queue_grant<1>(storage)};
	std::array<local_packet, 2> slots{};
	std::array<local_packet *, 2> free{};
	local_packet_pool pool(storage, role, *ledger.value(), *counters.value()->telemetry, slots, free, {}, 0u);
	// Both receivers transfer their only view before either key is serviced.
	for (std::size_t index = 0u; index < grants.size(); ++index) {
		const auto i = static_cast<uint16_t>(index);
		kinetum_packet_rx_burst_operations rx{};
		rx.state = queues.page(i);
		rx.logical_port = i;
		rx.maximum_burst = 1u;
		rx.request_multiple = 1u;
		rx.receive_burst = [](void *, packet_record **, uint16_t) noexcept {
			return kinetum_packet_rx_burst_result{};
		};
		rx.native_storage = &grants[i];
		rx.receive_native = [](void *state, kinetum_packet_native_view *views, uint16_t) noexcept {
			views[0] = {state, static_cast<uint8_t *>(state) + 1u, 60u, 0u};
			return kinetum_packet_rx_burst_result{1u, 0u};
		};
		ASSERT_TRUE(kinetum_provider_rx_operations_are_valid(&rx));
		const worker_packet_input_binding input{.rx_stream = i,
							.domain = 2u,
							.rx = &rx,
							.representation =
								worker_packet_representation::MAPPED_NATIVE_VIEW,
							.storage = &grants[i]};
		ASSERT_TRUE(role.reserve_active());
		uint64_t bytes = 0u;
		EXPECT_EQ(pool.receive(input, {.epoch = 1u, .timestamp = 7u, .key = i, .capacity = 1u, .future = false},
				       bytes)
				  .transferred_count,
			  1u);
		EXPECT_EQ(bytes, 60u);
	}
	std::array<packet_record *, 2> records{};
	std::array<local_packet *, 2> local{};
	role.service_active(records, local, [&](const packet_work_key &key, auto packets) noexcept {
		if constexpr (std::is_same_v<decltype(packets), std::span<local_packet *const>>) {
			const auto i = static_cast<uint16_t>(key.stage_instance_index);
			pool.map(grants[i], packets);
			queues.valid_observation &= packets.size() == 1u &&
						    packets.front()->data == queues.page(i) + 1u;
			pool.drop(grants[i], *packets.front(), 0u);
		} else {
			std::terminate();
		}
	});
	pool.flush_drops();
	EXPECT_TRUE(queues.valid_observation);
	EXPECT_EQ(queues.released, 2u);
	EXPECT_TRUE(pool.empty());
	EXPECT_TRUE(role.empty());
	EXPECT_TRUE(ledger.value()->empty());
}

/** @brief Reject a changed refused range and a populated unused RX slot before normal teardown. */
TEST(local_packet_pool, malformed_foreign_results_fail_at_the_transfer)
{
	test_queues changed;
	changed.accepted = 1u;
	changed.change_start = true;
	EXPECT_EXIT(exercise_transfer(changed, false), ::testing::ExitedWithCode(EXPECTED_HANDOFF_FAULT), "");
	test_queues moved;
	moved.accepted = 1u;
	moved.move_storage = true;
	EXPECT_EXIT(exercise_transfer(moved, false), ::testing::ExitedWithCode(EXPECTED_HANDOFF_FAULT), "");
	test_queues dirty;
	dirty.suffix_dirty = true;
	EXPECT_EXIT(exercise_transfer(dirty, false), ::testing::ExitedWithCode(EXPECTED_HANDOFF_FAULT), "");
}
}  // namespace kinetum::dp
