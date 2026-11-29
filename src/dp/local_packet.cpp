// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file local_packet.cpp
 * @brief Compact field storage and synchronous transfer of a worker-owned provider view.
 * @author Fleming Patel
 */

#include "src/dp/local_packet.hpp"

#include <algorithm>
#include <exception>
#include <memory>

#include "src/dp/epoch/worker_epoch_ledger.hpp"
#include "src/dp/worker_packet_staging.hpp"
#include "src/dp/worker_runtime_telemetry.hpp"

namespace kinetum::dp
{
local_packet_pool::local_packet_pool(const kinetum_packet_storage_domain_operations &owner,
				     packet_epoch_input_staging &staging, worker_epoch_ledger &ledger,
				     worker_runtime_telemetry &telemetry, std::span<local_packet> slots,
				     std::span<local_packet *> free, std::span<std::byte> fields,
				     std::size_t stride) noexcept
	: owner_(owner)
	, staging_(staging)
	, ledger_(ledger)
	, telemetry_(telemetry)
	, free_(free)
	, free_count_(slots.size())
{
	if (slots.empty() || slots.size() != free.size() ||
	    slots.size() != staging.active_capacity() + staging.future_capacity() ||
	    fields.size() / slots.size() != stride || fields.size() % slots.size() != 0u) {
		std::terminate();
	}
	for (std::size_t i = 0; i < slots.size(); ++i) {
		auto *slot = std::construct_at(&slots[i]);
		slot->fields = stride == 0u ? nullptr : fields.data() + i * stride;
		std::construct_at(&free[i], slot);
	}
}

local_packet_pool::~local_packet_pool() noexcept
{
	if (!empty() || drop_count_ != 0u) {
		std::terminate();
	}
}

kinetum_packet_rx_burst_result local_packet_pool::receive(const worker_packet_input_binding &input, admission claim,
							  uint64_t &bytes) noexcept
{
	if (input.storage == nullptr || input.storage->owner != &owner_ || claim.capacity > MAX_BURST ||
	    claim.capacity > free_count_) {
		std::terminate();
	}
	const auto result = input.rx->receive_native(input.rx->state, incoming_.data(), claim.capacity);
	const auto count = result.transferred_count;
	if (!kinetum_packet_rx_burst_result_is_valid(result, claim.capacity)) {
		std::terminate();
	}
	for (uint16_t i = count; i < claim.capacity; ++i) {
		const auto &v = incoming_[i];
		if (v.handle || v.data_start || v.length || v.reserved) {
			std::terminate();
		}
	}
	bytes = 0u;
	if (count == 0u) {
		return result;
	}
	std::array<local_packet *, MAX_BURST> received;
	for (uint16_t i = 0; i < count; ++i) {
		const auto &v = incoming_[i];
		if (!v.handle || !v.data_start || !v.length || v.length > owner_.maximum_packet_length || v.reserved) {
			std::terminate();
		}
		auto *slot = free_[--free_count_];
		slot->view = v;
		slot->timestamp_ns = claim.timestamp;
		slot->epoch = claim.epoch;
		slot->data = nullptr;
		bytes += v.length;
		incoming_[i] = {};
		received[i] = slot;
	}
	ledger_.acquire(claim.epoch, count);
	const std::span<local_packet *const> prefix(received.data(), count);
	if (claim.future) {
		staging_.commit_future_prefix(claim.key, prefix);
	} else {
		staging_.commit_active_prefix(claim.key, prefix);
	}
	return result;
}

void local_packet_pool::map(const kinetum_packet_native_storage_operations &storage,
			    std::span<local_packet *const> packets) const noexcept
{
	if (packets.empty() || packets.size() > MAX_BURST || storage.owner != &owner_ || !storage.map_writable) {
		std::terminate();
	}
	std::array<kinetum_packet_native_view, MAX_BURST> views;
	std::array<uint8_t *, MAX_BURST> bytes;
	const auto mapped = std::span(bytes).first(packets.size());
	std::fill(mapped.begin(), mapped.end(), nullptr);
	for (std::size_t i = 0; i < packets.size(); ++i) {
		views[i] = packets[i]->view;
	}
	if (storage.map_writable(owner_.state, views.data(), static_cast<uint16_t>(packets.size()), mapped.data()) !=
		    1u ||
	    std::find(mapped.begin(), mapped.end(), nullptr) != mapped.end()) {
		std::terminate();
	}
	for (std::size_t i = 0; i < packets.size(); ++i) {
		packets[i]->data = bytes[i];
	}
}

void local_packet_pool::recycle_(std::span<local_packet *const> packets) noexcept
{
	if (packets.size() > free_.size() - free_count_) {
		std::terminate();
	}
	std::copy(packets.begin(), packets.end(), free_.subspan(free_count_, packets.size()).begin());
	free_count_ += packets.size();
	staging_.release_active_reservation(packets.size());
}

void local_packet_pool::release_(const kinetum_packet_native_storage_operations &storage,
				 std::span<local_packet *const> packets,
				 std::span<const kinetum_packet_native_view> views) noexcept
{
	if (storage.owner != &owner_ || packets.size() != views.size() || packets.empty() ||
	    packets.size() > MAX_BURST) {
		std::terminate();
	}
	const auto count = static_cast<uint16_t>(packets.size());
	for (uint16_t i = 0; i < count; ++i) {
		const auto &a = packets[i]->view;
		const auto &b = views[i];
		if (a.handle != b.handle || a.data_start != b.data_start || a.length != b.length ||
		    a.reserved != b.reserved) {
			std::terminate();
		}
	}
	if (storage.verify(owner_.state, views.data(), count) != 1u) {
		std::terminate();
	}
	storage.release(owner_.state, views.data(), count);
}

void local_packet_pool::drop(const kinetum_packet_native_storage_operations &storage, local_packet &packet,
			     uint32_t stage_counter) noexcept
{
	if (drop_storage_ != &storage) {
		flush_drops();
		drop_storage_ = &storage;
	}
	telemetry_.record_stage_drop(stage_counter);
	telemetry_.record_drop();
	ledger_.retire(packet.epoch);
	dropped_[drop_count_++] = &packet;
	if (drop_count_ == MAX_BURST) {
		flush_drops();
	}
}

void local_packet_pool::flush_drops() noexcept
{
	if (!drop_count_) {
		return;
	}
	std::array<kinetum_packet_native_view, MAX_BURST> views;
	const std::span<local_packet *const> packets(dropped_.data(), drop_count_);
	for (uint16_t i = 0; i < drop_count_; ++i) {
		views[i] = packets[i]->view;
	}
	release_(*drop_storage_, packets, {views.data(), drop_count_});
	recycle_(packets);
	drop_count_ = 0;
}

void local_packet_pool::transmit(const worker_packet_input_binding &input, std::span<local_packet *const> packets,
				 uint32_t stage_counter) noexcept
{
	if (packets.empty() || packets.size() > MAX_BURST || packets.size() > input.tx->maximum_burst ||
	    input.storage == nullptr || input.storage->owner != &owner_) {
		std::terminate();
	}
	const auto count = static_cast<uint16_t>(packets.size());
	const uint64_t epoch = packets.front()->epoch;
	std::array<kinetum_packet_native_view, MAX_BURST> views;
	for (uint16_t i = 0; i < count; ++i) {
		if (packets[i]->epoch != epoch) {
			std::terminate();
		}
		views[i] = packets[i]->view;
	}
	const auto accepted = input.tx->transmit_native(input.tx->state, views.data(), count);
	if (accepted > count) {
		std::terminate();
	}
	const auto refused = static_cast<uint16_t>(count - accepted);
	if (refused) {
		release_(*input.storage, packets.subspan(accepted), {views.data() + accepted, refused});
	}
	uint64_t bytes = 0;
	for (uint16_t i = 0; i < accepted; ++i) {
		bytes += packets[i]->view.length;
	}
	if (accepted) {
		telemetry_.record_stage_output(stage_counter, bytes, accepted);
	}
	for (uint16_t i = accepted; i < count; ++i) {
		telemetry_.record_stage_drop(stage_counter);
		telemetry_.record_drop();
	}
	telemetry_.record_stream(input.tx_counter, accepted, bytes, refused);
	ledger_.retire(epoch, count);
	recycle_(packets);
}
}  // namespace kinetum::dp
