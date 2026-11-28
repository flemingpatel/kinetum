// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_mapped_udp_component.cpp
 * @brief Exercise opaque range identities and CPU mappings through the signed UDP fixture.
 * @author Fleming Patel
 */

#include <algorithm>
#include <array>
#include <exception>
#include <memory>
#include <new>
#include <stdexcept>
#include <vector>

#include "src/common/runtime_sizing.hpp"
#include "src/dp/backends/udp/udp_io.hpp"
#include "src/provider/provider_component_abi.h"

/** @return The UDP component's original descriptor and factories under their private test symbol. */
extern "C" const kinetum_provider_component_descriptor *kinetum_test_udp_component_query(void) noexcept;

namespace
{
using kinetum::dp::packet_record;
/** Maximum occupied prefix accepted by the UDP packet operations. */
constexpr auto BURST = kinetum::common::runtime_sizing::PACKET_MAX_BURST_SIZE;

/** @brief Own the original driver and the queue/owner tables published in its place. */
struct mapped_driver {
	kinetum_provider_io_driver_operations operations{};  ///< Original cold driver operations and selected queue rows.
	kinetum_provider_factory_result inner{};	     ///< Original UDP driver and its destruction authority.
	std::vector<kinetum_packet_native_storage_operations> domains;	///< One stable extension per original owner.
	std::vector<kinetum_packet_rx_burst_operations> rx;		///< RX operations in request order.
	std::vector<kinetum_packet_tx_burst_operations> tx;		///< TX operations in request order.

	/** @brief Retire the original UDP driver and its sockets exactly once. */
	~mapped_driver() noexcept
	{
		if (inner.instance != nullptr) {
			inner.destroy(inner.instance);
		}
	}
};

/** @return The original live buffer when both independent receipt witnesses agree.
 * @param state Original allocation owner.
 * @param view Independent handle, range witness and length.
 */
packet_record *original(void *state, const kinetum_packet_native_view &view) noexcept
{
	auto *packet = static_cast<packet_record *>(view.handle);
	if (!packet || !packet->storage.operations || packet->storage.operations->state != state ||
	    &packet->metadata != view.data_start || packet->storage.length != view.length || view.reserved != 0u) {
		return nullptr;
	}
	return packet;
}

/** @brief Return a deliberately non-dereferenceable-as-bytes range witness for each received packet.
 * @param state Original UDP RX queue.
 * @param[out] views Receipts for the transferred prefix.
 * @param capacity Reserved output count.
 * @return Original queue's counts.
 */
kinetum_packet_rx_burst_result receive(void *state, kinetum_packet_native_view *views, uint16_t capacity) noexcept
{
	std::array<packet_record *, BURST> records{};
	const auto &rx = static_cast<kinetum::dp::udp_rx_port *>(state)->burst_operations();
	const auto result = rx.receive_burst(state, records.data(), capacity);
	for (uint16_t i = 0; i < result.transferred_count; ++i) {
		auto *packet = records[i];
		views[i] = {packet, &packet->metadata, packet->storage.length, 0u};
	}
	return result;
}

/** @brief Submit opaque handles to the original synchronous UDP owner.
 * @param state Original UDP TX queue.
 * @param views FIFO of native packet handles.
 * @param count Occupied prefix.
 * @return Number consumed by UDP.
 */
uint16_t transmit(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
{
	std::array<packet_record *, BURST> records{};
	for (uint16_t i = 0; i < count; ++i) {
		records[i] = static_cast<packet_record *>(views[i].handle);
	}
	const auto &tx = static_cast<kinetum::dp::udp_tx_port *>(state)->burst_operations();
	return tx.transmit_burst(state, records.data(), count);
}

/** @return One when all original range identities are still live.
 * @param state Allocation owner.
 * @param views Retained range witnesses.
 * @param count Length of the occupied prefix.
 */
uint8_t verify(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
{
	for (uint16_t i = 0; i < count; ++i) {
		if (!original(state, views[i])) {
			return 0u;
		}
	}
	return 1u;
}

/** @brief Map the actual bytes of each packet independently of its range witness.
 * @param state Original storage owner.
 * @param views Live opaque receipts.
 * @param[out] bytes Writable mapped prefix.
 * @param count Requested range count.
 * @return One only if every range is valid.
 */
uint8_t map_bytes(void *state, const kinetum_packet_native_view *views, uint16_t count, uint8_t **bytes) noexcept
{
	for (uint16_t i = 0; i < count; ++i) {
		const auto *packet = original(state, views[i]);
		if (!packet) {
			return 0u;
		}
		bytes[i] = packet->storage.data;
	}
	return 1u;
}

/** @brief Reclaim the complete verified prefix with its original allocation operations.
 * @param state Allocation owner.
 * @param views Verified receipts ready for retirement.
 * @param count Size of the verified prefix.
 */
void release(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
{
	std::array<packet_record *, BURST> records{};
	for (uint16_t i = 0; i < count; ++i) {
		records[i] = original(state, views[i]);
		if (!records[i]) {
			std::terminate();
		}
	}
	records.front()->storage.operations->release_burst(state, records.data(), count);
}

/** @brief Destroy the projected driver after its original lifecycle completes.
 * @param state Owning factory result.
 */
void destroy(void *state) noexcept
{
	delete static_cast<mapped_driver *>(state);
}

/** @brief Bind normal UDP queues to a mapped domain zero and opaque views in other domains.
 * @param request Original admitted UDP factory input.
 * @param[out] result Published projected role on success.
 * @param[out] diagnostic Original UDP creation diagnostic.
 * @return Factory status without partial ownership transfer.
 */
kinetum_provider_status create(const kinetum_provider_factory_request *request, kinetum_provider_factory_result *result,
			       kinetum_provider_diagnostic *diagnostic) noexcept
{
	try {
		auto driver = std::make_unique<mapped_driver>();
		const auto status = kinetum_test_udp_component_query()->contracts[0].factories.io_driver(
			request, &driver->inner, diagnostic);
		if (status != KINETUM_PROVIDER_STATUS_OK) {
			return status;
		}
		driver->operations =
			*static_cast<const kinetum_provider_io_driver_operations *>(driver->inner.operations);
		const auto &base = driver->operations;
		if (base.rx_queue_count) {
			driver->rx.assign(base.rx_queues, base.rx_queues + base.rx_queue_count);
		}
		if (base.tx_queue_count) {
			driver->tx.assign(base.tx_queues, base.tx_queues + base.tx_queue_count);
		}
		for (uint32_t i = 0; i < request->dependency_count; ++i) {
			const auto &dependency = request->dependencies[i];
			if (dependency.role == KINETUM_PROVIDER_ROLE_PACKET_STORAGE) {
				const auto *owner = static_cast<const kinetum_packet_storage_domain_operations *>(
					dependency.operations);
				driver->domains.push_back(
					{owner, verify, release, owner->domain_index == 0u ? map_bytes : nullptr});
			}
		}
		const auto &facts = *request->compiled_facts.io_driver;
		std::size_t rx = 0, tx = 0;
		for (uint32_t i = 0; i < facts.stream_count; ++i) {
			const auto &stream = facts.streams[i];
			auto owner =
				std::find_if(driver->domains.begin(), driver->domains.end(), [&](const auto &domain) {
					return stream.storage_domain_count == 1u &&
					       domain.owner->domain_index == stream.storage_domain_indices[0];
				});
			if (stream.direction == KINETUM_PROVIDER_IO_DIRECTION_RX) {
				if (rx >= driver->rx.size() || owner == driver->domains.end()) {
					std::terminate();
				}
				auto &queue = driver->rx[rx++];
				queue.native_storage = &*owner;
				queue.receive_native = receive;
			} else {
				if (tx >= driver->tx.size()) {
					std::terminate();
				}
				auto &queue = driver->tx[tx++];
				if (owner != driver->domains.end()) {
					queue.native_storage = &*owner;
					queue.transmit_native = transmit;
				}
			}
		}
		driver->operations.rx_queues = driver->rx.data();
		driver->operations.tx_queues = driver->tx.data();
		const auto *operations = &driver->operations;
		*result = {driver.release(), operations, destroy};
		return KINETUM_PROVIDER_STATUS_OK;
	} catch (const std::bad_alloc &) {
		return KINETUM_PROVIDER_STATUS_RESOURCE_EXHAUSTED;
	} catch (const std::length_error &) {
		return KINETUM_PROVIDER_STATUS_RESOURCE_EXHAUSTED;
	}
}

/** @brief Preserve the signed UDP driver contract and replace only its queue factory. */
struct projection {
	kinetum_provider_component_descriptor descriptor;   ///< Stable original UDP identity.
	kinetum_provider_contract_implementation contract;  ///< Sole driver contract.
	projection() noexcept
		: descriptor(*kinetum_test_udp_component_query())
		, contract(descriptor.contracts[0])
	{
		if (descriptor.contract_count != 1u) {
			std::terminate();
		}
		contract.factories.io_driver = create;
		descriptor.contracts = &contract;
	}
};
}  // namespace

/** @return The admitted fixture descriptor with a distinct opaque receipt and writable CPU address. */
extern "C" const kinetum_provider_component_descriptor *kinetum_provider_component_query(void) noexcept
{
	static const projection COMPONENT;
	return &COMPONENT.descriptor;
}
