// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file local_packet.hpp
 * @brief Typed worker-local packet state and original-storage ownership.
 * @author Fleming Patel
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

#include "src/common/runtime_sizing.hpp"
#include "src/dp/packet.hpp"

namespace kinetum::dp
{
class packet_epoch_input_staging;
class worker_epoch_ledger;
class worker_runtime_telemetry;

/** @brief Representation published by the materialized RX binding. */
enum class worker_packet_representation : uint8_t {
	FULL_RECORD,	     ///< Provider record used by routing, retention and DATA transfer.
	DIRECT_NATIVE,	     ///< Worker-local view whose operations require no CPU byte access.
	MAPPED_NATIVE_VIEW,  ///< Worker-local view mapped by the original owner at first byte access.
};

/** @brief Immutable selection for one RX input, shared by construction, packet execution and observation. */
struct worker_packet_input_binding {
	uint32_t rx_stream;			       ///< Compiled RX stream identity.
	uint32_t domain;			       ///< Original allocation domain.
	const kinetum_packet_rx_burst_operations *rx;  ///< Bound receiver.
	worker_packet_representation representation{worker_packet_representation::FULL_RECORD};	 ///< Selected payload.
	uint32_t tx_stream{UINT32_MAX};			 ///< Bound terminal stream for a local view.
	const kinetum_packet_tx_burst_operations *tx{};	 ///< Synchronous consumer of local views.
	uint32_t tx_counter{};				 ///< Stream counter ordinal bound with the terminal queue.
	const kinetum_packet_native_storage_operations *storage{};  ///< Verifier, mapper and original release owner.
};

/** @brief Fields whose values can survive an owner-local scheduled visit. */
struct local_packet_fields {
	static constexpr uint8_t PARSED = 1u;			///< Parser tuple, offsets, facts, DSCP and flow hash.
	static constexpr uint8_t USER = 2u;			///< Opaque module-owned data, presence and flags.
	static constexpr uint8_t EGRESS = 4u;			///< Module-selected logical output.
	static constexpr uint8_t ALL = PARSED | USER | EGRESS;	///< Complete mutable state at a passive callback.
	uint8_t mask{};	 ///< Required values which cannot be supplied from admission defaults.

	/** @return Bytes required in the worker's storage for one receipt. */
	[[nodiscard]] constexpr std::size_t size() const noexcept;
	/** @brief Restore only live values over independently initialized admission defaults.
	 * @param bytes Packed fields retained at the preceding key.
	 * @param[in,out] metadata Admission defaults to augment.
	 */
	void load(const std::byte *bytes, packet_private &metadata) const noexcept;
	/** @brief Save validated values required at the next scheduled observation.
	 * @param[out] bytes Storage for the fields required at the next key.
	 * @param metadata Validated state at this exit.
	 */
	void save(std::byte *bytes, const packet_private &metadata) const noexcept;

    private:
	/** @brief Visit the live scalars in their storage order for sizing, saving and loading.
	 * @param metadata Source or destination of the selected fields.
	 * @param visit Operation on one scalar.
	 */
	template <typename metadata_type, typename visitor_type>
	constexpr void visit_(metadata_type &metadata, visitor_type visit) const noexcept
	{
		const auto group = [&](auto &...values) noexcept { (visit(values), ...); };
		if ((mask & PARSED) != 0u) {
			group(metadata.src_ipv4, metadata.dst_ipv4, metadata.flow_hash, metadata.platform_flags,
			      metadata.src_port, metadata.dst_port, metadata.ip_offset, metadata.l4_offset,
			      metadata.l4_proto, metadata.dscp);
		}
		if ((mask & USER) != 0u) {
			group(metadata.user_meta, metadata.user_flags, metadata.user_meta_valid);
		}
		if ((mask & EGRESS) != 0u) {
			visit(metadata.egress_port);
		}
	}
};

constexpr std::size_t local_packet_fields::size() const noexcept
{
	packet_private metadata{};
	std::size_t bytes = 0u;
	visit_(metadata, [&](const auto &value) noexcept { bytes += sizeof(value); });
	return bytes;
}

/** @brief Worker receipt; the byte mapping and retained metadata belong to this owned view alone. */
struct local_packet {
	kinetum_packet_native_view view{};  ///< Independent original buffer/range receipt across foreign calls.
	uint64_t timestamp_ns{};	    ///< Original receive turn.
	uint64_t epoch{};		    ///< Exact logical credit.
	uint8_t *data{};		    ///< Borrow granted by original storage at first CPU use.
	std::byte *fields{};		    ///< Fixed slot in this domain's cold-sized metadata extent.

	/** @return Callback-visible metadata at this key, including the immutable ingress stamp.
	 * @param live Stored fields bound to this input key.
	 * @param ingress Immutable port of the bound RX queue.
	 */
	[[nodiscard]] packet_private metadata(local_packet_fields live, uint16_t ingress) const noexcept
	{
		packet_private result;
		reset_packet_private(result);
		result.timestamp_ns = timestamp_ns;
		result.epoch = epoch;
		result.ingress_port = ingress;
		live.load(fields, result);
		return result;
	}
};
static_assert(std::is_standard_layout_v<local_packet> && std::is_trivially_destructible_v<local_packet>);

/** @brief One worker/domain's receipts and deferred releases. Scheduling belongs to the worker's ready keys. */
class local_packet_pool final {
    public:
	/** @brief Bind equal-sized slots and free pointers and an exact per-slot field extent on the worker node.
	 * @param owner Original allocation domain shared by all receipts in this pool.
	 * @param staging Worker/domain reservation owner.
	 * @param ledger Source of active and future epoch credits.
	 * @param telemetry Sole writer of packet counters.
	 * @param slots Uninitialized storage sized to active plus future capacity.
	 * @param free Free-list backing with the same extent.
	 * @param fields Storage for live metadata across scheduled turns.
	 * @param stride Bytes reserved per receipt for the union of live fields.
	 */
	local_packet_pool(const kinetum_packet_storage_domain_operations &owner, packet_epoch_input_staging &staging,
			  worker_epoch_ledger &ledger, worker_runtime_telemetry &telemetry,
			  std::span<local_packet> slots, std::span<local_packet *> free, std::span<std::byte> fields,
			  std::size_t stride) noexcept;
	/** @brief Each pool owns its free list and outstanding releases exclusively. */
	local_packet_pool(const local_packet_pool &) = delete;
	/** @brief Preserve the pool's bound staging and ledger owners. */
	local_packet_pool &operator=(const local_packet_pool &) = delete;
	/** @brief The generation must retire every receipt before reclaiming its backing. */
	~local_packet_pool() noexcept;
	/** @brief Exact reservation and admission stamp taken before calling RX. */
	struct admission {
		uint64_t epoch;	     ///< Source epoch.
		uint64_t timestamp;  ///< Cached receive time.
		uint32_t key;	     ///< Registered RX delivery key.
		uint16_t capacity;   ///< Already reserved prefix.
		bool future;	     ///< Select inert staging.
	};
	/** @brief Claim the transferred prefix and publish it under its exact pre-call reservation.
	 * @param input Actual bound receiver and original storage.
	 * @param claim Capacity reserved before the foreign call and its admission stamp.
	 * @param[out] bytes Total length of the transferred prefix.
	 * @return Provider-transferred and provider-retired counts.
	 */
	[[nodiscard]] kinetum_packet_rx_burst_result receive(const worker_packet_input_binding &input, admission claim,
							     uint64_t &bytes) noexcept;
	/** @brief Borrow the complete occupied prefix from the original mapper before its first CPU stage.
	 * @param storage Original storage operations bound to this input.
	 * @param packets Occupied receipts entering their first CPU operation.
	 */
	void map(const kinetum_packet_native_storage_operations &storage,
		 std::span<local_packet *const> packets) const noexcept;
	/** @brief Retire a refused local stage result through its original storage owner.
	 * @param storage Release operations bound to the packet's input.
	 * @param packet Refused receipt whose storage is still owned.
	 * @param stage_counter Dropping stage's local counter ordinal.
	 */
	void drop(const kinetum_packet_native_storage_operations &storage, local_packet &packet,
		  uint32_t stage_counter) noexcept;
	/** @brief Validate all outstanding drops before their original-owner release. */
	void flush_drops() noexcept;
	/** @brief Submit exactly once, account from retained receipts and release the verified refused suffix.
	 * @param input Selected terminal queue and accounting authority.
	 * @param packets FIFO prefix with one source epoch.
	 * @param stage_counter Bound TX stage's local counter ordinal.
	 */
	void transmit(const worker_packet_input_binding &input, std::span<local_packet *const> packets,
		      uint32_t stage_counter) noexcept;
	/** @return Whether the complete domain receipt pool is free, including deferred drops. */
	[[nodiscard]] bool empty() const noexcept
	{
		return free_count_ == free_.size();
	}

    private:
	static constexpr auto MAX_BURST = common::runtime_sizing::PACKET_MAX_BURST_SIZE;  ///< Maximum provider prefix.
	/** @brief Verify and retire the retained native ranges through the bound operations.
	 * @param storage Original verifier and release for the complete prefix.
	 * @param packets Independent pre-call receipts still owned by the worker.
	 * @param views Returned range witnesses to compare before storage retirement.
	 */
	void release_(const kinetum_packet_native_storage_operations &storage, std::span<local_packet *const> packets,
		      std::span<const kinetum_packet_native_view> views) noexcept;
	/** @brief Return worker receipts, including reservations held across a synchronous foreign operation.
	 * @param packets Receipts whose storage transfer or release has completed.
	 */
	void recycle_(std::span<local_packet *const> packets) noexcept;
	const kinetum_packet_storage_domain_operations &owner_;	 ///< Original allocation authority for this domain.
	const kinetum_packet_native_storage_operations *drop_storage_{};  ///< Verifier and release for pending drops.
	packet_epoch_input_staging &staging_;				  ///< Shared active/future capacity.
	worker_epoch_ledger &ledger_;					  ///< Logical packet credit owner.
	worker_runtime_telemetry &telemetry_;				  ///< Owner-local counters.
	std::span<local_packet *> free_;				  ///< Free prefix, fixed at construction.
	std::size_t free_count_;					  ///< Available worker receipts.
	std::array<kinetum_packet_native_view, MAX_BURST> incoming_{};	  ///< Cleared after transfer.
	std::array<local_packet *, MAX_BURST> dropped_{};		  ///< Pending original-owner retirements.
	uint16_t drop_count_{};						  ///< Valid even on empty service turns.
};
}  // namespace kinetum::dp
