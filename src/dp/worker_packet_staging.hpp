// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file worker_packet_staging.hpp
 * @brief Grouped packet staging with shared role capacity in one worker NUMA region.
 * @author Fleming Patel
 *
 * Each domain has an active role and, for transition sources, an equal-capacity
 * future role. Keys name executable stages and continuations; their rings hold
 * pointers only. Queue occupancy and outstanding reservations share one bound.
 * The worker's complete domain/role population is constructed before launch.
 */

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>

#include <kinetum/algo/queue.hpp>

#include "src/common/runtime_sizing.hpp"
#include "src/common/status_or.hpp"
#include "src/dp/numa_layout.hpp"
#include "src/dp/packet.hpp"
#include "src/dp/packet_work_key.hpp"

namespace kinetum::dp
{

/** @brief Cold input for one exact worker/storage-domain role set. */
struct worker_packet_staging_domain {
	uint32_t storage_domain_index{UINT32_MAX};   ///< Exact compiled storage-domain identity.
	std::size_t capacity{0u};		     ///< Aggregate active population, including outstanding ownership.
	std::optional<std::size_t> future_capacity;  ///< Equal capacity for a source future role, or absent.
	std::span<const packet_work_key> keys;	     ///< Sorted unique stage/phase identities; may be empty.
	std::span<const uint8_t> local_keys{};	     ///< Optional per-key payload selection, one for a local receipt.
};

class worker_packet_staging;
struct local_packet;

/**
 * @brief Borrow one domain's swappable queue roles from the worker allocation.
 *
 * @par Ownership
 * Reservations are linear until committed or released. Removing a batch from
 * a ring retains its capacity through execution and foreign calls. The epoch
 * ledger, not this capacity counter, owns logical packet credits.
 *
 * @par Thread Safety
 * One worker owns every operation, including role rotation. Controls, ready
 * membership and ring storage are on that worker's exact NUMA node. Foreign
 * readers consume separate coherent publications and never inspect this state.
 *
 * @par Performance
 * Scalar operations are O(1). One service handles at most 64 records and visits
 * each initially ready key at most once. Rotation exchanges two role pointers.
 * No hot operation allocates, locks, reads a clock or publishes across threads.
 */
class alignas(algo::CACHE_LINE_SIZE) packet_epoch_input_staging final {
	friend class worker_packet_staging;
	template <typename payload>
	using payload_queue = algo::work_queue_view<payload *>;	 ///< Typed owner-local pointer FIFO.
	using packet_queue = payload_queue<packet_record>;	 ///< General-routing payload.
	using native_queue = payload_queue<local_packet>;	 ///< Worker-local native receipt.
	static_assert(std::is_same_v<packet_queue::storage_type, native_queue::storage_type>);
	using ready_queue = algo::work_queue_view<uint32_t>;  ///< Shared owner-local ready-key arithmetic.
	static constexpr uint32_t NO_SERVICE = UINT32_MAX;    ///< No key currently borrowed by a service callback.

	/** @brief One ready-key membership and its generation-fixed typed FIFO. */
	struct key_state {
		/** @brief Exactly one FIFO lifetime is active from key construction through destruction. */
		union queues {
			packet_queue records;  ///< Full-record storage when native_payload is false.
			native_queue slots;    ///< Native slot storage when native_payload is true.
			/** @brief The enclosing key starts its selected member's lifetime. */
			queues() noexcept
			{
			}
			/** @brief The enclosing key ends that same member's lifetime before the union is destroyed. */
			~queues() noexcept
			{
			}
		};
		/**
		 * @param storage Uninitialized pointer slots in the worker mapping.
		 * @param capacity Exact physical extent shared by either payload type.
		 * @param native Representation selected for this key at construction.
		 */
		key_state(packet_queue::storage_type *storage, std::size_t capacity, bool native) noexcept
			: native_payload(native)
		{
			if (native_payload) {
				std::construct_at(&queue.slots, storage, capacity);
			} else {
				std::construct_at(&queue.records, storage, capacity);
			}
		}
		/** @brief End the originally bound FIFO lifetime after the owner's emptiness preflight. */
		~key_state()
		{
			if (native_payload) {
				std::destroy_at(&queue.slots);
			} else {
				std::destroy_at(&queue.records);
			}
		}
		/** @tparam payload Bound pointer type.
		 * @return The live FIFO. A mismatched payload type terminates before access.
		 */
		template <typename payload>
		[[nodiscard]] payload_queue<payload> &bound_queue() noexcept
		{
			static_assert(std::is_same_v<payload, local_packet> || std::is_same_v<payload, packet_record>);
			if (native_payload != std::is_same_v<payload, local_packet>) {
				std::terminate();
			}
			if constexpr (std::is_same_v<payload, local_packet>) {
				return queue.slots;
			} else {
				return queue.records;
			}
		}
		/** @return Current depth of the live FIFO, including appends since the ready snapshot. */
		[[nodiscard]] std::size_t size() const noexcept
		{
			return native_payload ? queue.slots.size() : queue.records.size();
		}
		/** @return Whether the live FIFO has retired every pointer. */
		[[nodiscard]] bool empty() const noexcept
		{
			return size() == 0u;
		}
		queues queue;		    ///< One FIFO control block.
		const bool native_payload;  ///< Immutable discriminator adjacent to ready membership.
		bool claimed{false};	    ///< Ready or being serviced; prevents duplicate ready publication.
	};
	static_assert(sizeof(key_state) == sizeof(packet_queue) + alignof(packet_queue));

	/** @brief One complete role whose capacity includes queued and outstanding records. */
	struct alignas(algo::CACHE_LINE_SIZE) role_state {
		/**
		 * @brief Bind complete empty role controls to their preallocated key and ready storage.
		 * @param key_states Exact constructed key controls.
		 * @param capacity Exact aggregate capacity shared by all keys and reservations.
		 * @param ready_storage Ready ordinals, null only for an empty key set.
		 * @param ready_capacity Checked physical ready extent, zero only for no keys.
		 */
		role_state(std::span<key_state> key_states, std::size_t capacity,
			   ready_queue::storage_type *ready_storage, std::size_t ready_capacity) noexcept
			: keys(key_states)
			, capacity(capacity)
		{
			if (!keys.empty()) {
				ready.emplace(ready_storage, ready_capacity);
			}
		}
		std::span<key_state> keys;	   ///< Exact constructed per-key controls.
		std::optional<ready_queue> ready;  ///< Present only when an executable key exists.
		std::size_t capacity{0u};	   ///< Fixed aggregate role population.
		std::size_t occupied{0u};	   ///< Sole authority for queued plus outstanding capacity.
		std::size_t reservations{0u};	   ///< Unpublished portion of occupied capacity.
		uint32_t servicing{NO_SERVICE};	   ///< Exact key whose ready membership is temporarily borrowed.
	};

    public:
	/** @brief Domain views have one placement and cannot duplicate their role authority. */
	packet_epoch_input_staging(const packet_epoch_input_staging &) = delete;
	/** @brief Reject assignment of a different domain's role ownership. */
	packet_epoch_input_staging &operator=(const packet_epoch_input_staging &) = delete;
	/** @brief Keep kernel and activation borrows stable until worker teardown. */
	packet_epoch_input_staging(packet_epoch_input_staging &&) = delete;
	/** @brief Reject replacement of live role borrows. */
	packet_epoch_input_staging &operator=(packet_epoch_input_staging &&) = delete;
	/** @brief The worker allocation owner destroys this view after its empty roles. */
	~packet_epoch_input_staging() = default;

	/** @return Exact compiled storage-domain identity. */
	[[nodiscard]] uint32_t storage_domain_index() const noexcept
	{
		return storage_domain_index_;
	}
	/** @return Immutable key identities shared by both roles. */
	[[nodiscard]] std::span<const packet_work_key> keys() const noexcept
	{
		return keys_;
	}
	/** @return Exact worker-local NUMA node proved at construction. */
	[[nodiscard]] int32_t numa_node() const noexcept
	{
		return numa_node_;
	}
	/** @return Whether this source domain owns a future role. */
	[[nodiscard]] bool has_future() const noexcept
	{
		return future_ != nullptr;
	}
	/** @return Aggregate active-role capacity, never the sum of physical ring extents. */
	[[nodiscard]] std::size_t active_capacity() const noexcept
	{
		return active_->capacity;
	}
	/** @return Equal future-role capacity, or zero when absent. */
	[[nodiscard]] std::size_t future_capacity() const noexcept
	{
		return future_ != nullptr ? future_->capacity : 0u;
	}
	/**
	 * @param protected_slots Positions needed for downstream progress in this role.
	 * @return Active capacity available to this admission.
	 */
	[[nodiscard]] std::size_t active_available(std::size_t protected_slots = 0u) const noexcept
	{
		return available_(*active_, protected_slots);
	}
	/**
	 * @param protected_slots Positions needed after this role rotates to active.
	 * @return Available future RX capacity, or zero when no future role exists.
	 */
	[[nodiscard]] std::size_t future_available(std::size_t protected_slots = 0u) const noexcept
	{
		return future_ != nullptr ? available_(*future_, protected_slots) : 0u;
	}
	/**
	 * @brief Reserve active slots while preserving downstream capacity.
	 * @param count Exact number of slots to claim. Zero changes no ownership.
	 * @param protected_slots Minimum free capacity after a positive claim.
	 * @return True on success. Refusal leaves the role unchanged.
	 */
	[[nodiscard]] bool reserve_active(std::size_t count = 1u, std::size_t protected_slots = 0u) noexcept
	{
		return reserve_(*active_, count, protected_slots);
	}

	/**
	 * @brief Reserve the leading compatible run within the active role's live allowance.
	 * @param maximum Unconsumed FIFO prefix within the input allowance.
	 * @param protected_slots Capacity unavailable to this admission.
	 * @param measure Inspect up to the supplied limit without mutating staging. Return
	 *        the exact nonempty run length, including the already validated head.
	 * @return Reserved count, or zero without invoking the callback if no slot fits.
	 */
	template <typename measure_type>
	[[nodiscard]] std::size_t reserve_active_prefix(std::size_t maximum, std::size_t protected_slots,
							measure_type &&measure) noexcept
		requires(std::is_nothrow_invocable_v<measure_type &, std::size_t> &&
			 std::is_same_v<std::invoke_result_t<measure_type &, std::size_t>, std::size_t>)
	{
		auto &role = *active_;
		const auto limit = std::min(maximum, available_(role, protected_slots));
		if (limit == 0u) {
			return 0u;
		}
		const auto count = measure(limit);
		if (count == 0u || count > limit) {
			std::terminate();
		}
		claim_(role, count);
		return count;
	}

	/** @param count Exact requested claims. @return True after reserving the complete future population. */
	[[nodiscard]] bool reserve_future(std::size_t count = 1u) noexcept
	{
		if (future_ == nullptr) {
			std::terminate();
		}
		return reserve_(*future_, count, 0u);
	}

	/**
	 * @brief Publish a pointer through an existing active reservation.
	 * @param key Exact construction-time key ordinal.
	 * @param record Nonnull pointer whose current identity agrees with that key.
	 */
	void commit_active(uint32_t key, packet_record *record) noexcept
	{
		commit_(*active_, key, std::span<packet_record *const>(&record, 1u));
	}
	/**
	 * @brief Publish future RX through an existing future reservation.
	 * @param key Exact RX_DELIVER key ordinal; no other future producer is permitted.
	 * @param record Nonnull source-epoch packet ownership.
	 */
	void commit_future(uint32_t key, packet_record *record) noexcept
	{
		commit_future_prefix(key, std::span<packet_record *const>(&record, 1u));
	}
	/**
	 * @brief Publish the complete typed prefix through previously acquired active reservations.
	 * @param key Exact stage and continuation ordinal.
	 * @param values Nonempty FIFO prefix of live pointers belonging to that key.
	 */
	template <typename payload>
	void commit_active_prefix(uint32_t key, std::span<payload *const> values) noexcept
	{
		commit_(*active_, key, values);
	}
	/**
	 * @brief Publish into a source's inert future RX role.
	 * @param key Exact RX delivery ordinal.
	 * @param values Nonempty prefix covered by future reservations.
	 */
	template <typename payload>
	void commit_future_prefix(uint32_t key, std::span<payload *const> values) noexcept
	{
		if (future_ == nullptr || key >= keys_.size() || keys_[key].phase != packet_work_phase::RX_DELIVER) {
			std::terminate();
		}
		commit_(*future_, key, values);
	}
	/** @brief Retire outstanding active claims. @param count Exact transferred or unused population. */
	void release_active_reservation(std::size_t count = 1u) noexcept
	{
		release_(*active_, count);
	}
	/** @brief Retire unused future RX claims. @param count Exact unused population. */
	void release_future_reservation(std::size_t count = 1u) noexcept
	{
		if (future_ == nullptr) {
			std::terminate();
		}
		release_(*future_, count);
	}

	/**
	 * @brief Service one bounded original ready prefix without releasing dequeued capacity.
	 * @tparam consume_type Nonthrowing callback accepting one key and pointer prefix.
	 * @param scratch Initialized pointer scratch of at most the worker burst bound.
	 * @param consume Resolves or retains every record's existing reservation; may enqueue.
	 *
	 * The first key may use the full budget. A later key that cannot fit
	 * stays first for the next turn. Each key runs at most once.
	 * Newly ready keys wait for another turn;
	 * appends to an already waiting key retain FIFO order. A nonempty remainder
	 * reserves its next ready position before callback-produced keys. Recursive service and
	 * role rotation during a callback violate sole ownership and terminate.
	 */
	template <typename consume_type>
	void service_active(std::span<packet_record *> scratch, consume_type &&consume) noexcept
	{
		service_(scratch.size(), [&](key_state &state, const auto &drain) noexcept {
			drain(state.template bound_queue<packet_record>(), scratch, consume);
		});
	}

	/** @brief Service mixed typed keys in the single original ready order and record budget.
	 * @param records Caller-owned destinations for full records.
	 * @param local Equally sized destinations for local receipts.
	 * @param consume Nonthrowing callback accepting the exact payload bound to the key.
	 */
	template <typename consume_type>
	void service_active(std::span<packet_record *> records, std::span<local_packet *> local,
			    consume_type &&consume) noexcept
	{
		if (!local.empty() && records.size() != local.size()) {
			std::terminate();
		}
		service_(records.size(), [&](key_state &state, const auto &drain) noexcept {
			if (state.native_payload) {
				if (local.empty()) {
					std::terminate();
				}
				drain(state.template bound_queue<local_packet>(), local, consume);
			} else {
				drain(state.template bound_queue<packet_record>(), records, consume);
			}
		});
	}

    private:
	/** @brief Visit the initial ready set once, borrowing each key's reservation across its callback.
	 * @param budget Maximum pointers serviced in this domain this turn.
	 * @param service Resolves the typed FIFO and its callback.
	 */
	template <typename service_type>
	void service_(std::size_t budget, service_type service) noexcept
	{
		auto &role = *active_;
		if (role.servicing != NO_SERVICE || budget > common::runtime_sizing::PACKET_MAX_BURST_SIZE) {
			std::terminate();
		}
		if (!role.ready || !budget) {
			return;
		}
		std::size_t remaining_keys = role.ready->size();
		const auto initial_budget = budget;
		while (remaining_keys && budget) {
			const auto *head = role.ready->front();
			if (head == nullptr || *head >= role.keys.size()) {
				std::terminate();
			}
			auto &state = role.keys[*head];
			// An earlier callback may have appended to the waiting key.
			if (budget < initial_budget && state.size() > budget) {
				return;
			}
			uint32_t key = NO_SERVICE;
			if (!role.ready->try_pop(key)) {
				std::terminate();
			}
			service(state, [&](auto &queue, auto scratch, auto &consume) noexcept {
				using pointer = typename decltype(scratch)::element_type;
				using prefix_type = std::span<const pointer>;
				static_assert(std::is_nothrow_invocable_v<decltype(consume), const packet_work_key &,
									  prefix_type>);
				if (!state.claimed || queue.empty()) {
					std::terminate();
				}
				const auto count = queue.pop_batch(scratch.data(), budget);
				if (role.reservations > role.occupied || count > role.occupied - role.reservations) {
					std::terminate();
				}
				role.reservations += count;
				const bool requeued = !queue.empty();
				if (requeued && !role.ready->try_push(key)) {
					std::terminate();
				}
				role.servicing = key;
				consume(keys_[key], prefix_type(scratch.data(), count));
				role.servicing = NO_SERVICE;
				if (!requeued) {
					if (queue.empty()) {
						state.claimed = false;
					} else if (!role.ready->try_push(key)) {
						std::terminate();
					}
				}
				budget -= count;
			});
			--remaining_keys;
		}
	}

    public:
	/** @return True when the active role has no queued, outstanding or executing ownership. */
	[[nodiscard]] bool active_empty() const noexcept
	{
		return empty_(*active_);
	}
	/** @return True when the absent/future role has no ownership. */
	[[nodiscard]] bool future_empty() const noexcept
	{
		return future_ == nullptr || empty_(*future_);
	}
	/** @return True only when both roles have retired all ownership. */
	[[nodiscard]] bool empty() const noexcept
	{
		return active_empty() && future_empty();
	}
	/** @return True when complete role exchange is possible without a scan or partial mutation. */
	[[nodiscard]] bool activation_ready() const noexcept
	{
		return future_ != nullptr && empty_(*active_) && future_->reservations == 0u &&
		       future_->servicing == NO_SERVICE;
	}
	/** @brief Exchange complete roles after old drain; future pointers and ready state move together. */
	void rotate_after_activation() noexcept
	{
		if (!activation_ready()) {
			std::terminate();
		}
		std::swap(active_, future_);
	}

    private:
	/**
	 * @brief Adopt complete same-capacity roles and one immutable key projection.
	 * @param domain Exact compiled storage-domain identity.
	 * @param numa_node Proven worker allocation node.
	 * @param keys Immutable stage/phase identities common to both roles.
	 * @param active Complete initial active role.
	 * @param future Complete equal-capacity future role, or null when absent.
	 */
	packet_epoch_input_staging(uint32_t domain, int32_t numa_node, std::span<const packet_work_key> keys,
				   role_state *active, role_state *future) noexcept
		: keys_(keys)
		, physical_roles_{active, future}
		, active_(active)
		, future_(future)
		, storage_domain_index_(domain)
		, numa_node_(numa_node)
	{
	}
	/**
	 * @param role Exact selected role.
	 * @param protected_slots Unavailable to this admission, even in an otherwise empty role.
	 * @return Remaining capacity after accounting for live ownership and downstream claims.
	 */
	[[nodiscard]] static std::size_t available_(const role_state &role, std::size_t protected_slots) noexcept
	{
		if (role.occupied > role.capacity || role.reservations > role.occupied) {
			std::terminate();
		}
		const auto unused = role.capacity - role.occupied;
		return unused > protected_slots ? unused - protected_slots : 0u;
	}
	/**
	 * @param role Exact role whose protected space was checked.
	 * @param count Slots proved available in this same owner operation.
	 */
	static void claim_(role_state &role, std::size_t count) noexcept
	{
		role.occupied += count;
		role.reservations += count;
	}

	/**
	 * @param role Exact selected role.
	 * @param count Exact number of slots to claim.
	 * @param protected_slots Capacity unavailable to this admission.
	 * @return True for a complete reservation or zero count, false before mutation otherwise.
	 */
	[[nodiscard]] static bool reserve_(role_state &role, std::size_t count, std::size_t protected_slots) noexcept
	{
		if (count > available_(role, protected_slots)) {
			return false;
		}
		claim_(role, count);
		return true;
	}
	/**
	 * @brief Consume an existing claim and make its key ready exactly once.
	 * @param role Exact selected role.
	 * @param key Valid ordinal in that role's immutable key projection.
	 * @param values Nonempty FIFO prefix of live pointers covered by reservations.
	 */
	template <typename payload>
	static void commit_(role_state &role, uint32_t key, std::span<payload *const> values) noexcept
	{
		if (key >= role.keys.size() || values.empty() || values.size() > role.reservations ||
		    std::find(values.begin(), values.end(), nullptr) != values.end()) {
			std::terminate();
		}
		auto &state = role.keys[key];
		auto &queue = state.template bound_queue<payload>();
		if ((!state.claimed && (!role.ready || role.ready->full())) ||
		    !queue.try_push_prefix(values.data(), values.size())) {
			std::terminate();
		}
		role.reservations -= values.size();
		if (!state.claimed) {
			state.claimed = true;
			if (!role.ready->try_push(key)) {
				std::terminate();
			}
		}
	}
	/**
	 * @brief Release an exact outstanding population after transfer or unused admission.
	 * @param role Exact selected role.
	 * @param count Exact resolved population; zero changes no ownership.
	 */
	static void release_(role_state &role, std::size_t count) noexcept
	{
		if (count > role.reservations || role.reservations > role.occupied || role.occupied > role.capacity) {
			std::terminate();
		}
		role.reservations -= count;
		role.occupied -= count;
	}
	/** @param role Exact selected role. @return Constant-time emptiness including ready membership and service. */
	[[nodiscard]] static bool empty_(const role_state &role) noexcept
	{
		return role.occupied == 0u && role.reservations == 0u && role.servicing == NO_SERVICE &&
		       (!role.ready.has_value() || role.ready->empty());
	}

	std::span<const packet_work_key> keys_;		    ///< Immutable stage/phase identities used by both roles.
	const std::array<role_state *, 2> physical_roles_;  ///< Construction-order borrows retained through role swaps.
	role_state *active_{nullptr};			    ///< Complete currently executable role.
	role_state *future_{nullptr};		     ///< Complete future role, absent for non-sources/fixed execution.
	uint32_t storage_domain_index_{UINT32_MAX};  ///< Exact compiled domain.
	int32_t numa_node_{-1};			     ///< Exact proven worker NUMA node.
};

static_assert(alignof(packet_epoch_input_staging) == algo::CACHE_LINE_SIZE &&
		      sizeof(packet_epoch_input_staging) % algo::CACHE_LINE_SIZE == 0u,
	      "worker role controls must occupy complete cache lines");

/**
 * @brief Own every local packet role in one checked, prefaulted worker-NUMA region.
 *
 * The allocation contains domain views, role and key controls, ready storage,
 * and key-major pointer arrays. Controls end before a cache-line-aligned pointer
 * area. Domain borrows remain stable until the worker has joined and every
 * queued, reserved and executing claim is empty.
 */
class worker_packet_staging final {
    public:
	/**
	 * @brief Construct one complete worker staging population before packet admission.
	 * @param domains Sorted unique domains with exact capacities and sorted unique keys.
	 * @param numa_node Exact nonnegative worker host-memory node.
	 * @return Complete owner, or shape/overflow/allocation failure with no live packet ownership.
	 */
	[[nodiscard]] static common::status_or<std::unique_ptr<worker_packet_staging>>
	create(std::span<const worker_packet_staging_domain> domains, int32_t numa_node);
	/** @brief A region and its roles have one reclamation owner. */
	worker_packet_staging(const worker_packet_staging &) = delete;
	/** @brief Reject duplicate region ownership. */
	worker_packet_staging &operator=(const worker_packet_staging &) = delete;
	/** @brief Keep every borrowed domain address stable. */
	worker_packet_staging(worker_packet_staging &&) = delete;
	/** @brief Reject replacement beneath kernel or activation borrows. */
	worker_packet_staging &operator=(worker_packet_staging &&) = delete;
	/** @brief Prove all roles empty, destroy controls in reverse order, then unmap once. */
	~worker_packet_staging();
	/** @return Stable domain views in their admitted order. */
	[[nodiscard]] std::span<packet_epoch_input_staging> domains() noexcept
	{
		return domains_;
	}
	/** @return Exact mapped usable byte count, including controls and pointer arrays. */
	[[nodiscard]] std::size_t storage_bytes() const noexcept
	{
		return storage_.size();
	}
	/** @return Borrowed allocation geometry for cold inspection; valid until this owner is destroyed. */
	[[nodiscard]] const numa_memory_region &storage_region() const noexcept
	{
		return storage_;
	}

    private:
	/** @brief Begin empty cold construction before acquiring any mapping. */
	worker_packet_staging() noexcept = default;
	numa_memory_region storage_;			 ///< Sole complete worker staging region.
	std::span<packet_epoch_input_staging> domains_;	 ///< Completed placement-constructed domain prefix.
};

}  // namespace kinetum::dp
