// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file packet_worker_kernel.cpp
 * @brief Pre-resolved packet worker and exact endpoint-transition integration.
 * @author Fleming Patel
 */

#include "src/dp/packet_worker_kernel.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <exception>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include <kinetum/algo/compact_index_set.hpp>
#include <kinetum/algo/platform.hpp>
#include <kinetum/kinetum_sdk.h>

#include "src/common/runtime_sizing.hpp"
#include "src/common/time.hpp"
#include "src/dp/active/worker_active_stage_scheduler.hpp"
#include "src/dp/edge_condition.hpp"
#include "src/dp/epoch/boundary_epoch_channel.hpp"
#include "src/dp/epoch/epoch_transition_certificate.hpp"
#include "src/dp/epoch/epoch_transition_staging.hpp"
#include "src/dp/epoch/worker_boundary_receiver.hpp"
#include "src/dp/epoch/worker_boundary_sender.hpp"
#include "src/dp/epoch/worker_epoch_activation.hpp"
#include "src/dp/io_contract.hpp"
#include "src/dp/lifecycle/lifecycle_context.hpp"
#include "src/dp/module/module_epoch_store.hpp"
#include "src/dp/module/module_manager.hpp"
#include "src/dp/module/worker_module_health.hpp"
#include "src/dp/numa_memory.hpp"
#include "src/dp/packet.hpp"
#include "src/dp/packet_mechanism.hpp"
#include "src/dp/packet_work_key.hpp"
#include "src/dp/worker_packet_staging.hpp"
#include "src/dp/local_packet.hpp"
#include "src/dp/worker_input_scheduler.hpp"
#include "src/dp/worker_lifecycle.hpp"
#include "src/dp/worker_runtime_command.hpp"
#include "src/dp/worker_runtime_telemetry.hpp"
#include "src/provider/compiled_provider_topology.hpp"
#include "src/provider/provider_runtime_materialization.hpp"

namespace kinetum::dp
{
namespace
{

// =============================================================================
// Worker identities and cold lookup helpers
// =============================================================================

/** Maximum records passed through one packet callback. */
constexpr std::size_t MAX_BURST = kinetum::common::runtime_sizing::PACKET_MAX_BURST_SIZE;
/** Absence sentinel for a pre-resolved runtime table ordinal. */
constexpr uint32_t INVALID_RUNTIME_ORDINAL = std::numeric_limits<uint32_t>::max();

static_assert(MAX_BURST > 0 && MAX_BURST <= std::numeric_limits<uint16_t>::max());

/** Exact ABI receive-callback type used to classify source schedules. */
using receive_burst_function = decltype(packet_rx_burst_operations::receive_burst);

/** @brief Once-selected source polling shape for one exact owner worker. */
enum class source_kernel_kind : uint8_t {
	NO_SOURCES = 1,	    ///< Owner with no native RX source.
	HOMOGENEOUS = 2,    ///< Every source shares one exact receive callback target.
	HETEROGENEOUS = 3,  ///< Source schedule carries distinct pre-resolved callbacks.
};

/** Worker-owned input staging retaining exact per-epoch packet ownership. */
using local_work_staging = packet_epoch_input_staging;
static_assert(alignof(local_work_staging) == kinetum::algo::CACHE_LINE_SIZE,
	      "worker input-staging ownership must retain cache-line isolation");
static_assert(sizeof(local_work_staging) % kinetum::algo::CACHE_LINE_SIZE == 0u,
	      "worker input-staging extent must occupy complete cache lines");

/** @brief Non-failing disposition after one accepted storage transition. */
enum class transition_post_action : uint8_t {
	RX_EXECUTE = 1,	    ///< Stream-to-stage transition completed.
	LOCAL_EXECUTE = 2,  ///< Stage-to-stage transition completed locally.
	BOUNDARY_SEND = 3,  ///< Stage-to-stage transition completed for a remote owner.
	TX_SUBMIT = 4,	    ///< Stage-to-stream transition completed.
};

/**
 * @brief Compare one compact endpoint against exact compiled endpoint facts.
 * @param left Candidate compiled endpoint.
 * @param kind Required endpoint namespace.
 * @param endpoint_index Required compact identity within that namespace.
 * @return true only when both namespace and index match.
 */
[[nodiscard]] bool endpoint_equal(const provider::compiled_packet_path_endpoint &left,
				  provider::compiled_packet_path_endpoint_kind kind, uint32_t endpoint_index) noexcept
{
	return left.kind == kind && left.endpoint_index == endpoint_index;
}

/**
 * @brief Check sorted compact membership without allocating.
 * @param values Sorted immutable membership vector.
 * @param value Candidate element to locate.
 * @return true when the vector contains the exact value.
 * @tparam value_type Ordered compact identity type.
 */
template <typename value_type>
[[nodiscard]] bool sorted_contains(const std::vector<value_type> &values, value_type value) noexcept
{
	return std::binary_search(values.begin(), values.end(), value);
}

}  // namespace

// =============================================================================
// Worker execution state and operations
// =============================================================================

/** @brief Complete pre-resolved state and sole execution owner for one packet worker. */
class packet_worker_kernel::implementation final {
	struct execution_views;

    public:
	class construction;
	/**
	 * @brief Adopt complete local tables and transfer the cold builder's independent owners.
	 * @param source Validated construction state, left without transferred ownership.
	 * @param views Complete typed views into this implementation's allocation.
	 */
	implementation(construction &source, const execution_views &views) noexcept;

	/** @brief Fail stop if worker-owned packet state survives kernel teardown. */
	~implementation() noexcept;

	/**
	 * @brief Bind and revalidate one already activated owner-local epoch.
	 *
	 * @param bootstrap_epoch Exact valid epoch activated for every owned context.
	 * @param now_ns Sole owner-worker cached monotonic publication timestamp.
	 */
	void bind_bootstrap_epoch(uint64_t bootstrap_epoch, uint64_t now_ns) noexcept;

	/**
	 * @brief Run the sole owner-worker loop.
	 */
	void run() noexcept;

	/** @return Exact compact worker identity. */
	[[nodiscard]] uint32_t worker_index() const noexcept
	{
		return worker_index_;
	}

	/** @copydoc packet_worker_kernel::packet_inputs */
	[[nodiscard]] std::span<const worker_packet_input_binding> packet_inputs() const noexcept
	{
		return packet_inputs_;
	}
	/** @copydoc packet_worker_kernel::try_read_epoch_ownership */
	[[nodiscard]] publication_read_result try_read_epoch_ownership(worker_epoch_ledger_snapshot &out) const noexcept
	{
		return epoch_ledger_ != nullptr ? epoch_ledger_->try_read(out) : publication_read_result::UNAVAILABLE;
	}

	/** @copydoc packet_worker_kernel::quiescence_reader_registration */
	[[nodiscard]] kinetum::algo::quiescence_reader &quiescence_reader_registration() noexcept
	{
		return quiescence_reader_;
	}
	/** @copydoc packet_worker_kernel::lifecycle_record */
	[[nodiscard]] worker_lifecycle_context &lifecycle_record() noexcept
	{
		return lifecycle_;
	}

	/** @copydoc packet_worker_kernel::transition_certificate_source */
	[[nodiscard]] epoch_transition_certificate_worker_source transition_certificate_source() const noexcept
	{
		if (epoch_ledger_ == nullptr || epoch_activation_ == nullptr || boundary_sender_ == nullptr ||
		    boundary_receiver_ == nullptr || !quiescence_reader_.bound()) {
			std::terminate();
		}
		return {
			.ledger = epoch_ledger_.get(),
			.activation = epoch_activation_.get(),
			.sender = boundary_sender_.get(),
			.receiver = boundary_receiver_.get(),
			.reader = &quiescence_reader_,
		};
	}

    private:
	// =============================================================================
	// Routing and stage tables
	// =============================================================================

	/** @brief Borrow immutable execution tables after their cold construction completes. */
	template <typename value_type>
	using execution_array = std::span<const value_type>;
	/** @brief Temporary construction storage, never retained by packet execution. */
	template <typename value_type>
	using construction_array = std::vector<value_type>;

	/** @brief One exact pre-resolved directed stage target. */
	template <template <typename> class sequence>
	struct route_target_record {
		uint32_t stage_instance_index{provider::INVALID_COMPILED_PROVIDER_INDEX};	///< Destination stage.
		uint16_t logical_stage_index{provider::INVALID_COMPILED_STAGE_INSTANCE_INDEX};	///< Logical stage.

		uint32_t boundary_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Exact cross-worker edge.
		uint32_t sender_ordinal{INVALID_RUNTIME_ORDINAL};  ///< Direct owner-local sender policy.
		sequence<uint32_t> transition_by_storage_domain;   ///< Direct transition or invalid sentinel.
	};
	using route_target = route_target_record<execution_array>;  ///< Published immutable target projection.

	/** @brief One priority matcher referring to a pre-resolved target ordinal. */
	struct priority_route {
		common::compiled_packet_route_condition condition{};	///< Allocation-free predicate.
		uint32_t group_ordinal{INVALID_RUNTIME_ORDINAL};	///< Exact logical destination group.
		uint32_t pull_target_ordinal{INVALID_RUNTIME_ORDINAL};	///< Same-owner PULL target, if any.
	};

	/** @brief Cold-proved logical destination and its complete permitted context set. */
	template <template <typename> class sequence>
	struct route_group_record {
		const kinetum_receive_affinity *receive_affinity{nullptr};  ///< Borrowed immutable stage mapping.
		uint16_t logical_stage_index{provider::INVALID_COMPILED_STAGE_INSTANCE_INDEX};	///< Logical successor.
		uint32_t direct_target_ordinal{INVALID_RUNTIME_ORDINAL};  ///< Same-lane or explicit PULL target.
		kinetum_select_contexts_fn select_contexts{nullptr};  ///< Declared selector; null for direct routes.
		uint32_t context_count{0};			      ///< Complete generation-fixed module population.
		sequence<uint32_t> permitted_ordinals;		      ///< Canonical permitted context set.
		sequence<uint64_t> permitted_bitmap;		      ///< Read-only exact membership projection.
		sequence<uint32_t> target_by_context_ordinal;	      ///< Direct context-to-concrete-target lookup.
	};
	using route_group = route_group_record<execution_array>;  ///< Published immutable selector projection.

	/** @brief One exact worker-owned stage mechanism and routing table. */
	template <template <typename> class sequence, typename membership_type>
	struct stage_record {
		uint32_t local_input{INVALID_RUNTIME_ORDINAL};	///< RX binding for a proven local typed key.
		uint32_t local_next{INVALID_RUNTIME_ORDINAL};	///< Next global stage instance for a local action.
		local_packet_fields live_fields{};		///< Unknown fields required when this key executes.
		bool map_on_entry{};			 ///< First CPU observer borrows bytes from the original owner.
		bool single_output_group{false};	 ///< Every legal disposition uses the same unconditional group.
		bool owned{false};			 ///< Whether this global compact slot belongs to the worker.
		uint32_t telemetry_ordinal{UINT32_MAX};	 ///< Direct owner-local telemetry row.
		const provider::compiled_provider_stage_instance *facts{nullptr};     ///< Immutable stage facts.
		const provider::compiled_logical_stage *logical{nullptr};	      ///< Immutable logical semantics.
		module::module_epoch_store *module_store{nullptr};		      ///< Exact module view authority.
		packet_mechanism_kind mechanism{packet_mechanism_kind::RX};	      ///< Platform mechanism.
		int32_t region_id{-1};						      ///< Sole owner region.
		uint32_t rx_stream_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Exact ingress source.
		uint32_t stage_bound_tx_stream_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< TX-stage egress.

		sequence<route_target_record<sequence>> targets;  ///< Unique authored outgoing targets.
		sequence<uint32_t> target_by_stage_instance;	  ///< Global target to local ordinal.
		sequence<uint32_t> group_by_logical_stage;	  ///< Explicit logical successor lookup.
		sequence<route_group_record<sequence>> groups;	  ///< One group per logical successor.
		sequence<uint32_t> fanout_group_ordinals;	  ///< Authored logical branch order.
		sequence<priority_route> priority_routes;	  ///< Compiler-established evaluation order.
		membership_type reachable_storage_domains;	  ///< O(1) executable-domain gate.
		sequence<uint32_t> admission_reserves;	///< Precomputed protection per reachable storage domain.
		sequence<uint32_t> execution_keys;	///< Pre-resolved EXECUTE key by storage domain.
		sequence<uint32_t> boundary_send_keys;	///< Post-transition sender key by carried domain.
		/** @param target Explicit logical successor selected by the callback.
		 * @return Bound group ordinal, or the invalid ordinal for a foreign target.
		 */
		[[nodiscard]] uint32_t explicit_group(uint16_t target) const noexcept
		{
			return target < group_by_logical_stage.size() ? group_by_logical_stage[target] :
									INVALID_RUNTIME_ORDINAL;
		}

		/** @param target Requested logical stage or the unset default.
		 * @return Whether the lane selects this stage's sole legal group.
		 */
		[[nodiscard]] bool selects_single_group(uint16_t target) const noexcept
		{
			return target == KINETUM_NEXT_STAGE_UNSET || explicit_group(target) == 0u;
		}
	};
	using stage_runtime = stage_record<execution_array, algo::compact_index_set_view>;  ///< Frozen stage tables.

	// =============================================================================
	// Packet scratch and I/O streams
	// =============================================================================

	/**
	 * @brief Transient packet prefixes, placed and prefaulted on the owning worker's NUMA node.
	 *
	 * RX slots are null before each call. Within the requested range, only the
	 * returned prefix may be populated; those slots are cleared after their last
	 * read. Pending output retains local reservations until dispatch, and
	 * pending_count bounds reads of its record array.
	 */
	struct alignas(kinetum::algo::CACHE_LINE_SIZE) execution_scratch {
		std::array<packet_record *, MAX_BURST> rx_records{};	  ///< Exact provider RX prefix.
		std::array<packet_record *, MAX_BURST> local_records{};	  ///< DATA admission or subsequent key service.
		std::array<packet_record *, MAX_BURST> module_records{};  ///< Compatible module input prefix.
		module_batch_scratch module{};				  ///< Sole packet ABI projection.
		kinetum_context_selection_batch selection{};		  ///< Read-only selector flow projection.
		std::array<uint32_t, MAX_BURST> selected_contexts{};	  ///< Selector output ordinals.

		std::array<packet_record *, MAX_BURST> pending_records{};	     ///< Contiguous output prefix.
		stage_runtime *pending_stage{nullptr};				     ///< Source stage.
		const route_group *pending_group{nullptr};			     ///< Logical destination.
		uint32_t pending_domain{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Retained reservation domain.
		uint16_t pending_count{0};					     ///< Occupied output prefix.
	};
	static_assert(std::is_standard_layout_v<execution_scratch>);
	static_assert(std::is_trivially_destructible_v<execution_scratch>);
	static_assert(sizeof(execution_scratch) % kinetum::algo::CACHE_LINE_SIZE == 0u);

	/** @brief One exact worker-owned RX queue and stream-to-stage edge. */
	struct rx_stream_runtime {
		rx_request_sizes requests;			  ///< Queue capacities admitted for both epoch roles.
		uint32_t admission_reserve{0};			  ///< Protection before RX storage conversion.
		uint32_t input_ordinal{INVALID_RUNTIME_ORDINAL};  ///< Index in this worker's RX bindings.
		uint32_t telemetry_ordinal{UINT32_MAX};		  ///< Pre-resolved owner-local stream counter row.
		uint32_t local_target{INVALID_RUNTIME_ORDINAL};	  ///< Sole local successor needing no conversion.

		const provider::compiled_provider_io_stream *facts{nullptr};  ///< Plan facts for the owned RX stream.
		const packet_rx_burst_operations *operations{nullptr};	      ///< Direct provider burst target.

		uint32_t stage_instance_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< RX stage.
		uint32_t storage_domain_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Native RX storage.
		uint32_t delivery_key{INVALID_RUNTIME_ORDINAL};	 ///< Exact RX_DELIVER key in either role.
		uint32_t transition_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Stream-to-stage edge.
	};

	/** @brief One exact worker-owned TX queue and stage-to-stream edge table. */
	template <template <typename> class sequence, typename membership_type>
	struct tx_stream_record {
		uint32_t telemetry_ordinal{UINT32_MAX};	 ///< Pre-resolved owner-local stream counter row.
		bool owned{false};			 ///< Whether this compact stream is submitted here.

		const provider::compiled_provider_io_stream *facts{nullptr};  ///< Immutable stream facts.
		const packet_tx_burst_operations *operations{nullptr};	      ///< Direct provider burst target.

		uint32_t stage_instance_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Attached TX stage.
		membership_type accepted_storage_domains;	  ///< Immutable O(1) TX storage admission.
		sequence<uint32_t> transition_by_storage_domain;  ///< Stage-to-stream transition table.
	};
	using tx_stream_runtime = tx_stream_record<execution_array, algo::compact_index_set_view>;  ///< Frozen TX view.

	// =============================================================================
	// Storage handoff and retirement
	// =============================================================================

	/**
	 * @brief One grouped exact provider transition invocation.
	 *
	 * The returned prefix consumes source ownership and provides destination
	 * records. Unaccepted sources remain unchanged and resume through retry_key.
	 * Destination slots are null before each call; only the returned prefix may
	 * be populated, and those slots are cleared after dispatch.
	 */
	struct transition_batch {
		std::array<packet_private, MAX_BURST> metadata{};  ///< Authority snapshot across callback.

		bool owned{false};	 ///< Transition belongs to this worker schedule.
		bool configured{false};	 ///< One endpoint use established retry/post behavior.
		const provider::compiled_storage_transition *facts{nullptr};  ///< Immutable transition facts.
		const kinetum_provider_storage_transition_operations *operations{nullptr};  ///< Burst target.

		packet_work_phase retry_phase{packet_work_phase::STAGE_DELIVER};  ///< Unaccepted suffix state.
		uint32_t admission_reserve{0};			  ///< Protected slots at the copy destination.
		uint32_t retry_key{INVALID_RUNTIME_ORDINAL};	  ///< Exact source-domain continuation key.
		uint32_t completed_key{INVALID_RUNTIME_ORDINAL};  ///< Destination-domain key; absent for direct TX.
		transition_post_action post_action{transition_post_action::LOCAL_EXECUTE};  ///< Accepted prefix state.

		std::array<packet_record *, MAX_BURST> sources{};	///< Exact attempted source owners.
		std::array<packet_record *, MAX_BURST> destinations{};	///< Accepted destination owners.
		uint16_t count{0};					///< Current bounded group size.
	};

	/** @brief One cold sorted lookup key for an owned packet-path transition. */
	struct transition_lookup_entry {
		provider::compiled_packet_path_endpoint_kind from_kind{
			provider::compiled_packet_path_endpoint_kind::IO_STREAM};  ///< Source namespace.
		uint32_t from_index{0};						   ///< Source compact identity.
		provider::compiled_packet_path_endpoint_kind to_kind{
			provider::compiled_packet_path_endpoint_kind::IO_STREAM};  ///< Destination namespace.
		uint32_t to_index{0};						   ///< Destination compact identity.
		uint32_t from_storage_domain{0};				   ///< Source storage identity.
		uint32_t transition_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Direct operation.

		/** @return The endpoint/domain key shared by sorting, duplicate checks and lookup. */
		[[nodiscard]] auto key() const noexcept
		{
			return std::tuple{static_cast<uint8_t>(from_kind), from_index, static_cast<uint8_t>(to_kind),
					  to_index, from_storage_domain};
		}
	};

	/**
	 * @brief One grouped exact provider TX invocation.
	 *
	 * Metadata, lengths and storage domains are captured before TX. Accepted
	 * records may already be reclaimed when the call returns; their accounting
	 * uses these snapshots.
	 */
	template <typename stream_type>
	struct tx_batch_record {
		local_packet **local_prefix{};	///< Private TX prefix for this stream's bound receipt inputs.
		std::array<packet_private, MAX_BURST> metadata{};  ///< Epoch/stage and suffix-integrity snapshots.
		/**
		 * @param a Original receipt.
		 * @param b Candidate receipt.
		 * @return Whether every byte after the timestamp matches.
		 */
		[[nodiscard]] static bool equal_body(const packet_private &a, const packet_private &b) noexcept
		{
			static_assert(offsetof(packet_private, timestamp_ns) == 0u);
			constexpr auto OFFSET = sizeof(a.timestamp_ns);
			return std::memcmp(reinterpret_cast<const std::byte *>(&a) + OFFSET,
					   reinterpret_cast<const std::byte *>(&b) + OFFSET, sizeof(a) - OFFSET) == 0;
		}
		/** @brief Materialize saved receipts before appending a nonmatching lane. */
		void expand() noexcept
		{
			if (common_metadata) {
				for (uint16_t index = 1u; index < count; ++index) {
					const auto timestamp = metadata[index].timestamp_ns;
					metadata[index] = metadata[0];
					metadata[index].timestamp_ns = timestamp;
					storage_domains[index] = storage_domains[0];
				}
				common_metadata = false;
			}
		}
		bool owned{false};				    ///< Stream belongs to this worker.
		const stream_type *stream{nullptr};		    ///< Stable pre-resolved stream.
		std::array<packet_record *, MAX_BURST> records{};   ///< Exact caller-owned records.
		std::array<uint32_t, MAX_BURST> lengths{};	    ///< Pre-call byte counts for accepted ownership.
		std::array<uint16_t, MAX_BURST> storage_domains{};  ///< Pre-call original domains.
		uint16_t count{0};				    ///< Current bounded group size.
		bool common_metadata{false};  ///< Lane zero owns the shared metadata body and domain.
		uint32_t common_bytes{0u};    ///< At most MAX_BURST admitted uint16-sized packets.
		static_assert(MAX_BURST <= UINT32_MAX / UINT16_MAX);
	};
	using tx_batch = tx_batch_record<tx_stream_runtime>;  ///< Live TX batch bound to a published stream.

	/** @brief One grouped exact storage-domain retirement invocation. */
	struct release_batch {
		local_packet_pool *local{};  ///< Receipt storage when a bound input uses this domain.
		const packet_storage_domain_operations *operations{nullptr};  ///< Exact retirement owner.
		std::array<packet_record *, MAX_BURST> records{};	      ///< Exact owned records.
		uint16_t count{0};					      ///< Current bounded group size.
	};

	// =============================================================================
	// Execution table publication
	// =============================================================================

	/** @brief One owner-local queue entry in the fixed hot iteration order. */
	struct local_queue_schedule_entry {
		uint32_t storage_domain_index{provider::INVALID_COMPILED_PROVIDER_INDEX};  ///< Global domain index.
		local_work_staging *staging{nullptr};  ///< Stable active/future role owner.
	};

	/** @brief NUMA-local projection shared by epoch and shutdown propagation. */
	struct cut_group {
		std::span<const uint32_t> inputs;   ///< Incoming dependencies in receiver order.
		std::span<const uint32_t> outputs;  ///< Nonempty ordinal group in sender order.
	};

	/**
	 * @brief Complete frozen tables and scratch borrowed from the kernel's one allocation.
	 *
	 * The mapping must remain live while these views are used. Module, staging
	 * and boundary pointers borrow separate owners; placing their pointer arrays
	 * on this worker's node does not establish the pointees' placement.
	 */
	struct execution_views {
		std::span<local_packet *> local_scratch;  ///< Dequeue scratch allocated only for local receipts.
		std::span<const worker_packet_input_binding> inputs;  ///< Actual bound inputs in compiled order.
		std::span<lifecycle::lifecycle_context_owner *> module_telemetry;  ///< Exact worker context projection.
		std::span<lifecycle::lifecycle_context_owner *> module_telemetry_by_context;  ///< Direct return lookup.
		std::span<local_work_staging *> local_staging_by_domain;     ///< Direct domain role lookup.
		std::span<release_batch> release_batches;		     ///< Mutable retirement groups.
		std::span<local_queue_schedule_entry> local_queue_schedule;  ///< Immutable domain service order.
		std::span<release_batch *> release_flush_schedule;	     ///< Direct retirement order.
		std::span<stage_runtime> stages;			     ///< Exact stage execution views.
		std::span<rx_stream_runtime> rx_streams;		     ///< Exact RX operations and identities.
		std::span<tx_stream_runtime> tx_streams;		  ///< Exact TX operations and admission views.
		std::span<transition_batch> transition_batches;		  ///< Mutable transfer groups.
		std::span<transition_batch *> transition_flush_schedule;  ///< Direct transfer order.
		std::span<tx_batch> tx_batches;				  ///< Mutable transmit groups.
		std::span<rx_stream_runtime *> rx_inputs;		  ///< Direct RX admission projection.
		std::span<tx_stream_runtime *> tx_flush_schedule;	  ///< Direct TX flush projection.
		std::span<const cut_group> cuts;			  ///< Immutable output dependencies.
		std::span<boundary_epoch_channel *> inbound_boundaries;	  ///< Shared inbound channel identities.
		std::span<packet_record *> fanout_clones;		  ///< Mutable clone prefix.
		execution_scratch *scratch{nullptr};			  ///< Exact local callback and packet scratch.
	};

	// =============================================================================
	// Worker operations
	// =============================================================================

	/** @return OK after binding exact module and source-role activation participants. */
	[[nodiscard]] common::status initialize_epoch_activation_();
	/** @return OK after materializing the exact active schedule, if any. */
	[[nodiscard]] common::status initialize_active_scheduler_();
	/** @return OK after binding every exact module context to owner-worker health. */
	[[nodiscard]] common::status initialize_module_health_();

	/**
	 * @brief Refresh and retain the sole timestamp for all work in this turn.
	 * @return Exact platform monotonic turn timestamp.
	 */
	[[nodiscard]] KINETUM_ALWAYS_INLINE uint64_t refresh_turn_time_() noexcept
	{
		cached_turn_time_ns_ = common::update_cached_ns();
		return cached_turn_time_ns_;
	}

	/**
	 * @brief Publish every owned sender/receiver boundary transport once.
	 *
	 * The sole worker calls this after Bootstrap binding and once after grouped
	 * packet work each turn. Work is fixed in the compiled endpoint count and
	 * performs no allocation, lock, clock read, formatting, or retry loop.
	 * @param force Publish both directions at transition and lifetime edges.
	 */
	void publish_boundary_transport_(bool force) noexcept;
	/** @brief Dispatch one bounded returned telemetry-bank prefix to exact owners. */
	void service_telemetry_returns_() noexcept;
	/**
	 * @brief Record one owner cadence result in bounded return-poll state.
	 * @param need Whether a return is expected or one reclaimed return may exist.
	 */
	void record_telemetry_return_need_(runtime_telemetry_return_need need) noexcept;
	/**
	 * @brief Record one worker-detected protocol fault before fail-closed disposition.
	 * @param code Violated packet/epoch invariant.
	 * @param disposition Required ownership disposition.
	 * @param boundary_index Affected boundary, or UINT32_MAX when unrelated.
	 * @param context_index Affected module context, or UINT32_MAX when unrelated.
	 * @param stage_instance_index Affected stage instance, or UINT32_MAX when unrelated.
	 * @param observed_epoch Packet, owner, or control epoch observed at the failure.
	 * @param expected_value Expected sequence, count, or identity selected by the fault code.
	 * @param observed_value Actual value that violated the expectation.
	 */
	void record_protocol_fault_(epoch_protocol_fault_code code, epoch_protocol_fault_disposition disposition,
				    uint32_t boundary_index, uint32_t context_index, uint32_t stage_instance_index,
				    uint64_t observed_epoch, uint64_t expected_value, uint64_t observed_value) noexcept;
	/** @brief Start or coalesce one bounded module-context publication sweep. */
	void schedule_module_telemetry_sweep_() noexcept;

	/**
	 * @param storage_domain_index Exact global storage-domain index.
	 * @return Mutable owner-local queue-role owner, or null when unscheduled/out of range.
	 */
	[[nodiscard]] local_work_staging *local_staging_(uint32_t storage_domain_index) noexcept;

	/**
	 * @param record Candidate packet record.
	 * @param expected_domain Exact expected compact storage-domain identity.
	 * @return true when the record belongs to the exact materialized generation/domain.
	 */
	[[nodiscard]] bool validate_record_(const packet_record *record, uint32_t expected_domain) const noexcept;
	/**
	 * @param record Candidate packet record.
	 * @return Validated compact storage-domain identity, or the invalid sentinel.
	 */
	[[nodiscard]] uint32_t record_storage_domain_(const packet_record *record) const noexcept;
	/**
	 * @param staging Worker-local staging for the selected domain, or null if absent.
	 * @param protected_slots Lower bound for free slots after this admission.
	 * @return true when one owner-local publication slot was reserved.
	 */
	[[nodiscard]] static bool reserve_local_slot_(local_work_staging *staging, uint32_t protected_slots) noexcept;
	/**
	 * @brief Publish one packet through a previously retained local reservation.
	 *
	 * @param storage_domain_index Exact reserved local queue identity.
	 * @param key Exact pre-resolved continuation key within this domain.
	 * @param record Exact packet ownership to publish.
	 */
	void commit_local_reservation_(uint32_t storage_domain_index, uint32_t key, packet_record *record) noexcept;
	/**
	 * @brief Release an exact retained local reservation count without publication.
	 *
	 * @param storage_domain_index Exact reserved local queue identity.
	 * @param count Number of retained reservations to return.
	 */
	void release_local_reservation_(uint32_t storage_domain_index, std::size_t count = 1u) noexcept;

	/**
	 * @brief Poll one exact RX queue through the caller-selected burst target.
	 *
	 * @param stream Pre-resolved owner-local RX stream.
	 * @param receive_burst Exact provider burst callback.
	 * @param allowance Positive remainder of this input's bounded opportunity.
	 * @param cached_time Owner-loop timestamp applied to accepted records.
	 * @return Transferred plus rejected work, and whether the input yielded.
	 */
	[[nodiscard]] algo::service_result poll_one_rx_(rx_stream_runtime &stream, receive_burst_function receive_burst,
							uint16_t allowance, uint64_t cached_time) noexcept;
	/**
	 * @brief Execute the common owner loop with one preselected source-polling shape.
	 *
	 * @tparam has_active_scheduler true for an active-capable worker.
	 * @tparam has_async_scheduler true only for a tracked-async active worker.
	 * @tparam poll_source_type Allocation-free callable for one admitted RX input.
	 * @param poll_source Pre-resolved source polling operation, given its ordinal,
	 *        positive allowance, and the cached turn timestamp.
	 */
	template <bool has_active_scheduler, bool has_async_scheduler, typename poll_source_type>
	void run_loop_(poll_source_type poll_source) noexcept;
	/**
	 * @brief Consume one new immutable transition/stop command at a turn boundary.
	 * @return true when STOP is current; false for RUN or a consumed transition.
	 */
	[[nodiscard]] KINETUM_ALWAYS_INLINE bool consume_runtime_command_() noexcept;
	/**
	 * @brief Validate and consume one pointer-distinct command off the fixed path.
	 * @param command Newly observed candidate record; null is terminate-class.
	 * @return true only for STOP; false after exact TRANSITION binding.
	 */
	[[nodiscard]] KINETUM_COLD KINETUM_NOINLINE bool
	consume_changed_runtime_command_(const worker_runtime_command_record *command) noexcept;
	/**
	 * @brief Complete one bounded transition turn after grouped packet work.
	 *
	 * Every outbound CUT must be channel-owned and every inbound CUT drained
	 * before local activation. Modules, queue roles, ledger truth, receiver
	 * marking, and ACK submission then execute without packet interleaving.
	 *
	 * @param now_ns Sole cached timestamp for a possible telemetry activation.
	 */
	void service_transition_after_packet_work_(uint64_t now_ns) noexcept;
	/**
	 * @brief Admit one bounded DATA prefix without bypassing its FIFO head.
	 * @param boundary Exact receiver-owned input channel.
	 * @param draining Inspect the FIFO directly during shutdown or an epoch transition.
	 * @param allowance Positive remainder of this input's bounded opportunity.
	 * @return Transferred records and whether the input yielded on an empty ring.
	 */
	[[nodiscard]] algo::service_result drain_one_boundary_(boundary_epoch_channel &boundary, bool draining,
							       uint16_t allowance) noexcept;
	/**
	 * @brief Service each active domain's original ready prefix within its 64-record budget.
	 * @tparam has_active_scheduler Compile-time worker-loop specialization.
	 * @tparam has_async_scheduler Compile-time tracked-async specialization.
	 */
	template <bool has_active_scheduler, bool has_async_scheduler>
	void process_local_queues_() noexcept;
	/**
	 * @brief Execute one key's already reserved platform or continuation batch.
	 *
	 * @param phase Exact key's continuation mechanism.
	 * @param records Validated packet prefix retaining outstanding reservations.
	 * @param stage Already validated owner-local execution identity.
	 * @param reserved_domain Sole storage-domain reservation owner.
	 */
	void process_work_batch_(packet_work_phase phase, std::span<packet_record *const> records, stage_runtime &stage,
				 uint32_t reserved_domain) noexcept;
	/** @brief Execute one occupied local key under its bound input, active epoch and original storage.
	 * @param key Scheduled executable stage and phase.
	 * @param stage Bound actions for the key.
	 * @param domain Original storage and staging owner.
	 * @param epoch Active ledger identity.
	 * @param packets Occupied typed FIFO prefix.
	 */
	void service_local_(const packet_work_key &key, uint32_t domain, stage_runtime &stage, uint64_t epoch,
			    std::span<local_packet *const> packets) noexcept;
	/**
	 * @brief Invoke one pre-resolved platform stage mechanism.
	 *
	 * @param record Sole packet ownership already validated by the active-role dispatcher.
	 * @param stage Exact current stage runtime.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void execute_stage_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Execute one available contiguous module prefix without waiting to fill it.
	 * @tparam has_active_scheduler Compile-time worker-loop specialization.
	 * @tparam has_async_scheduler Compile-time tracked-async specialization.
	 * @param records Prefix validated by the active-role dispatcher, retaining local reservations.
	 * @param stage Sole executable context for the complete prefix.
	 * @param reserved_domain Original storage and reservation owner.
	 */
	template <bool has_active_scheduler, bool has_async_scheduler>
	void execute_module_batch_(std::span<packet_record *const> records, stage_runtime &stage,
				   uint32_t reserved_domain) noexcept;
	/**
	 * @brief Route one successfully executed stage result without provider selection.
	 *
	 * @param record Sole packet ownership.
	 * @param stage Exact completed stage runtime.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void dispatch_stage_result_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Stamp and dispatch one nonempty prefix to an exact pre-resolved target.
	 *
	 * @param records Compatible owned prefix retaining its local reservations.
	 * @param stage Exact source stage runtime.
	 * @param target_ordinal Stage-local direct target ordinal.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void dispatch_target_prefix_(std::span<packet_record *const> records, stage_runtime &stage,
				     uint32_t target_ordinal, uint32_t reserved_domain) noexcept;
	/** @brief Dispatch a homogeneous prefix in order, retiring rejects at their original positions.
	 * @param records Occupied records for this stage, domain and active epoch.
	 * @param stage Stage with exactly one legal default group.
	 * @param domain Reserved storage domain.
	 * @param forward Nonthrowing per-lane mechanism or validated callback disposition.
	 */
	template <typename disposition>
	void dispatch_single_group_(std::span<packet_record *const> records, stage_runtime &stage, uint32_t domain,
				    disposition forward) noexcept;
	/**
	 * @brief Append to the existing contiguous output-group prefix without changing packet capacity.
	 * @param record Sole packet ownership.
	 * @param stage Exact source stage.
	 * @param group_ordinal Exact logical destination group.
	 * @param reserved_domain Original storage and reservation owner.
	 */
	void dispatch_one_group_(packet_record *record, stage_runtime &stage, uint32_t group_ordinal,
				 uint32_t reserved_domain) noexcept;
	/** @brief Resolve each output group and validate every foreign selection before transferring ownership. */
	void flush_stage_outputs_() noexcept;
	/**
	 * @brief Clone and dispatch one exact bounded unconditional fan-out.
	 *
	 * @param record Sole original packet ownership.
	 * @param stage Exact source stage runtime.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void dispatch_fanout_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Apply the stream-to-RX-stage storage edge before stage execution.
	 *
	 * @param record Sole packet ownership.
	 * @param stage Exact destination RX stage.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void deliver_rx_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Apply the next-stage storage edge before local or boundary delivery.
	 *
	 * @param record Sole packet ownership.
	 * @param stage Exact source stage owning the selected route.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void deliver_stage_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Transfer contiguous compatible runs through exact sender policy.
	 *
	 * @param records Existing owned dispatch prefix, at most one worker burst.
	 * @param stage Exact source stage.
	 * @param reserved_domain Sole reservation owner for the prefix.
	 */
	void send_boundary_(std::span<packet_record *const> records, stage_runtime &stage,
			    uint32_t reserved_domain) noexcept;
	/**
	 * @brief Resolve and apply the TX-stage-to-stream storage edge.
	 *
	 * @param record Sole packet ownership.
	 * @param stage Exact TX stage runtime.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void deliver_tx_(packet_record *record, stage_runtime &stage, uint32_t reserved_domain) noexcept;

	/**
	 * @brief Resolve unset or explicit logical egress through the dense table.
	 *
	 * @param record Exact TX-bound packet observation.
	 * @param stage Exact TX stage runtime.
	 * @return Owner-local TX stream, or null for invalid/unowned egress.
	 */
	[[nodiscard]] tx_stream_runtime *resolve_tx_stream_(const packet_record &record,
							    const stage_runtime &stage) noexcept;
	/**
	 * @brief Transfer one reservation into a grouped exact storage-transition batch.
	 *
	 * @param transition_index Exact compact transition index.
	 * @param record Sole packet ownership.
	 * @param reserved_domain Current owner-local queue reservation.
	 * @return true when ownership entered the transition batch.
	 */
	[[nodiscard]] bool queue_transition_(uint32_t transition_index, packet_record *record,
					     uint32_t reserved_domain) noexcept;
	/**
	 * @brief Invoke one transition and conserve accepted and untouched ownership.
	 *
	 * @param batch Exact grouped transition invocation.
	 */
	void flush_transition_(transition_batch &batch) noexcept;
	/** @brief Flush every nonempty worker-owned transition batch. */
	void flush_transitions_() noexcept;
	/**
	 * @brief Transfer one exact TX-domain reservation into a grouped TX batch.
	 *
	 * @param stream Exact owner-local TX stream.
	 * @param record Sole packet whose executing TX stage was validated by worker
	 *        dispatch; a preceding storage transition preserves that metadata.
	 * @param reserved_domain Original domain whose local queue reservation transfers to this batch.
	 */
	void queue_tx_(tx_stream_runtime &stream, packet_record *record, uint32_t reserved_domain) noexcept;
	/**
	 * @tparam ingress Select RX delivery or terminal TX execution.
	 * @param records Nonempty FIFO prefix already admitted to this domain and epoch.
	 * @param stage Current executable stage.
	 * @param domain Original storage and reservation domain.
	 * @return True after completing the entire prefix. Refusal precedes stage accounting or ownership transfer.
	 */
	template <bool ingress>
	[[nodiscard]] bool process_io_prefix_(std::span<packet_record *const> records, stage_runtime &stage,
					      uint32_t domain) noexcept;
	/**
	 * @brief Submit one grouped TX batch and retire the untouched suffix exactly once.
	 *
	 * @param batch Exact grouped TX invocation.
	 */
	void flush_tx_(tx_batch &batch) noexcept;
	/** @brief Flush every nonempty worker-owned TX batch. */
	void flush_tx_batches_() noexcept;
	/** @brief Invoke each owner-local provider's conditional publication policy. */
	void maybe_flush_tx_() noexcept;
	/** @brief Submit all staged TX work and publish each exact provider queue finally. */
	void final_flush_tx_() noexcept;
	/**
	 * @brief Transfer one packet reservation into grouped storage retirement.
	 *
	 * @param record Sole packet ownership.
	 * @param reserved_domain Current owner-local queue reservation.
	 */
	void release_record_(packet_record *record, uint32_t reserved_domain) noexcept;
	/**
	 * @brief Retire one same-domain record group and release its reservations.
	 *
	 * @param batch Exact grouped storage-domain retirement invocation.
	 */
	void flush_release_(release_batch &batch) noexcept;
	/** @brief Flush every nonempty storage-domain retirement group. */
	void flush_releases_() noexcept;

	/**
	 * @brief Promote the already stamped next-stage identity to current authority.
	 *
	 * @param record Sole mutable packet record.
	 */
	void promote_next_stage_(packet_record &record) const noexcept;
	/**
	 * @brief Stamp one exact next-stage route without duplicating current ownership.
	 *
	 * @param record Sole mutable packet record.
	 * @param target Exact pre-resolved route target.
	 */
	void stamp_route_(packet_record &record, const route_target &target) const noexcept;
	/** @return true when every owner-local queue, batch, clone, and capacity reservation is drained. */
	[[nodiscard]] bool local_work_empty_() const noexcept;
	/** @return true only after every inbound producer closes and its DATA drains. */
	[[nodiscard]] bool inbound_closed_and_empty_() const noexcept;
	/** @brief Close every outbound producer exactly once after complete local drain. */
	void close_outbound_boundaries_() noexcept;
	/**
	 * @brief Copy and publish one active-origin prefix through common staging.
	 * @param state Exact packet-kernel implementation owner.
	 * @param stage_instance_index Exact active source stage.
	 * @param epoch Exact current active/source epoch.
	 * @param now_ns Sole worker-cached turn timestamp.
	 * @param batch Complete module-owned origin candidate.
	 * @param budget Maximum accepted prefix for this callback.
	 * @param origin_scratch Exact active-scheduler input projection.
	 * @param record_scratch Exact active-scheduler provider-result projection.
	 * @return Exact prefix transferred into common packet ownership.
	 */
	[[nodiscard]] static uint32_t emit_active_origins_(void *state, uint32_t stage_instance_index, uint64_t epoch,
							   uint64_t now_ns, const kinetum_emit_batch_t *batch,
							   uint32_t budget,
							   std::span<packet_origin_view> origin_scratch,
							   std::span<packet_record *> record_scratch) noexcept;
	/**
	 * @brief Stage one retained record for common dispatch or terminal drop.
	 * @param state Exact packet-kernel implementation owner.
	 * @param stage_instance_index Exact retaining active stage.
	 * @param record Sole retained record ownership.
	 * @param next_stage Logical target or KINETUM_NEXT_STAGE_UNSET.
	 * @param drop true for terminal release; false for common dispatch.
	 * @return true only after common staging accepts the disposition.
	 */
	[[nodiscard]] static bool publish_active_retained_(void *state, uint32_t stage_instance_index,
							   packet_record *record, uint16_t next_stage,
							   bool drop) noexcept;
	/**
	 * @brief Stage one retained record back to its exact active stage instance.
	 * @param state Exact packet-kernel implementation owner.
	 * @param stage_instance_index Exact retaining and recirculation stage.
	 * @param record Sole retained packet ownership.
	 * @return true only after exact local staging accepts ownership.
	 */
	[[nodiscard]] static bool publish_active_recirculated_(void *state, uint32_t stage_instance_index,
							       packet_record *record) noexcept;

	// =============================================================================
	// Generation references and worker state
	// =============================================================================

	uint32_t worker_index_{0};				    ///< Exact compact worker identity.
	const provider::compiled_provider_topology &topology_;	    ///< Sole immutable graph authority.
	const provider::materialized_provider_runtime &providers_;  ///< Exact provider generation.
	module::module_manager &modules_;			    ///< Exact module generation.
	worker_runtime_command_publication *commands_{nullptr};	    ///< Sole transition/stop publication.
	worker_runtime_telemetry *telemetry_{nullptr};		    ///< Exact owner-local telemetry banks.
	epoch_protocol_fault_latch *protocol_faults_{nullptr};	///< Process-generation transition-safety fault latch.
	std::span<lifecycle::lifecycle_context_owner *const> module_telemetry_;	 ///< Exact context telemetry owners.
	std::span<lifecycle::lifecycle_context_owner *> module_telemetry_by_context_;  ///< O(1) return dispatch.
	const provider::compiled_provider_worker_schedule *schedule_{nullptr};	       ///< Exact worker schedule.
	const common::compiled_transition_worker *worker_{nullptr};		       ///< Boundary/CPU ownership.

	std::unique_ptr<worker_packet_staging> staging_owner_;	      ///< Sole region for every worker-local role.
	std::span<local_work_staging *> local_staging_by_domain_;     ///< Immutable domain-indexed role borrows.
	std::span<release_batch> release_batches_;		      ///< Global domain-indexed retirement groups.
	std::span<local_queue_schedule_entry> local_queue_schedule_;  ///< Fixed owner-local queue iteration.
	std::span<release_batch *> release_flush_schedule_;	      ///< Fixed owner-local retirement order.
	std::span<stage_runtime> stages_;			      ///< Global stage-indexed direct table.
	std::span<rx_stream_runtime> rx_streams_;		      ///< Global stream-indexed RX table.
	std::span<tx_stream_runtime> tx_streams_;		      ///< Global stream-indexed TX table.
	std::span<transition_batch> transition_batches_;	      ///< Global transition-indexed groups.
	std::span<transition_batch *> transition_flush_schedule_;     ///< Fixed owner-local transition order.
	std::span<tx_batch> tx_batches_;			      ///< Global stream-indexed TX groups.
	std::span<rx_stream_runtime *> rx_inputs_;		      ///< Immutable ordinal-to-RX-operation projection.
	numa_owner<worker_input_scheduler> input_scheduler_;	      ///< Sole fair admission order on worker NUMA.
	std::span<tx_stream_runtime *> tx_flush_schedule_;	      ///< Fixed bounded TX flush order.
	std::span<const cut_group> cuts_;			      ///< Output dependencies on the worker node.
	std::span<boundary_epoch_channel *> inbound_boundaries_;      ///< Exact receiver channels.
	execution_scratch *scratch_{nullptr};		      ///< Scratch in the same mapping as the implementation.
	std::span<packet_record *> fanout_clones_;	      ///< Cold-sized per-packet clone scratch.
	numa_owner<worker_epoch_ledger> epoch_ledger_;	      ///< Sole owner-local epoch work authority.
	numa_owner<worker_boundary_sender> boundary_sender_;  ///< Ledger-borrowing sender-policy owner.
	numa_owner<worker_boundary_receiver> boundary_receiver_;      ///< Ledger-borrowing receiver policy.
	numa_owner<worker_active_stage_scheduler> active_scheduler_;  ///< Exact active/async stage owner.
	numa_owner<module::worker_module_health> module_health_;      ///< Exact module-health claim owner.
	numa_owner<worker_epoch_activation> epoch_activation_;	      ///< Exact local activation order.
	std::span<local_packet *> local_scratch_;		      ///< Worker-owned scratch for local ready keys.
	std::span<const worker_packet_input_binding> packet_inputs_;  ///< Indexed by worker-local RX ordinal.
	worker_lifecycle_context lifecycle_;			      ///< Sole worker-local launch and exit record.
	kinetum::algo::quiescence_reader quiescence_reader_;	      ///< Worker-owned exact config reader.
	source_kernel_kind source_kernel_{source_kernel_kind::NO_SOURCES};  ///< Once-selected source loop.
	receive_burst_function homogeneous_receive_burst_{nullptr};	    ///< Sole homogeneous callback target.
	bool outbound_closed_{false};					    ///< Exact-once shutdown publication.
	bool sent_boundary_work_{false};	     ///< A send attempt can change backpressure even on refusal.
	bool received_boundary_work_{false};	     ///< Successful dequeue since the last publication.
	bool run_started_{false};		     ///< Sole owner entered the loop once.
	bool run_finished_{false};		     ///< Complete drain and final flush succeeded.
	uint64_t cached_turn_time_ns_{0};	     ///< Sole turn timestamp for packet callbacks and active services.
	std::size_t module_telemetry_cursor_{0};     ///< Bounded round-robin context publication cursor.
	std::size_t module_telemetry_remaining_{0};  ///< Contexts left in the current cadence sweep.
	std::size_t telemetry_cadence_returns_expected_{0};  ///< Ordinary completed banks awaiting return.
	bool module_telemetry_sweep_queued_{false};	     ///< One coalesced cadence behind the active sweep.
	bool telemetry_return_poll_requested_{false};	     ///< One bounded reclaimed-return probe is due.
	const worker_runtime_command_record *observed_command_{nullptr};  ///< Last consumed non-STOP command.
};

// =============================================================================
// Cold construction and publication into worker NUMA storage
// =============================================================================

/** @brief Fallible topology construction whose heap-backed tables never enter packet execution. */
class packet_worker_kernel::implementation::construction final {
	friend class implementation;
	using stage_runtime = stage_record<construction_array, algo::compact_index_set>;  ///< Mutable stage builder.
	using route_target = route_target_record<construction_array>;  ///< Mutable cold directed target.
	using route_group = route_group_record<construction_array>;    ///< Mutable cold context-selection group.
	using tx_stream_runtime = tx_stream_record<construction_array, algo::compact_index_set>;  ///< Cold TX binding.
	using tx_batch = tx_batch_record<tx_stream_runtime>;  ///< Cold TX binding, rebased before publication.
    public:
	/**
	 * @brief Build one temporary graph from immutable generation authorities.
	 *
	 * @param worker_index Exact compact worker identity.
	 * @param topology Sole compiled provider and transition topology.
	 * @param providers Complete materialized provider generation.
	 * @param modules Stable admitted module generation.
	 * @param commands Sole process-generation transition/stop publication.
	 * @param telemetry Exact worker-local telemetry banks.
	 * @param protocol_faults Process-generation transition-safety fault authority.
	 * @param module_telemetry Exact context owners serviced by this worker.
	 */
	construction(uint32_t worker_index, const provider::compiled_provider_topology &topology,
		     const provider::materialized_provider_runtime &providers, module::module_manager &modules,
		     worker_runtime_command_publication &commands, worker_runtime_telemetry &telemetry,
		     epoch_protocol_fault_latch &protocol_faults,
		     std::span<lifecycle::lifecycle_context_owner *const> module_telemetry) noexcept
		: worker_index_(worker_index)
		, topology_(topology)
		, providers_(providers)
		, modules_(modules)
		, commands_(&commands)
		, telemetry_(&telemetry)
		, protocol_faults_(&protocol_faults)
		, module_telemetry_(module_telemetry)
	{
	}

	/**
	 * @brief Allocate and validate every direct worker table.
	 *
	 * @param boundaries Complete compact-indexed boundary-channel table.
	 * @param boundary_sender Sole complete outbound sender-policy authority.
	 * @param boundary_receiver Sole complete inbound receiver-policy authority.
	 * @return OK after all tables agree with compiled truth; otherwise an exact
	 *         cold construction failure.
	 */
	[[nodiscard]] common::status initialize(const std::vector<boundary_epoch_channel *> &boundaries,
						numa_owner<worker_boundary_sender> boundary_sender,
						numa_owner<worker_boundary_receiver> boundary_receiver);
	/** @return Complete stable kernel ownership after freezing every execution-reachable table. */
	[[nodiscard]] common::status_or<numa_owner<packet_worker_kernel>> materialize();

    private:
	/** @return OK after validating exact storage ownership and binding release operations. */
	[[nodiscard]] common::status initialize_storage_();
	/** @return OK after resolving every producer key and allocating all roles in one worker region. */
	[[nodiscard]] common::status initialize_work_staging_();
	/** @return OK after binding every owned input from its providers, reachable edges and ownership obligations. */
	[[nodiscard]] common::status bind_packet_inputs_();
	/** @brief Cold facts for one reachable stage/domain pair. */
	struct input_requirements {
		uint8_t producers{};  ///< Saturates at two when fixed ingress provenance is lost.
		bool may_redirect{};  ///< Explicit egress can arrive at this key.
	};
	using requirements_by_stage = std::vector<std::vector<input_requirements>>;  ///< Reachable domains by ordinal.
	/** @param table Construction scratch indexed by stage and its reachable domain ordinal.
	 * @param stage Compiled executable and sorted reachable storage domains. @param domain Original storage domain.
	 * @return Facts for a reachable stage/domain pair, or null for an absent key.
	 */
	[[nodiscard]] input_requirements *requirements_(requirements_by_stage &table, const stage_runtime &stage,
							uint32_t domain) const noexcept;
	/** @param table Per-key redirect reachability, marked once across all actual inputs.
	 * @return TX streams that can receive another stage's explicit egress, or redirect to another sink.
	 */
	[[nodiscard]] std::vector<bool> conflicting_tx_streams_(requirements_by_stage &table) const;
	/**
	 * @brief Derive and construct the sole worker epoch ledger.
	 * @return OK after adopting the exact compiled physical-record ceiling.
	 */
	[[nodiscard]] common::status initialize_epoch_ledger_();
	/**
	 * @brief Bind the exact complete DATA/CUT/ACK channel table.
	 *
	 * @param boundaries Complete compact-indexed boundary authority.
	 * @param boundary_sender Sole complete outbound sender-policy authority.
	 * @param boundary_receiver Sole complete inbound receiver-policy authority.
	 * @return OK after exact sender/receiver coverage is established.
	 */
	[[nodiscard]] common::status initialize_boundaries_(const std::vector<boundary_epoch_channel *> &boundaries,
							    numa_owner<worker_boundary_sender> boundary_sender,
							    numa_owner<worker_boundary_receiver> boundary_receiver);
	/** @return OK after binding every owned transition operation and lookup key. */
	[[nodiscard]] common::status initialize_transition_batches_();
	/** @return OK after binding all owned RX/TX streams to exact burst tables. */
	[[nodiscard]] common::status initialize_streams_();
	/** @return OK after binding every RX stream and inbound boundary to one fair service order. */
	[[nodiscard]] common::status initialize_input_scheduler_();
	/** @return OK after selecting one source polling kernel from callback identity. */
	[[nodiscard]] common::status select_source_kernel_() noexcept;
	/** @return OK after binding all owned passive stages and module views. */
	[[nodiscard]] common::status initialize_stages_();
	/**
	 * @brief Compile one owned stage's immutable direct routing tables.
	 *
	 * @param stage Mutable cold table for one already bound owned stage.
	 * @return OK after every authored successor has one exact direct route.
	 */
	[[nodiscard]] common::status initialize_stage_routes_(stage_runtime &stage);
	/** @return OK after binding each stream-adjacent transition to one disposition. */
	[[nodiscard]] common::status initialize_stream_transitions_();
	/** @return OK when every scheduled transition and boundary has one executable use. */
	[[nodiscard]] common::status validate_transition_coverage_() const;
	/**
	 * @brief Resolve one cold exact endpoint/domain transition.
	 *
	 * @param from_kind Source endpoint namespace.
	 * @param from_index Source compact endpoint identity.
	 * @param to_kind Destination endpoint namespace.
	 * @param to_index Destination compact endpoint identity.
	 * @param from_storage_domain Exact source storage-domain index.
	 * @return Direct transition index, or the invalid sentinel when absent.
	 */
	[[nodiscard]] uint32_t find_transition_(provider::compiled_packet_path_endpoint_kind from_kind,
						uint32_t from_index,
						provider::compiled_packet_path_endpoint_kind to_kind, uint32_t to_index,
						uint32_t from_storage_domain) const noexcept;
	/**
	 * @brief Resolve one cold exact directed stage boundary.
	 *
	 * @param from_stage_instance Exact source stage-instance index.
	 * @param to_stage_instance Exact destination stage-instance index.
	 * @return Exact boundary epoch channel, or null for a local edge.
	 */
	[[nodiscard]] boundary_epoch_channel *find_boundary_(uint32_t from_stage_instance,
							     uint32_t to_stage_instance) const noexcept;
	/**
	 * @brief Assign one transition its sole retry and accepted-prefix dispositions.
	 *
	 * @param transition_index Exact compact transition index.
	 * @param retry_phase Work phase retained by an unaccepted suffix.
	 * @param post_action Action applied to the accepted prefix.
	 * @return OK after the first consistent assignment or repeated exact assignment.
	 */
	[[nodiscard]] common::status configure_transition_(uint32_t transition_index, packet_work_phase retry_phase,
							   transition_post_action post_action);
	/**
	 * @param storage_domain_index Exact compiled domain identity.
	 * @return Whether cold construction admitted its worker ownership and operations.
	 */
	[[nodiscard]] bool owns_storage_domain_(uint32_t storage_domain_index) const noexcept;
	/** @param domain Compiled domain index. @return Its exact temporary construction binding, or null. */
	[[nodiscard]] local_work_staging *local_staging_(uint32_t domain) noexcept
	{
		return domain < local_staging_by_domain_.size() ? local_staging_by_domain_[domain] : nullptr;
	}

	// =============================================================================
	// Construction state
	// =============================================================================

	uint32_t worker_index_{0};				    ///< Exact compact worker identity.
	const provider::compiled_provider_topology &topology_;	    ///< Sole immutable graph authority.
	const provider::materialized_provider_runtime &providers_;  ///< Exact provider generation.
	module::module_manager &modules_;			    ///< Exact module generation.
	worker_runtime_command_publication *commands_{nullptr};	    ///< Sole transition/stop publication.
	worker_runtime_telemetry *telemetry_{nullptr};		    ///< Exact owner-local telemetry banks.
	epoch_protocol_fault_latch *protocol_faults_{nullptr};	///< Process-generation transition-safety fault latch.
	std::span<lifecycle::lifecycle_context_owner *const> module_telemetry_;	 ///< Exact context telemetry owners.
	std::vector<lifecycle::lifecycle_context_owner *> module_telemetry_by_context_;	 ///< O(1) return dispatch.
	const provider::compiled_provider_worker_schedule *schedule_{nullptr};		 ///< Exact worker schedule.
	const common::compiled_transition_worker *worker_{nullptr};			 ///< Boundary/CPU ownership.

	std::unique_ptr<worker_packet_staging> staging_owner_;		///< Sole region for every worker-local role.
	std::vector<local_work_staging *> local_staging_by_domain_;	///< Immutable domain-indexed role borrows.
	std::vector<release_batch> release_batches_;			///< Global domain-indexed retirement groups.
	std::vector<local_queue_schedule_entry> local_queue_schedule_;	///< Fixed owner-local queue iteration.
	std::vector<release_batch *> release_flush_schedule_;		///< Fixed owner-local retirement order.
	std::vector<stage_runtime> stages_;				///< Global stage-indexed direct table.
	std::vector<rx_stream_runtime> rx_streams_;			///< Global stream-indexed RX table.
	std::vector<tx_stream_runtime> tx_streams_;			///< Global stream-indexed TX table.
	std::vector<transition_batch> transition_batches_;		///< Global transition-indexed groups.
	std::vector<transition_batch *> transition_flush_schedule_;	///< Fixed owner-local transition order.
	std::vector<transition_lookup_entry> transition_lookup_;	///< Sorted owned endpoint/domain lookup.
	std::vector<tx_batch> tx_batches_;				///< Global stream-indexed TX groups.
	std::vector<rx_stream_runtime *> rx_inputs_;		     ///< Immutable ordinal-to-RX-operation projection.
	numa_owner<worker_input_scheduler> input_scheduler_;	     ///< Sole fair admission order on worker NUMA.
	std::vector<tx_stream_runtime *> tx_flush_schedule_;	     ///< Fixed bounded TX flush order.
	std::vector<boundary_epoch_channel *> boundaries_by_index_;  ///< Complete compact boundary table.
	std::vector<boundary_epoch_channel *> inbound_boundaries_;   ///< Exact receiver channels.
	std::vector<packet_record *> fanout_clones_;		     ///< Cold-sized per-packet clone scratch.
	numa_owner<worker_epoch_ledger> epoch_ledger_;		     ///< Sole owner-local epoch work authority.
	numa_owner<worker_boundary_sender> boundary_sender_;	     ///< Ledger-borrowing sender-policy owner.
	numa_owner<worker_boundary_receiver> boundary_receiver_;     ///< Ledger-borrowing receiver policy.

	std::vector<worker_packet_input_binding> packet_inputs_;  ///< RX bindings built before worker placement.
	std::vector<std::size_t> field_strides_;  ///< Maximum live-field extent in each original domain.
	source_kernel_kind source_kernel_{source_kernel_kind::NO_SOURCES};  ///< Validated polling specialization.
	receive_burst_function homogeneous_receive_burst_{nullptr};	    ///< Validated common burst callback.
};

packet_worker_kernel::implementation::implementation(construction &source, const execution_views &views) noexcept
	: worker_index_(source.worker_index_)
	, topology_(source.topology_)
	, providers_(source.providers_)
	, modules_(source.modules_)
	, commands_(source.commands_)
	, telemetry_(source.telemetry_)
	, protocol_faults_(source.protocol_faults_)
	, module_telemetry_(views.module_telemetry)
	, module_telemetry_by_context_(views.module_telemetry_by_context)
	, schedule_(source.schedule_)
	, worker_(source.worker_)
	, staging_owner_(std::move(source.staging_owner_))
	, local_staging_by_domain_(views.local_staging_by_domain)
	, release_batches_(views.release_batches)
	, local_queue_schedule_(views.local_queue_schedule)
	, release_flush_schedule_(views.release_flush_schedule)
	, stages_(views.stages)
	, rx_streams_(views.rx_streams)
	, tx_streams_(views.tx_streams)
	, transition_batches_(views.transition_batches)
	, transition_flush_schedule_(views.transition_flush_schedule)
	, tx_batches_(views.tx_batches)
	, rx_inputs_(views.rx_inputs)
	, input_scheduler_(std::move(source.input_scheduler_))
	, tx_flush_schedule_(views.tx_flush_schedule)
	, cuts_(views.cuts)
	, inbound_boundaries_(views.inbound_boundaries)
	, scratch_(views.scratch)
	, fanout_clones_(views.fanout_clones)
	, epoch_ledger_(std::move(source.epoch_ledger_))
	, boundary_sender_(std::move(source.boundary_sender_))
	, boundary_receiver_(std::move(source.boundary_receiver_))
	, local_scratch_(views.local_scratch)
	, packet_inputs_(views.inputs)
	, source_kernel_(source.source_kernel_)
	, homogeneous_receive_burst_(source.homogeneous_receive_burst_)
{
	if (worker_ == nullptr || schedule_ == nullptr || scratch_ == nullptr || epoch_ledger_ == nullptr ||
	    boundary_sender_ == nullptr || boundary_receiver_ == nullptr || input_scheduler_ == nullptr) {
		std::terminate();
	}
}

common::status_or<numa_owner<packet_worker_kernel>> packet_worker_kernel::implementation::construction::materialize()
{
	using published_stage = implementation::stage_runtime;
	using published_target = implementation::route_target;
	using published_group = implementation::route_group;
	using published_stream = implementation::tx_stream_runtime;
	using published_tx_batch = implementation::tx_batch;
	static_assert(std::is_trivially_destructible_v<published_stage> &&
		      std::is_trivially_destructible_v<published_target> &&
		      std::is_trivially_destructible_v<published_group> &&
		      std::is_trivially_destructible_v<published_stream> &&
		      std::is_trivially_destructible_v<published_tx_batch>);
	static_assert(std::is_trivially_copyable_v<published_stage> && std::is_trivially_copyable_v<published_target> &&
		      std::is_trivially_copyable_v<published_group> && std::is_trivially_copyable_v<published_stream>);

	/** @brief Cold geometry of one selector's nested immutable arrays. */
	struct group_layout {
		std::size_t permitted_ordinals{0u};  ///< Ordered permitted contexts.
		std::size_t permitted_bitmap{0u};    ///< Exact context-membership words.
		std::size_t targets{0u};	     ///< Context-to-target lookup.
	};

	/** @brief Cold geometry of one stage's complete nested execution tables. */
	struct stage_layout {
		std::size_t targets{0u};		  ///< Directed target records.
		std::size_t groups{0u};			  ///< Logical successor records.
		std::size_t by_stage{0u};		  ///< Direct concrete-stage lookup.
		std::size_t by_logical{0u};		  ///< Direct logical-stage lookup.
		std::size_t fanout{0u};			  ///< Authored fan-out order.
		std::size_t priorities{0u};		  ///< Compiled condition order.
		std::size_t domains{0u};		  ///< Exact reachable-domain words.
		std::size_t reserves{0u};		  ///< Domain-indexed reserves.
		std::size_t execute_keys{0u};		  ///< Pre-resolved input keys.
		std::size_t send_keys{0u};		  ///< Pre-resolved send keys.
		std::vector<std::size_t> target_domains;  ///< One transition-map offset per target.
		std::vector<group_layout> group_arrays;	  ///< One complete selector layout per group.
	};

	/** @brief Cold geometry of one TX stream's admission and conversion arrays. */
	struct stream_layout {
		std::size_t domains{0u};      ///< Exact accepted-domain words.
		std::size_t transitions{0u};  ///< Direct storage-transition lookup.
	};

	numa_layout layout;
	std::size_t root_offset = 0u;
	std::size_t facade_offset = 0u;
	std::size_t scratch_offset = 0u;
	std::size_t telemetry_offset = 0u;
	std::size_t telemetry_map_offset = 0u;
	std::size_t staging_map_offset = 0u;
	std::size_t releases_offset = 0u;
	std::size_t local_order_offset = 0u;
	std::size_t release_order_offset = 0u;
	std::size_t stages_offset = 0u;
	std::size_t rx_offset = 0u;
	std::size_t tx_offset = 0u;
	std::size_t transitions_offset = 0u;
	std::size_t transition_order_offset = 0u;
	std::size_t tx_batches_offset = 0u;
	std::size_t rx_order_offset = 0u;
	std::size_t tx_order_offset = 0u;
	std::size_t cuts_offset = 0u;
	std::vector<std::pair<std::size_t, std::size_t>> cut_offsets(worker_->cut_groups.size());
	std::size_t inbound_offset = 0u;
	std::size_t fanout_offset = 0u;
	/** @brief Report geometry overflow before any final kernel mapping exists. */
	const auto overflow = [] {
		return common::status(common::status_code::OUT_OF_RANGE, "worker execution layout overflows");
	};
	if (!layout.append<implementation>(1u, root_offset) ||
	    !layout.append<packet_worker_kernel>(1u, facade_offset) ||
	    !layout.append<execution_scratch>(1u, scratch_offset) ||
	    !layout.append<lifecycle::lifecycle_context_owner *>(module_telemetry_.size(), telemetry_offset) ||
	    !layout.append<lifecycle::lifecycle_context_owner *>(module_telemetry_by_context_.size(),
								 telemetry_map_offset) ||
	    !layout.append<local_work_staging *>(local_staging_by_domain_.size(), staging_map_offset) ||
	    !layout.append<release_batch>(release_batches_.size(), releases_offset) ||
	    !layout.append<local_queue_schedule_entry>(local_queue_schedule_.size(), local_order_offset) ||
	    !layout.append<release_batch *>(release_flush_schedule_.size(), release_order_offset) ||
	    !layout.append<published_stage>(stages_.size(), stages_offset) ||
	    !layout.append<rx_stream_runtime>(rx_streams_.size(), rx_offset) ||
	    !layout.append<published_stream>(tx_streams_.size(), tx_offset) ||
	    !layout.append<transition_batch>(transition_batches_.size(), transitions_offset) ||
	    !layout.append<transition_batch *>(transition_flush_schedule_.size(), transition_order_offset) ||
	    !layout.append<published_tx_batch>(tx_batches_.size(), tx_batches_offset) ||
	    !layout.append<rx_stream_runtime *>(rx_inputs_.size(), rx_order_offset) ||
	    !layout.append<published_stream *>(tx_flush_schedule_.size(), tx_order_offset) ||
	    !layout.append<cut_group>(worker_->cut_groups.size(), cuts_offset) ||
	    !layout.append<boundary_epoch_channel *>(inbound_boundaries_.size(), inbound_offset) ||
	    !layout.append<packet_record *>(fanout_clones_.size(), fanout_offset)) {
		return overflow();
	}
	for (std::size_t i = 0; i < cut_offsets.size(); ++i) {
		const auto &group = worker_->cut_groups[i];
		if (!layout.append<uint32_t>(group.inputs.size(), cut_offsets[i].first) ||
		    !layout.append<uint32_t>(group.outputs.size(), cut_offsets[i].second)) {
			return overflow();
		}
	}
	std::vector<stage_layout> stage_layouts(stages_.size());
	std::vector<stream_layout> stream_layouts(tx_streams_.size());
	for (std::size_t index = 0u; index < stages_.size(); ++index) {
		const auto &stage = stages_[index];
		auto &placement = stage_layouts[index];
		placement.target_domains.resize(stage.targets.size());
		placement.group_arrays.resize(stage.groups.size());
		if (!layout.append<published_target>(stage.targets.size(), placement.targets) ||
		    !layout.append<published_group>(stage.groups.size(), placement.groups) ||
		    !layout.append<uint32_t>(stage.target_by_stage_instance.size(), placement.by_stage) ||
		    !layout.append<uint32_t>(stage.group_by_logical_stage.size(), placement.by_logical) ||
		    !layout.append<uint32_t>(stage.fanout_group_ordinals.size(), placement.fanout) ||
		    !layout.append<priority_route>(stage.priority_routes.size(), placement.priorities) ||
		    !layout.append<uint64_t>(algo::compact_index_set_view::storage_word_count(
						     stage.reachable_storage_domains.value_limit()),
					     placement.domains) ||
		    !layout.append<uint32_t>(stage.admission_reserves.size(), placement.reserves) ||
		    !layout.append<uint32_t>(stage.execution_keys.size(), placement.execute_keys) ||
		    !layout.append<uint32_t>(stage.boundary_send_keys.size(), placement.send_keys)) {
			return overflow();
		}
		for (std::size_t target = 0u; target < stage.targets.size(); ++target) {
			if (!layout.append<uint32_t>(stage.targets[target].transition_by_storage_domain.size(),
						     placement.target_domains[target])) {
				return overflow();
			}
		}
		for (std::size_t group = 0u; group < stage.groups.size(); ++group) {
			const auto &source = stage.groups[group];
			auto &destination = placement.group_arrays[group];
			if (!layout.append<uint32_t>(source.permitted_ordinals.size(),
						     destination.permitted_ordinals) ||
			    !layout.append<uint64_t>(source.permitted_bitmap.size(), destination.permitted_bitmap) ||
			    !layout.append<uint32_t>(source.target_by_context_ordinal.size(), destination.targets)) {
				return overflow();
			}
		}
	}
	for (std::size_t index = 0u; index < tx_streams_.size(); ++index) {
		const auto &stream = tx_streams_[index];
		auto &placement = stream_layouts[index];
		if (!layout.append<uint64_t>(algo::compact_index_set_view::storage_word_count(
						     stream.accepted_storage_domains.value_limit()),
					     placement.domains) ||
		    !layout.append<uint32_t>(stream.transition_by_storage_domain.size(), placement.transitions)) {
			return overflow();
		}
	}
	/** @brief One original domain's shared receipt capacity and field extent. */
	struct pool_layout {
		std::size_t count{};				///< Active plus future reservation bound.
		std::size_t pool{}, slots{}, free{}, fields{};	///< Checked offsets in the kernel mapping.
	};
	std::vector<pool_layout> pools(release_batches_.size());
	std::vector<std::size_t> tx_prefixes(tx_streams_.size());
	bool uses_local = false;
	for (const auto &input : packet_inputs_) {
		if (input.representation == worker_packet_representation::FULL_RECORD) {
			continue;
		}
		uses_local = true;
		if (!layout.append<local_packet *>(MAX_BURST, tx_prefixes[input.tx_stream])) {
			return overflow();
		}
		auto &parts = pools[input.domain];
		if (parts.count) {
			continue;
		}
		const auto *staging = local_staging_(input.domain);
		if (staging->active_capacity() > SIZE_MAX - staging->future_capacity()) {
			return overflow();
		}
		parts.count = staging->active_capacity() + staging->future_capacity();
		const auto stride = field_strides_[input.domain];
		if ((stride && parts.count > SIZE_MAX / stride) ||
		    !layout.append<local_packet_pool>(1u, parts.pool, algo::CACHE_LINE_SIZE) ||
		    !layout.append<local_packet>(parts.count, parts.slots, algo::CACHE_LINE_SIZE) ||
		    !layout.append<local_packet *>(parts.count, parts.free, algo::CACHE_LINE_SIZE) ||
		    !layout.append<std::byte>(parts.count * stride, parts.fields, algo::CACHE_LINE_SIZE)) {
			return overflow();
		}
	}
	std::size_t inputs_offset{}, local_scratch_offset{};
	const std::size_t local_capacity = uses_local ? MAX_BURST : 0u;
	if (!layout.append<worker_packet_input_binding>(packet_inputs_.size(), inputs_offset) ||
	    !layout.append<local_packet *>(local_capacity, local_scratch_offset, algo::CACHE_LINE_SIZE)) {
		return overflow();
	}
	auto region_or = layout.allocate(worker_->numa_node);
	if (!region_or.is_ok()) {
		return region_or.error();
	}
	auto region = std::move(region_or).value();
	/** @brief Copy a non-owning construction value range into its exact mapped extent. */
	const auto copy = [&region](const auto &source, std::size_t offset) {
		using value_type = typename std::remove_cvref_t<decltype(source)>::value_type;
		static_assert(std::is_trivially_copy_constructible_v<value_type> &&
			      std::is_trivially_destructible_v<value_type>);
		auto destination = numa_layout::storage<value_type>(region, offset, source.size());
		if (!source.empty()) {
			std::uninitialized_copy(source.begin(), source.end(), destination.begin());
		}
		return destination;
	};
	auto cuts = numa_layout::storage<cut_group>(region, cuts_offset, cut_offsets.size());
	for (std::size_t i = 0; i < cuts.size(); ++i) {
		const auto &group = worker_->cut_groups[i];
		std::construct_at(&cuts[i], cut_group{copy(group.inputs, cut_offsets[i].first),
						      copy(group.outputs, cut_offsets[i].second)});
	}
	execution_views views{
		.local_scratch = numa_layout::storage<local_packet *>(region, local_scratch_offset, local_capacity),
		.inputs = copy(packet_inputs_, inputs_offset),
		.module_telemetry = copy(module_telemetry_, telemetry_offset),
		.module_telemetry_by_context = copy(module_telemetry_by_context_, telemetry_map_offset),
		.local_staging_by_domain = copy(local_staging_by_domain_, staging_map_offset),
		.release_batches = copy(release_batches_, releases_offset),
		.local_queue_schedule = copy(local_queue_schedule_, local_order_offset),
		.release_flush_schedule = numa_layout::storage<release_batch *>(region, release_order_offset,
										release_flush_schedule_.size()),
		.stages = numa_layout::storage<published_stage>(region, stages_offset, stages_.size()),
		.rx_streams = copy(rx_streams_, rx_offset),
		.tx_streams = numa_layout::storage<published_stream>(region, tx_offset, tx_streams_.size()),
		.transition_batches = copy(transition_batches_, transitions_offset),
		.transition_flush_schedule = numa_layout::storage<transition_batch *>(
			region, transition_order_offset, transition_flush_schedule_.size()),
		.tx_batches = numa_layout::storage<published_tx_batch>(region, tx_batches_offset, tx_batches_.size()),
		.rx_inputs = numa_layout::storage<rx_stream_runtime *>(region, rx_order_offset, rx_inputs_.size()),
		.tx_flush_schedule =
			numa_layout::storage<published_stream *>(region, tx_order_offset, tx_flush_schedule_.size()),
		.cuts = cuts,
		.inbound_boundaries = copy(inbound_boundaries_, inbound_offset),
		.fanout_clones = copy(fanout_clones_, fanout_offset),
		.scratch = std::construct_at(numa_layout::storage<execution_scratch>(region, scratch_offset).data()),
	};
	for (std::size_t index = 0u; index < stages_.size(); ++index) {
		const auto &source = stages_[index];
		const auto &placement = stage_layouts[index];
		auto targets = numa_layout::storage<published_target>(region, placement.targets, source.targets.size());
		for (std::size_t target = 0u; target < source.targets.size(); ++target) {
			const auto &entry = source.targets[target];
			const published_target target_view{
				.stage_instance_index = entry.stage_instance_index,
				.logical_stage_index = entry.logical_stage_index,
				.boundary_index = entry.boundary_index,
				.sender_ordinal = entry.sender_ordinal,
				.transition_by_storage_domain =
					copy(entry.transition_by_storage_domain, placement.target_domains[target]),
			};
			std::construct_at(&targets[target], target_view);
		}
		auto groups = numa_layout::storage<published_group>(region, placement.groups, source.groups.size());
		for (std::size_t group = 0u; group < source.groups.size(); ++group) {
			const auto &entry = source.groups[group];
			const auto &arrays = placement.group_arrays[group];
			const published_group group_view{
				.receive_affinity = entry.receive_affinity,
				.logical_stage_index = entry.logical_stage_index,
				.direct_target_ordinal = entry.direct_target_ordinal,
				.select_contexts = entry.select_contexts,
				.context_count = entry.context_count,
				.permitted_ordinals = copy(entry.permitted_ordinals, arrays.permitted_ordinals),
				.permitted_bitmap = copy(entry.permitted_bitmap, arrays.permitted_bitmap),
				.target_by_context_ordinal = copy(entry.target_by_context_ordinal, arrays.targets),
			};
			std::construct_at(&groups[group], group_view);
		}
		const std::size_t limit = source.reachable_storage_domains.value_limit();
		auto words = numa_layout::storage<uint64_t>(region, placement.domains,
							    algo::compact_index_set_view::storage_word_count(limit));
		std::uninitialized_default_construct_n(words.data(), words.size());
		algo::compact_index_set_view domains(words, limit);
		if (source.owned) {
			for (const uint32_t domain : source.facts->reachable_storage_domain_indices) {
				if (!domains.insert(domain)) {
					std::terminate();
				}
			}
		}
		const published_stage stage_view{
			.local_input = source.local_input,
			.local_next = source.local_next,
			.live_fields = source.live_fields,
			.map_on_entry = source.map_on_entry,
			.single_output_group = source.single_output_group,
			.owned = source.owned,
			.telemetry_ordinal = source.telemetry_ordinal,
			.facts = source.facts,
			.logical = source.logical,
			.module_store = source.module_store,
			.mechanism = source.mechanism,
			.region_id = source.region_id,
			.rx_stream_index = source.rx_stream_index,
			.stage_bound_tx_stream_index = source.stage_bound_tx_stream_index,
			.targets = targets,
			.target_by_stage_instance = copy(source.target_by_stage_instance, placement.by_stage),
			.group_by_logical_stage = copy(source.group_by_logical_stage, placement.by_logical),
			.groups = groups,
			.fanout_group_ordinals = copy(source.fanout_group_ordinals, placement.fanout),
			.priority_routes = copy(source.priority_routes, placement.priorities),
			.reachable_storage_domains = domains,
			.admission_reserves = copy(source.admission_reserves, placement.reserves),
			.execution_keys = copy(source.execution_keys, placement.execute_keys),
			.boundary_send_keys = copy(source.boundary_send_keys, placement.send_keys),
		};
		std::construct_at(&views.stages[index], stage_view);
	}
	for (std::size_t index = 0u; index < tx_streams_.size(); ++index) {
		const auto &source = tx_streams_[index];
		const auto &placement = stream_layouts[index];
		const std::size_t limit = source.accepted_storage_domains.value_limit();
		auto words = numa_layout::storage<uint64_t>(region, placement.domains,
							    algo::compact_index_set_view::storage_word_count(limit));
		std::uninitialized_default_construct_n(words.data(), words.size());
		algo::compact_index_set_view domains(words, limit);
		if (source.owned) {
			for (const uint32_t domain : source.facts->tx_storage_domain_indices) {
				if (!domains.insert(domain)) {
					std::terminate();
				}
			}
		}
		const published_stream stream_view{
			.telemetry_ordinal = source.telemetry_ordinal,
			.owned = source.owned,
			.facts = source.facts,
			.operations = source.operations,
			.stage_instance_index = source.stage_instance_index,
			.accepted_storage_domains = domains,
			.transition_by_storage_domain =
				copy(source.transition_by_storage_domain, placement.transitions),
		};
		std::construct_at(&views.tx_streams[index], stream_view);
	}
	for (std::size_t index = 0u; index < tx_batches_.size(); ++index) {
		const auto &source = tx_batches_[index];
		auto &batch = *std::construct_at(&views.tx_batches[index]);
		if (source.count != 0u || source.owned != (source.stream != nullptr)) {
			std::terminate();
		}
		batch.owned = source.owned;
		if (source.stream != nullptr) {
			const uint32_t stream = source.stream->facts->io_stream_index;
			if (stream >= tx_streams_.size() || source.stream != &tx_streams_[stream]) {
				std::terminate();
			}
			batch.stream = &views.tx_streams[stream];
		}
	}
	for (std::size_t index = 0u; index < release_flush_schedule_.size(); ++index) {
		const auto *source = release_flush_schedule_[index];
		const uint32_t domain = source->operations->domain_index;
		if (domain >= release_batches_.size() || source != &release_batches_[domain]) {
			std::terminate();
		}
		std::construct_at(&views.release_flush_schedule[index], &views.release_batches[domain]);
	}
	for (std::size_t index = 0u; index < transition_flush_schedule_.size(); ++index) {
		const auto *source = transition_flush_schedule_[index];
		const uint32_t transition = source->facts->transition_index;
		if (transition >= transition_batches_.size() || source != &transition_batches_[transition]) {
			std::terminate();
		}
		std::construct_at(&views.transition_flush_schedule[index], &views.transition_batches[transition]);
	}
	for (std::size_t index = 0u; index < rx_inputs_.size(); ++index) {
		const auto *source = rx_inputs_[index];
		const uint32_t stream = source->facts->io_stream_index;
		if (stream >= rx_streams_.size() || source != &rx_streams_[stream]) {
			std::terminate();
		}
		std::construct_at(&views.rx_inputs[index], &views.rx_streams[stream]);
	}
	for (std::size_t index = 0u; index < tx_flush_schedule_.size(); ++index) {
		const auto *source = tx_flush_schedule_[index];
		const uint32_t stream = source->facts->io_stream_index;
		if (stream >= tx_streams_.size() || source != &tx_streams_[stream]) {
			std::terminate();
		}
		std::construct_at(&views.tx_flush_schedule[index], &views.tx_streams[stream]);
	}
	auto *placed = new (numa_layout::storage<implementation>(region, root_offset).data())
		implementation(*this, views);
	std::uninitialized_default_construct_n(views.local_scratch.data(), views.local_scratch.size());
	for (const auto &input : views.inputs) {
		if (input.representation == worker_packet_representation::FULL_RECORD) {
			continue;
		}
		auto prefix = numa_layout::storage<local_packet *>(region, tx_prefixes[input.tx_stream], MAX_BURST);
		std::uninitialized_default_construct_n(prefix.data(), prefix.size());
		views.tx_batches[input.tx_stream].local_prefix = prefix.data();
		auto &pool = views.release_batches[input.domain].local;
		if (pool) {
			continue;
		}
		const auto &parts = pools[input.domain];
		const auto stride = field_strides_[input.domain];
		pool = std::construct_at(numa_layout::storage<local_packet_pool>(region, parts.pool).data(),
					 *views.release_batches[input.domain].operations,
					 *views.local_staging_by_domain[input.domain], *placed->epoch_ledger_,
					 *placed->telemetry_,
					 numa_layout::storage<local_packet>(region, parts.slots, parts.count),
					 numa_layout::storage<local_packet *>(region, parts.free, parts.count),
					 numa_layout::storage<std::byte>(region, parts.fields, parts.count * stride),
					 stride);
	}
	// Construct here to retain access to the facade's private constructor.
	auto *facade = new (numa_layout::storage<packet_worker_kernel>(region, facade_offset).data())
		packet_worker_kernel(placed);
	auto owner = adopt_numa_owner(facade, std::move(region));
	auto result = placed->initialize_active_scheduler_();
	if (!result.is_ok()) {
		return result;
	}
	result = placed->initialize_module_health_();
	if (!result.is_ok()) {
		return result;
	}
	result = placed->initialize_epoch_activation_();
	if (!result.is_ok()) {
		return result;
	}
	return owner;
}

common::status
packet_worker_kernel::implementation::construction::initialize(const std::vector<boundary_epoch_channel *> &boundaries,
							       numa_owner<worker_boundary_sender> boundary_sender,
							       numa_owner<worker_boundary_receiver> boundary_receiver)
{
	if (providers_.runtime_generation() == 0 ||
	    providers_.runtime_generation() > std::numeric_limits<uint32_t>::max() || commands_ == nullptr ||
	    commands_->runtime_generation() != providers_.runtime_generation()) {
		return common::status::failed_precondition(
			"packet worker requires one exact provider and command-publication generation");
	}
	if (worker_index_ >= topology_.worker_schedules.size() ||
	    worker_index_ >= topology_.transition_topology.workers.size()) {
		return common::status(common::status_code::OUT_OF_RANGE,
				      "packet worker index is outside the compiled topology");
	}
	schedule_ = &topology_.worker_schedules[worker_index_];
	worker_ = &topology_.transition_topology.workers[worker_index_];
	if (schedule_->worker_index != worker_index_ || worker_->worker_index != worker_index_ ||
	    worker_->cpu_core_ids.size() != 1 || telemetry_ == nullptr || protocol_faults_ == nullptr ||
	    telemetry_->worker_index() != worker_index_ || telemetry_->numa_node() != worker_->numa_node ||
	    telemetry_->storage_bytes() == 0u || telemetry_->active_epoch() != 0u) {
		return common::status::failed_precondition(
			"packet worker compact identity or exact CPU ownership is malformed");
	}
	module_telemetry_by_context_.assign(topology_.module_contexts.size(), nullptr);

	for (auto *owner : module_telemetry_) {
		if (owner == nullptr || owner->identity().worker_index != worker_index_ ||
		    owner->identity().numa_node != worker_->numa_node ||
		    owner->identity().context_index >= module_telemetry_by_context_.size() ||
		    module_telemetry_by_context_[owner->identity().context_index] != nullptr) {
			return common::status::failed_precondition(
				"packet worker module telemetry projection is not exact and unique");
		}
		module_telemetry_by_context_[owner->identity().context_index] = owner;
	}

	auto result = initialize_storage_();
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_epoch_ledger_();
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_boundaries_(boundaries, std::move(boundary_sender), std::move(boundary_receiver));
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_transition_batches_();
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_streams_();
	if (!result.is_ok()) {
		return result;
	}
	result = select_source_kernel_();
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_input_scheduler_();
	if (!result.is_ok()) {
		return result;
	}
	result = initialize_stages_();
	if (!result.is_ok()) {
		return result;
	}
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		auto &stage = stages_[stage_index];
		result = initialize_stage_routes_(stage);
		if (!result.is_ok()) {
			return result;
		}
		stage.single_output_group = stage.facts->dispatch_mode ==
						    provider::compiled_stage_dispatch_mode::UNCONDITIONAL_FANOUT &&
					    stage.groups.size() == 1u && stage.fanout_group_ordinals.size() == 1u &&
					    stage.fanout_group_ordinals.front() == 0u;
	}
	result = initialize_stream_transitions_();
	if (!result.is_ok()) {
		return result;
	}
	result = validate_transition_coverage_();
	if (!result.is_ok()) {
		return result;
	}
	for (auto *stream : rx_inputs_) {
		const auto &stage = stages_[stream->stage_instance_index];
		if (stage.mechanism != packet_mechanism_kind::RX ||
		    stream->transition_index != INVALID_RUNTIME_ORDINAL ||
		    stage.facts->dispatch_mode != provider::compiled_stage_dispatch_mode::UNCONDITIONAL_FANOUT ||
		    stage.fanout_group_ordinals.size() != 1u) {
			continue;
		}
		const auto &group = stage.groups[stage.fanout_group_ordinals.front()];
		if (group.select_contexts != nullptr || group.direct_target_ordinal >= stage.targets.size()) {
			continue;
		}
		const auto &target = stage.targets[group.direct_target_ordinal];
		const auto domain = stream->storage_domain_index;
		if (target.sender_ordinal == INVALID_RUNTIME_ORDINAL &&
		    domain < target.transition_by_storage_domain.size() &&
		    target.transition_by_storage_domain[domain] == INVALID_RUNTIME_ORDINAL) {
			stream->local_target = group.direct_target_ordinal;
		}
	}
	result = initialize_work_staging_();
	if (!result.is_ok()) {
		return result;
	}
	return common::status::ok();
}

// =============================================================================
// Storage roles, work keys and bounded input admission
// =============================================================================

common::status packet_worker_kernel::implementation::construction::initialize_storage_()
{
	local_staging_by_domain_.resize(topology_.storage_domains.size(), nullptr);
	release_batches_.resize(topology_.storage_domains.size());
	local_queue_schedule_.reserve(schedule_->storage_domain_indices.size());
	release_flush_schedule_.reserve(schedule_->storage_domain_indices.size());
	const bool transition_enabled = topology_.transition_topology.policy.enabled;
	if ((!transition_enabled && worker_->source_epoch_staging_capacity != 0u) ||
	    (transition_enabled && (worker_->is_source != (worker_->source_epoch_staging_capacity != 0u)))) {
		return common::status::failed_precondition(
			"worker source role and source_epoch_staging_capacity are not exact");
	}
	if (worker_->is_source != !schedule_->source_storage_domain_indices.empty() ||
	    !std::is_sorted(schedule_->source_storage_domain_indices.begin(),
			    schedule_->source_storage_domain_indices.end()) ||
	    std::adjacent_find(schedule_->source_storage_domain_indices.begin(),
			       schedule_->source_storage_domain_indices.end()) !=
		    schedule_->source_storage_domain_indices.end()) {
		return common::status::failed_precondition(
			"worker source storage-domain schedule is not one exact sorted unique set");
	}
	for (const uint32_t source_domain : schedule_->source_storage_domain_indices) {
		if (!std::binary_search(schedule_->storage_domain_indices.begin(),
					schedule_->storage_domain_indices.end(), source_domain)) {
			return common::status::failed_precondition(
				"worker source storage domain is absent from its complete staging schedule");
		}
	}

	uint32_t previous = 0;
	bool have_previous = false;
	for (const uint32_t storage_domain_index : schedule_->storage_domain_indices) {
		if (storage_domain_index >= topology_.storage_domains.size() ||
		    (have_previous && storage_domain_index <= previous)) {
			return common::status::failed_precondition(
				"worker storage-domain schedule is not a sorted unique compact set");
		}
		const auto &facts = topology_.storage_domains[storage_domain_index];
		const auto *operations = providers_.storage_domain(storage_domain_index);
		if (facts.storage_domain_index != storage_domain_index || operations == nullptr ||
		    operations->domain_index != storage_domain_index ||
		    operations->generation != providers_.runtime_generation()) {
			return common::status::failed_precondition(
				"worker storage-domain operation does not match compiled generation truth");
		}
		release_batches_[storage_domain_index].operations = operations;
		release_flush_schedule_.push_back(&release_batches_[storage_domain_index]);
		previous = storage_domain_index;
		have_previous = true;
	}
	return common::status::ok();
}

packet_worker_kernel::implementation::construction::input_requirements *
packet_worker_kernel::implementation::construction::requirements_(requirements_by_stage &table,
								  const stage_runtime &stage,
								  uint32_t domain) const noexcept
{
	if (!stage.owned || stage.facts == nullptr) {
		return nullptr;
	}
	const auto &domains = stage.facts->reachable_storage_domain_indices;
	const auto found = std::lower_bound(domains.begin(), domains.end(), domain);
	return found != domains.end() && *found == domain ?
		       &table[stage.facts->stage_instance_index][static_cast<std::size_t>(found - domains.begin())] :
		       nullptr;
}

std::vector<bool>
packet_worker_kernel::implementation::construction::conflicting_tx_streams_(requirements_by_stage &table) const
{
	// A passive callback can choose any worker-owned egress admitting its domain. DATA and active
	// origins can already carry that choice. Follow it through local edges, including domain changes.
	std::vector<bool> conflict(tx_streams_.size());
	if (tx_flush_schedule_.size() < 2u) {
		return conflict;
	}
	std::vector<std::pair<uint32_t, uint32_t>> pending;
	const auto enqueue = [&](uint32_t stage, uint32_t domain) {
		auto *key = requirements_(table, stages_[stage], domain);
		if (key != nullptr && !key->may_redirect) {
			key->may_redirect = true;
			pending.emplace_back(stage, domain);
		}
	};
	for (const auto id : schedule_->stage_instance_indices) {
		const auto &stage = stages_[id];
		if (stage.logical->kind == provider::compiled_stage_kind::MODULE ||
		    stage.facts->active_origin_storage_domain_index) {
			for (const auto domain : stage.facts->reachable_storage_domain_indices) {
				enqueue(id, domain);
			}
		}
	}
	for (const auto *boundary : inbound_boundaries_) {
		const auto id = boundary->to_stage_instance_index();
		for (const auto domain : stages_[id].facts->reachable_storage_domain_indices) {
			enqueue(id, domain);
		}
	}
	std::vector<uint32_t> first_terminal(release_batches_.size(), INVALID_RUNTIME_ORDINAL);
	std::vector<bool> multiple(release_batches_.size());
	while (!pending.empty()) {
		const auto [index, domain] = pending.back();
		pending.pop_back();
		const auto &stage = stages_[index];
		if (stage.logical->kind == provider::compiled_stage_kind::TX) {
			const auto tx = stage.stage_bound_tx_stream_index;
			if (first_terminal[domain] == INVALID_RUNTIME_ORDINAL) {
				first_terminal[domain] = tx;
			} else if (first_terminal[domain] != tx) {
				multiple[domain] = true;
			}
		}
		for (const auto &edge : stage.targets) {
			if (edge.sender_ordinal == INVALID_RUNTIME_ORDINAL) {
				const auto transition = edge.transition_by_storage_domain[domain];
				enqueue(edge.stage_instance_index,
					transition == INVALID_RUNTIME_ORDINAL ?
						domain :
						topology_.storage_transitions[transition].to_storage_domain_index);
			}
		}
	}
	for (const auto *tx : tx_flush_schedule_) {
		const auto stream = tx->facts->io_stream_index;
		for (const auto domain : tx->facts->tx_storage_domain_indices) {
			const auto source = first_terminal[domain];
			if (source != INVALID_RUNTIME_ORDINAL && (multiple[domain] || source != stream)) {
				conflict[source] = true;
				conflict[stream] = true;
			}
		}
	}
	return conflict;
}

common::status packet_worker_kernel::implementation::construction::bind_packet_inputs_()
{
	// Count producers at the actual stage/domain FIFO. Domain conversion arrives at the
	// destination key with a full record. A second producer invalidates fixed RX provenance.
	requirements_by_stage table(stages_.size());
	for (const auto stage : schedule_->stage_instance_indices) {
		table[stage].resize(stages_[stage].facts->reachable_storage_domain_indices.size());
	}
	const auto add_producer = [&](uint32_t stage, uint32_t domain) {
		auto *key = requirements_(table, stages_[stage], domain);
		if (key != nullptr && key->producers < 2u) {
			++key->producers;
		}
	};
	const auto delivered_domain = [&](uint32_t domain, uint32_t transition) {
		return transition == INVALID_RUNTIME_ORDINAL ?
			       domain :
			       topology_.storage_transitions[transition].to_storage_domain_index;
	};
	for (const auto *rx : rx_inputs_) {
		add_producer(rx->stage_instance_index,
			     delivered_domain(rx->storage_domain_index, rx->transition_index));
	}
	for (const auto index : schedule_->stage_instance_indices) {
		const auto &stage = stages_[index];
		for (const auto &target : stage.targets) {
			if (target.sender_ordinal == INVALID_RUNTIME_ORDINAL) {
				for (const auto domain : stage.facts->reachable_storage_domain_indices) {
					add_producer(target.stage_instance_index,
						     delivered_domain(domain,
								      target.transition_by_storage_domain[domain]));
				}
			}
		}
		if (stage.facts->active_origin_storage_domain_index) {
			if (auto *key = requirements_(table, stage, *stage.facts->active_origin_storage_domain_index)) {
				key->producers = 2u;
			}
		}
	}
	const auto require_records = [&](uint32_t stage) {
		for (auto &key : table[stage]) {
			key.producers = 2u;
		}
	};
	for (const auto *boundary : inbound_boundaries_) {
		require_records(boundary->to_stage_instance_index());
	}
	for (const auto &edge : topology_.control_edges) {
		if (edge.worker_index == worker_index_) {
			require_records(edge.from_stage_instance_index);
			require_records(edge.to_stage_instance_index);
		}
	}
	const auto tx_conflict = conflicting_tx_streams_(table);
	field_strides_.resize(release_batches_.size());
	packet_inputs_.reserve(rx_inputs_.size());
	std::vector<uint32_t> visited(stages_.size(), INVALID_RUNTIME_ORDINAL);
	std::vector<uint32_t> path;
	for (auto *rx : rx_inputs_) {
		const auto ordinal = static_cast<uint32_t>(packet_inputs_.size());
		rx->input_ordinal = ordinal;
		const auto domain = rx->storage_domain_index;
		auto &binding = packet_inputs_.emplace_back(worker_packet_input_binding{
			.rx_stream = rx->facts->io_stream_index, .domain = domain, .rx = rx->operations});
		const auto *storage = rx->operations->native_storage;
		if (!storage) {
			continue;
		}
		if (storage->owner != release_batches_[domain].operations ||
		    !packet_storage_matches_domain(storage->owner, domain, providers_.runtime_generation())) {
			return common::status::failed_precondition(
				"native RX storage disagrees with its admitted domain");
		}
		if (rx->transition_index != INVALID_RUNTIME_ORDINAL ||
		    rx->operations->logical_port >= MAX_LOGICAL_PORTS) {
			continue;
		}
		path.clear();
		bool needs_bytes = false;
		auto index = rx->stage_instance_index;
		for (;;) {
			const auto &stage = stages_[index];
			const auto *requirements = requirements_(table, stage, domain);
			if (visited[index] == ordinal || requirements == nullptr || requirements->producers != 1u ||
			    !stage.owned || !stage.reachable_storage_domains.contains(domain) ||
			    stage.logical->execution_mode != provider::compiled_stage_execution_mode::PASSIVE) {
				break;
			}
			visited[index] = ordinal;
			path.push_back(index);
			if (stage.logical->kind == provider::compiled_stage_kind::TX) {
				const auto stream = stage.stage_bound_tx_stream_index;
				const auto &tx = tx_streams_[stream];
				if (tx_conflict[stream] || !tx.owned ||
				    std::any_of(tx.transition_by_storage_domain.begin(),
						tx.transition_by_storage_domain.end(),
						[](uint32_t transition) {
							return transition != INVALID_RUNTIME_ORDINAL;
						}) ||
				    tx.facts->tx_storage_domain_indices.size() != 1u ||
				    !tx.accepted_storage_domains.contains(domain) || !tx.operations->native_storage ||
				    topology_.ports[rx->facts->port_index].io_driver_index !=
					    topology_.ports[tx.facts->port_index].io_driver_index) {
					break;
				}
				if (tx.operations->native_storage != storage) {
					return common::status::failed_precondition(
						"native TX storage disagrees with its admitted domain");
				}
				if (needs_bytes && !storage->map_writable) {
					break;
				}
				binding.tx_stream = stream;
				binding.tx = tx.operations;
				binding.tx_counter = tx.telemetry_ordinal;
				binding.storage = storage;
				binding.representation = needs_bytes ?
								 worker_packet_representation::MAPPED_NATIVE_VIEW :
								 worker_packet_representation::DIRECT_NATIVE;
				break;
			}
			if (!stage.single_output_group || stage.groups.front().select_contexts ||
			    stage.groups.front().direct_target_ordinal >= stage.targets.size()) {
				break;
			}
			const auto &edge = stage.targets[stage.groups.front().direct_target_ordinal];
			if (edge.sender_ordinal != INVALID_RUNTIME_ORDINAL ||
			    edge.transition_by_storage_domain[domain] != INVALID_RUNTIME_ORDINAL) {
				break;
			}
			if (stage.logical->kind == provider::compiled_stage_kind::MODULE ||
			    stage.logical->kind == provider::compiled_stage_kind::PARSE_IPV4) {
				needs_bytes = true;
			} else if (index != rx->stage_instance_index) {
				break;
			}
			index = edge.stage_instance_index;
		}
		if (!binding.storage) {
			continue;
		}
		// Only linear, conflict-free continuations survive the record-consumer proof. Each
		// visited prefix has a unique producer. Walk backward for reads and forward for definitions.
		uint8_t needed = 0u;
		for (auto it = path.rbegin(); it != path.rend(); ++it) {
			auto &stage = stages_[*it];
			switch (stage.logical->kind) {
			case provider::compiled_stage_kind::RX:
				needed = 0u;
				break;
			case provider::compiled_stage_kind::TX:
				needed = local_packet_fields::EGRESS;
				break;
			case provider::compiled_stage_kind::MODULE:
				needed = local_packet_fields::ALL;
				break;
			case provider::compiled_stage_kind::PARSE_IPV4:
				needed &= static_cast<uint8_t>(~local_packet_fields::PARSED);
				break;
			}
			stage.live_fields.mask = needed;
		}
		uint8_t unknown = 0u;
		bool mapped = false;
		for (const auto id : path) {
			auto &stage = stages_[id];
			stage.local_input = ordinal;
			stage.live_fields.mask &= unknown;
			field_strides_[domain] = std::max(field_strides_[domain], stage.live_fields.size());
			const auto kind = stage.logical->kind;
			if (kind != provider::compiled_stage_kind::TX) {
				stage.local_next =
					stage.targets[stage.groups.front().direct_target_ordinal].stage_instance_index;
			}
			if (kind == provider::compiled_stage_kind::MODULE ||
			    kind == provider::compiled_stage_kind::PARSE_IPV4) {
				stage.map_on_entry = !mapped;
				mapped = true;
				unknown |= kind == provider::compiled_stage_kind::MODULE ? local_packet_fields::ALL :
											   local_packet_fields::PARSED;
			}
		}
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_work_staging_()
{
	std::vector<std::vector<packet_work_key>> keys(topology_.storage_domains.size());
	/** @brief Retain each producer's exact continuation before sorting and assigning ordinals. */
	const auto add = [&](uint32_t domain, uint32_t stage, packet_work_phase phase) {
		if (!owns_storage_domain_(domain) || stage >= stages_.size() || !stages_[stage].owned ||
		    stage >= INVALID_STAGE_ID) {
			return false;
		}
		keys[domain].push_back({stage, phase, {}});
		return true;
	};
	/** @brief Reject a producer that cannot bind to its declared worker/storage/stage identity. */
	const auto invalid = [] {
		return common::status::failed_precondition("packet work producer lacks exact local staging identity");
	};
	for (const auto *stream : rx_inputs_) {
		if (!add(stream->storage_domain_index, stream->stage_instance_index, packet_work_phase::RX_DELIVER)) {
			return invalid();
		}
	}
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		const auto &stage = stages_[stage_index];
		for (const uint32_t domain : stage.facts->reachable_storage_domain_indices) {
			for (const auto &target : stage.targets) {
				const uint32_t transition = target.transition_by_storage_domain[domain];
				const uint32_t destination_domain =
					transition == provider::INVALID_COMPILED_PROVIDER_INDEX ?
						domain :
						transition_batches_[transition].facts->to_storage_domain_index;
				if (target.sender_ordinal != INVALID_RUNTIME_ORDINAL) {
					if (!add(destination_domain, stage_index, packet_work_phase::BOUNDARY_SEND)) {
						return invalid();
					}
				} else if (!add(destination_domain, target.stage_instance_index,
						packet_work_phase::EXECUTE)) {
					return invalid();
				}
			}
		}
	}
	for (const auto *boundary : inbound_boundaries_) {
		const auto &stage = stages_[boundary->to_stage_instance_index()];
		for (const uint32_t domain : stage.facts->reachable_storage_domain_indices) {
			if (!add(domain, stage.facts->stage_instance_index, packet_work_phase::EXECUTE)) {
				return invalid();
			}
		}
	}
	for (const auto *batch : transition_flush_schedule_) {
		const auto &facts = *batch->facts;
		const uint32_t source_stage =
			facts.from_endpoint.kind == provider::compiled_packet_path_endpoint_kind::IO_STREAM ?
				rx_streams_[facts.from_endpoint.endpoint_index].stage_instance_index :
				facts.from_endpoint.endpoint_index;
		if (!add(facts.from_storage_domain_index, source_stage, batch->retry_phase)) {
			return invalid();
		}
		switch (batch->post_action) {
		case transition_post_action::RX_EXECUTE:
		case transition_post_action::LOCAL_EXECUTE:
			if (!add(facts.to_storage_domain_index, facts.to_endpoint.endpoint_index,
				 packet_work_phase::EXECUTE)) {
				return invalid();
			}
			break;
		case transition_post_action::BOUNDARY_SEND:
			if (!add(facts.to_storage_domain_index, source_stage, packet_work_phase::BOUNDARY_SEND)) {
				return invalid();
			}
			break;
		case transition_post_action::TX_SUBMIT:
			break;
		}
	}

	auto bound = bind_packet_inputs_();
	if (!bound.is_ok()) {
		return bound;
	}
	std::vector<std::vector<uint8_t>> payloads(keys.size());
	std::vector<worker_packet_staging_domain> domains;
	domains.reserve(schedule_->storage_domain_indices.size());
	for (const uint32_t domain : schedule_->storage_domain_indices) {
		auto &rows = keys[domain];
		std::sort(rows.begin(), rows.end());
		rows.erase(std::unique(rows.begin(), rows.end()), rows.end());
		const auto [capacity, future] = schedule_->staging_for(*worker_, domain);
		auto &local = payloads[domain];
		local.reserve(rows.size());
		for (const auto &key : rows) {
			const auto &stage = stages_[key.stage_instance_index];
			const auto ordinal = stage.local_input;
			const auto phase = stage.logical->kind == provider::compiled_stage_kind::RX ?
						   packet_work_phase::RX_DELIVER :
						   packet_work_phase::EXECUTE;
			local.push_back(key.phase == phase && ordinal != INVALID_RUNTIME_ORDINAL &&
							packet_inputs_[ordinal].domain == domain ?
						1u :
						0u);
		}
		domains.push_back(
			{domain, capacity, future ? std::optional<std::size_t>(capacity) : std::nullopt, rows, local});
	}
	auto staging_or = worker_packet_staging::create(domains, worker_->numa_node);
	if (!staging_or.is_ok()) {
		return staging_or.error();
	}
	staging_owner_ = std::move(staging_or).value();
	for (auto &domain : staging_owner_->domains()) {
		const uint32_t index = domain.storage_domain_index();
		local_staging_by_domain_[index] = &domain;
		local_queue_schedule_.push_back({index, &domain});
		for (std::size_t key = 0u; key < domain.keys().size(); ++key) {
			const auto &identity = domain.keys()[key];
			auto &stage = stages_[identity.stage_instance_index];
			switch (identity.phase) {
			case packet_work_phase::EXECUTE:
				if (stage.execution_keys.empty()) {
					stage.execution_keys.assign(topology_.storage_domains.size(),
								    INVALID_RUNTIME_ORDINAL);
				}
				stage.execution_keys[index] = static_cast<uint32_t>(key);
				break;
			case packet_work_phase::BOUNDARY_SEND:
				if (stage.boundary_send_keys.empty()) {
					stage.boundary_send_keys.assign(topology_.storage_domains.size(),
									INVALID_RUNTIME_ORDINAL);
				}
				stage.boundary_send_keys[index] = static_cast<uint32_t>(key);
				break;
			case packet_work_phase::RX_DELIVER:
			case packet_work_phase::STAGE_DELIVER:
			case packet_work_phase::TX_DELIVER:
				break;
			}
		}
	}
	/** @brief Resolve a cold producer once; the packet path consumes only the returned ordinal. */
	const auto key_index = [&](uint32_t domain, uint32_t stage, packet_work_phase phase) {
		const auto *staging = local_staging_(domain);
		if (staging == nullptr) {
			return INVALID_RUNTIME_ORDINAL;
		}
		const auto rows = staging->keys();
		const packet_work_key expected{stage, phase, {}};
		const auto found = std::lower_bound(rows.begin(), rows.end(), expected);
		return found != rows.end() && *found == expected ? static_cast<uint32_t>(found - rows.begin()) :
								   INVALID_RUNTIME_ORDINAL;
	};
	std::vector<rx_domain_binding> rx_bindings(rx_inputs_.empty() ? 0u : topology_.storage_domains.size());
	for (auto *stream : rx_inputs_) {
		const auto domain = stream->storage_domain_index;
		const auto *staging = local_staging_(domain);
		if (staging == nullptr || domain >= rx_bindings.size()) {
			return invalid();
		}
		auto requests = rx_bindings[domain].bind(*worker_, topology_.storage_domains[domain], *stream->facts,
							 *stream->operations, *staging);
		if (!requests.is_ok()) {
			return requests.error();
		}
		stream->requests = requests.value();
		stream->delivery_key = key_index(domain, stream->stage_instance_index, packet_work_phase::RX_DELIVER);
		if (stream->delivery_key == INVALID_RUNTIME_ORDINAL) {
			return invalid();
		}
	}
	for (auto *batch : transition_flush_schedule_) {
		const auto &facts = *batch->facts;
		const uint32_t source_stage =
			facts.from_endpoint.kind == provider::compiled_packet_path_endpoint_kind::IO_STREAM ?
				rx_streams_[facts.from_endpoint.endpoint_index].stage_instance_index :
				facts.from_endpoint.endpoint_index;
		batch->retry_key = key_index(facts.from_storage_domain_index, source_stage, batch->retry_phase);
		if (batch->retry_key == INVALID_RUNTIME_ORDINAL) {
			return invalid();
		}
		switch (batch->post_action) {
		case transition_post_action::RX_EXECUTE:
		case transition_post_action::LOCAL_EXECUTE:
			batch->completed_key = key_index(facts.to_storage_domain_index,
							 facts.to_endpoint.endpoint_index, packet_work_phase::EXECUTE);
			break;
		case transition_post_action::BOUNDARY_SEND:
			batch->completed_key = key_index(facts.to_storage_domain_index, source_stage,
							 packet_work_phase::BOUNDARY_SEND);
			break;
		case transition_post_action::TX_SUBMIT:
			continue;
		}
		if (batch->completed_key == INVALID_RUNTIME_ORDINAL) {
			return invalid();
		}
	}
	// Recirculation can return only an already-ingested retained record. It
	// reuses that stage/domain's EXECUTE key; origin-only stages acquire no
	// unused execution queue merely because their run callback can emit.
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_epoch_ledger_()
{
	if (schedule_ == nullptr || epoch_ledger_ != nullptr) {
		return common::status::internal_error("worker epoch ledger construction has invalid owner state");
	}

	uint64_t packet_storage_capacity = 0u;
	for (const uint32_t storage_domain_index : schedule_->storage_domain_indices) {
		if (storage_domain_index >= topology_.storage_domains.size()) {
			return common::status::failed_precondition(
				"worker epoch ledger references an unknown storage domain");
		}
		const uint64_t buffer_count = topology_.storage_domains[storage_domain_index].buffer_count;
		if (buffer_count == 0u) {
			return common::status::failed_precondition(
				"worker epoch ledger references a zero-population storage domain");
		}
		if (buffer_count > std::numeric_limits<uint64_t>::max() - packet_storage_capacity) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker epoch ledger credit ceiling overflows uint64");
		}
		packet_storage_capacity += buffer_count;
	}
	const bool owns_health_callback =
		std::any_of(module_telemetry_.begin(), module_telemetry_.end(),
			    [](const auto *owner) { return owner != nullptr && owner->health_callback_available(); });
	// Active and health callbacks are serialized by this sole worker, so one
	// transient event credit covers either callback class but never both.
	uint64_t synchronous_event_capacity =
		!schedule_->active_stage_instance_indices.empty() || owns_health_callback ? 1u : 0u;
	uint64_t active_timer_capacity = 0u;
	uint64_t active_async_capacity = 0u;
	for (const uint32_t stage_index : schedule_->active_stage_instance_indices) {
		if (stage_index >= topology_.stage_instances.size()) {
			return common::status::failed_precondition(
				"worker active-event ceiling references an unknown stage instance");
		}
		const auto &stage = topology_.stage_instances[stage_index];
		if (stage.logical_stage_index >= topology_.logical_stages.size()) {
			return common::status::failed_precondition(
				"worker active-event ceiling lost logical-stage ownership");
		}
		const auto &logical = topology_.logical_stages[stage.logical_stage_index];
		if (logical.timer_capacity > std::numeric_limits<uint64_t>::max() - active_timer_capacity) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker active-timer credit ceiling overflows uint64");
		}
		active_timer_capacity += logical.timer_capacity;
		if (logical.async_work_capacity > std::numeric_limits<uint64_t>::max() - active_async_capacity) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker tracked-async credit ceiling overflows uint64");
		}
		active_async_capacity += logical.async_work_capacity;
		const uint64_t terms[] = {logical.control_mailbox_capacity,
					  static_cast<uint64_t>(stage.pull_source_stage_instance_indices.size())};
		for (const uint64_t term : terms) {
			if (term > std::numeric_limits<uint64_t>::max() - synchronous_event_capacity) {
				return common::status(common::status_code::OUT_OF_RANGE,
						      "worker active-event credit ceiling overflows uint64");
			}
			synchronous_event_capacity += term;
		}
	}
	auto budget_or = compile_worker_epoch_credit_budget({
		.packet_storage_capacity = packet_storage_capacity,
		.synchronous_event_capacity = synchronous_event_capacity,
		.timer_capacity = active_timer_capacity,
		.async_work_capacity = active_async_capacity,
		.handoff_limit = MAX_BURST,
	});
	if (!budget_or.is_ok()) {
		return budget_or.error();
	}

	auto ledger_or = worker_epoch_ledger::create(worker_index_, providers_.runtime_generation(), budget_or->total,
						     worker_->numa_node);
	if (!ledger_or.is_ok()) {
		return ledger_or.error();
	}
	epoch_ledger_ = std::move(ledger_or).value();
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::select_source_kernel_() noexcept
{
	if (rx_inputs_.empty()) {
		source_kernel_ = source_kernel_kind::NO_SOURCES;
		homogeneous_receive_burst_ = nullptr;
		return common::status::ok();
	}

	const auto *first = rx_inputs_.front();
	if (first == nullptr || first->operations == nullptr || first->operations->receive_burst == nullptr) {
		return common::status::failed_precondition(kinetum::common::static_status_text(
			"worker source schedule contains an incomplete receive operation"));
	}
	const receive_burst_function candidate = first->operations->receive_burst;
	for (const auto *stream : rx_inputs_) {
		if (stream == nullptr || stream->operations == nullptr ||
		    stream->operations->receive_burst == nullptr) {
			return common::status::failed_precondition(kinetum::common::static_status_text(
				"worker source schedule contains an incomplete receive operation"));
		}
		if (stream->operations->receive_burst != candidate) {
			source_kernel_ = source_kernel_kind::HETEROGENEOUS;
			homogeneous_receive_burst_ = nullptr;
			return common::status::ok();
		}
	}

	source_kernel_ = source_kernel_kind::HOMOGENEOUS;
	homogeneous_receive_burst_ = candidate;
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_input_scheduler_()
{
	constexpr auto MAXIMUM = static_cast<std::size_t>(std::numeric_limits<uint32_t>::max());
	if (rx_inputs_.size() >= MAXIMUM || inbound_boundaries_.size() >= MAXIMUM - rx_inputs_.size()) {
		return common::status(common::status_code::OUT_OF_RANGE,
				      "worker input population exceeds compact service identity range");
	}
	std::vector<worker_input_binding> bindings;
	bindings.reserve(rx_inputs_.size() + inbound_boundaries_.size());
	for (std::size_t index = 0u; index < rx_inputs_.size(); ++index) {
		bindings.push_back({{worker_input_kind::RX_STREAM, static_cast<uint32_t>(index)},
				    rx_inputs_[index]->operations->maximum_burst});
	}
	for (std::size_t index = 0u; index < inbound_boundaries_.size(); ++index) {
		bindings.push_back({{worker_input_kind::BOUNDARY, static_cast<uint32_t>(index)},
				    static_cast<uint16_t>(MAX_BURST)});
	}
	auto scheduler_or = worker_input_scheduler::create(bindings, worker_->numa_node);
	if (!scheduler_or.is_ok()) {
		return scheduler_or.error();
	}
	input_scheduler_ = std::move(scheduler_or).value();
	return common::status::ok();
}

// =============================================================================
// Boundary policies and module ownership
// =============================================================================

common::status packet_worker_kernel::implementation::construction::initialize_boundaries_(
	const std::vector<boundary_epoch_channel *> &boundaries, numa_owner<worker_boundary_sender> boundary_sender,
	numa_owner<worker_boundary_receiver> boundary_receiver)
{
	const auto &compiled = topology_.transition_topology.boundaries;
	if (boundaries.size() != compiled.size() || boundary_sender == nullptr || boundary_receiver == nullptr ||
	    epoch_ledger_ == nullptr || boundary_sender->worker_index() != worker_index_ ||
	    boundary_sender->runtime_generation() != providers_.runtime_generation() ||
	    boundary_sender->size() != worker_->outbound_boundary_indices.size() ||
	    boundary_receiver->worker_index() != worker_index_ ||
	    boundary_receiver->runtime_generation() != providers_.runtime_generation() ||
	    boundary_receiver->size() != worker_->inbound_boundary_indices.size()) {
		return common::status::failed_precondition("packet runtime boundary endpoint-policy ownership "
							   "does not equal compiled topology cardinality");
	}
	boundaries_by_index_ = boundaries;
	for (std::size_t index = 0; index < boundaries.size(); ++index) {
		const auto *boundary = boundaries[index];
		const auto &facts = compiled[index];
		if (facts.sender_worker_index >= topology_.transition_topology.workers.size() ||
		    facts.receiver_worker_index >= topology_.transition_topology.workers.size()) {
			return common::status::failed_precondition(
				"compiled boundary endpoint is outside the worker topology");
		}
		const int32_t sender_numa = topology_.transition_topology.workers[facts.sender_worker_index].numa_node;
		const int32_t receiver_numa =
			topology_.transition_topology.workers[facts.receiver_worker_index].numa_node;
		if (boundary == nullptr || facts.boundary_index != index || boundary->boundary_index() != index ||
		    boundary->sender_worker_index() != facts.sender_worker_index ||
		    boundary->receiver_worker_index() != facts.receiver_worker_index ||
		    boundary->from_stage_instance_index() != facts.from_stage_instance_index ||
		    boundary->to_stage_instance_index() != facts.to_stage_instance_index ||
		    boundary->runtime_generation() != providers_.runtime_generation() ||
		    boundary->data_ring_numa_node() != facts.data_ring_numa_node ||
		    boundary->sender_endpoint_numa_node() != sender_numa ||
		    boundary->receiver_endpoint_numa_node() != receiver_numa ||
		    boundary->cut_ring_numa_node() != receiver_numa || boundary->ack_ring_numa_node() != sender_numa ||
		    !boundary->endpoint_storage_sealed() || boundary->data_capacity() != facts.data_ring_capacity ||
		    !boundary->empty() || boundary->sender_closed()) {
			return common::status::failed_precondition(
				"materialized boundary epoch channel does not equal its compiled descriptor");
		}
	}

	std::vector<uint8_t> claimed(boundary_sender->size());
	for (const auto &group : worker_->cut_groups) {
		if (group.outputs.empty() || std::any_of(group.inputs.begin(), group.inputs.end(), [&](uint32_t input) {
			    return input >= boundary_receiver->size();
		    })) {
			return common::status::failed_precondition("CUT group has no output or an invalid input");
		}
		for (const uint32_t output : group.outputs) {
			if (output >= claimed.size() || claimed[output]) {
				return common::status::failed_precondition(
					"CUT group repeats or exceeds sender ownership");
			}
			claimed[output] = 1;
		}
	}
	if (std::find(claimed.begin(), claimed.end(), 0) != claimed.end()) {
		return common::status::failed_precondition("CUT groups omit an output");
	}
	inbound_boundaries_.reserve(worker_->inbound_boundary_indices.size());
	for (std::size_t receiver_ordinal = 0u; receiver_ordinal < worker_->inbound_boundary_indices.size();
	     ++receiver_ordinal) {
		const uint32_t boundary_index = worker_->inbound_boundary_indices[receiver_ordinal];
		if (boundary_index >= boundaries.size() ||
		    boundaries[boundary_index]->receiver_worker_index() != worker_index_ ||
		    boundary_receiver->boundary_index(static_cast<uint32_t>(receiver_ordinal)) != boundary_index ||
		    boundary_receiver->policy_numa_node(static_cast<uint32_t>(receiver_ordinal)) !=
			    worker_->numa_node) {
			return common::status::failed_precondition("worker inbound boundary ownership is malformed");
		}
		inbound_boundaries_.push_back(boundaries[boundary_index]);
	}
	for (std::size_t sender_ordinal = 0u; sender_ordinal < worker_->outbound_boundary_indices.size();
	     ++sender_ordinal) {
		const uint32_t boundary_index = worker_->outbound_boundary_indices[sender_ordinal];
		if (boundary_index >= boundaries.size() ||
		    boundaries[boundary_index]->sender_worker_index() != worker_index_ ||
		    boundary_sender->boundary_index(static_cast<uint32_t>(sender_ordinal)) != boundary_index ||
		    boundary_sender->hold_capacity(static_cast<uint32_t>(sender_ordinal)) !=
			    compiled[boundary_index].future_output_hold_capacity ||
		    boundary_sender->policy_numa_node(static_cast<uint32_t>(sender_ordinal)) != worker_->numa_node) {
			return common::status::failed_precondition("worker outbound boundary ownership is malformed");
		}
	}
	auto ledger_binding = boundary_sender->bind_ledger(*epoch_ledger_);
	if (!ledger_binding.is_ok()) {
		return ledger_binding;
	}
	auto receiver_ledger_binding = boundary_receiver->bind_ledger(*epoch_ledger_);
	if (!receiver_ledger_binding.is_ok()) {
		return receiver_ledger_binding;
	}
	if (telemetry_ == nullptr || protocol_faults_ == nullptr) {
		return common::status::internal_error("worker boundary diagnostics lost exact ownership");
	}
	auto ledger_fault_binding = epoch_ledger_->bind_protocol_faults(*telemetry_, *protocol_faults_);
	if (!ledger_fault_binding.is_ok()) {
		return ledger_fault_binding;
	}
	auto sender_fault_binding = boundary_sender->bind_protocol_faults(*telemetry_, *protocol_faults_);
	if (!sender_fault_binding.is_ok()) {
		return sender_fault_binding;
	}
	auto receiver_fault_binding = boundary_receiver->bind_protocol_faults(*telemetry_, *protocol_faults_);
	if (!receiver_fault_binding.is_ok()) {
		return receiver_fault_binding;
	}
	boundary_sender_ = std::move(boundary_sender);
	boundary_receiver_ = std::move(boundary_receiver);
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::initialize_epoch_activation_()
{
	if (epoch_ledger_ == nullptr || epoch_activation_ != nullptr || schedule_ == nullptr) {
		return common::status::internal_error("worker activation construction has invalid owner state");
	}
	std::vector<module::module_epoch_store *> module_stores;
	std::vector<packet_epoch_input_staging *> source_staging;
	module_stores.reserve(schedule_->stage_instance_indices.size());
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		if (stage_index >= stages_.size() || !stages_[stage_index].owned ||
		    stages_[stage_index].facts == nullptr) {
			return common::status::failed_precondition(
				"worker activation stage projection is outside compiled ownership");
		}
		const auto &stage = stages_[stage_index];
		if (stage.module_store == nullptr) {
			continue;
		}
		if (!stage.facts->module_context_index.has_value() ||
		    *stage.facts->module_context_index >= topology_.module_contexts.size()) {
			return common::status::failed_precondition(
				"worker activation module stage lacks its compiled context identity");
		}
		const auto &compiled_context = topology_.module_contexts[*stage.facts->module_context_index];
		auto *context = modules_.context(compiled_context.module_context_index);
		if (compiled_context.worker_index != worker_index_ ||
		    compiled_context.stage_instance_index != stage_index || context == nullptr ||
		    context->context_index != compiled_context.module_context_index ||
		    context->epoch_store == nullptr || stage.module_store != context->epoch_store.get()) {
			return common::status::failed_precondition(
				"worker activation module projection disagrees with compiled context ownership");
		}
		if (protocol_faults_ == nullptr) {
			return common::status::internal_error("module epoch store lost protocol-fault authority");
		}
		auto fault_binding = context->epoch_store->bind_protocol_fault_latch(*protocol_faults_);
		if (!fault_binding.is_ok()) {
			return fault_binding;
		}
		module_stores.push_back(context->epoch_store.get());
	}
	if (worker_->owns_module_context != !module_stores.empty()) {
		return common::status::failed_precondition(
			"worker activation module projection disagrees with transition ownership");
	}
	if (topology_.transition_topology.policy.enabled) {
		source_staging.reserve(schedule_->source_storage_domain_indices.size());
		for (const uint32_t storage_domain_index : schedule_->source_storage_domain_indices) {
			auto *staging = local_staging_(storage_domain_index);
			if (staging == nullptr || !staging->has_future()) {
				return common::status::failed_precondition(
					"worker activation source projection lacks its exact future queue role");
			}
			source_staging.push_back(staging);
		}
	}
	auto activation_or = worker_epoch_activation::create(worker_index_, providers_.runtime_generation(),
							     module_stores, source_staging, *epoch_ledger_,
							     active_scheduler_.get(), module_health_.get(),
							     *telemetry_);
	if (!activation_or.is_ok()) {
		return activation_or.error();
	}
	epoch_activation_ = std::move(activation_or).value();
	if (epoch_activation_->module_store_count() != module_stores.size() ||
	    epoch_activation_->source_staging_count() != source_staging.size()) {
		return common::status::internal_error(
			"worker activation owner did not retain the exact compiled participant projection");
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::initialize_module_health_()
{
	if (schedule_ == nullptr || worker_ == nullptr || epoch_ledger_ == nullptr || module_health_ != nullptr) {
		return common::status::internal_error("module health construction has invalid owner state");
	}
	if (module_telemetry_.empty()) {
		if (worker_->owns_module_context) {
			return common::status::failed_precondition(
				"module health projection is absent for a module-owning worker");
		}
		return common::status::ok();
	}
	if (!worker_->owns_module_context) {
		return common::status::failed_precondition("module health projection exists for a module-free worker");
	}

	const auto callback_budget =
		std::chrono::duration_cast<std::chrono::nanoseconds>(worker_->health_callback_budget);
	if (callback_budget.count() <= 0 || std::chrono::duration_cast<std::chrono::steady_clock::duration>(
						    callback_budget) != worker_->health_callback_budget) {
		return common::status::failed_precondition(
			"module health callback budget is not exactly representable in nanoseconds");
	}

	std::vector<module::worker_module_health_binding> bindings;
	bindings.reserve(module_telemetry_.size());
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		if (stage_index >= stages_.size() || !stages_[stage_index].owned ||
		    stages_[stage_index].facts == nullptr) {
			return common::status::failed_precondition(
				"module health stage projection is outside exact worker ownership");
		}
		const auto &stage = stages_[stage_index];
		if (!stage.facts->module_context_index.has_value()) {
			if (stage.module_store != nullptr) {
				return common::status::failed_precondition(
					"module-free health stage carries a module store");
			}
			continue;
		}
		const uint32_t context_index = *stage.facts->module_context_index;
		if (context_index >= topology_.module_contexts.size() ||
		    context_index >= module_telemetry_by_context_.size()) {
			return common::status::failed_precondition("module health stage references an unknown context");
		}
		const auto &compiled = topology_.module_contexts[context_index];
		auto *context = modules_.context(context_index);
		auto *publication = module_telemetry_by_context_[context_index];
		const auto *descriptor = context != nullptr && context->image != nullptr ? context->image->descriptor :
											   nullptr;
		const auto *identity = publication != nullptr ? &publication->identity() : nullptr;
		if (compiled.module_context_index != context_index || compiled.stage_instance_index != stage_index ||
		    compiled.worker_index != worker_index_ || compiled.cpu_core_id != worker_->cpu_core_ids.front() ||
		    compiled.numa_node != worker_->numa_node || context == nullptr || descriptor == nullptr ||
		    descriptor->module_id == nullptr || context->context_index != context_index ||
		    context->context_instance_id != compiled.context_instance_id ||
		    context->image->module_id != compiled.module_id || compiled.module_id != descriptor->module_id ||
		    context->packet_context.worker_index != worker_index_ ||
		    context->packet_context.cpu_core_id != compiled.cpu_core_id ||
		    context->packet_context.numa_node != compiled.numa_node || context->epoch_store == nullptr ||
		    stage.module_store != context->epoch_store.get() || publication != context->lifecycle_owner.get() ||
		    identity == nullptr || identity->context_index != context_index ||
		    identity->context_instance_id != compiled.context_instance_id ||
		    identity->module_id != compiled.module_id ||
		    identity->module_image_index != context->image->module_image_index ||
		    identity->worker_index != worker_index_ || identity->cpu_core_id != compiled.cpu_core_id ||
		    identity->numa_node != compiled.numa_node) {
			return common::status::failed_precondition(
				"module health context, image, store, lifecycle, or placement ownership is not exact");
		}
		if (bindings.size() >= module_telemetry_.size() || module_telemetry_[bindings.size()] != publication) {
			return common::status::failed_precondition(
				"module health context order disagrees with the worker telemetry projection");
		}
		bindings.push_back({
			.stage_instance_index = stage_index,
			.context_index = context_index,
			.context = &context->packet_context,
			.store = context->epoch_store.get(),
			.descriptor = descriptor,
			.publication = publication,
		});
	}
	if (bindings.size() != module_telemetry_.size()) {
		return common::status::failed_precondition(
			"module health projection does not cover every worker module context");
	}
	auto health_or = module::worker_module_health::create(worker_index_, providers_.runtime_generation(),
							      static_cast<uint64_t>(callback_budget.count()), bindings,
							      *epoch_ledger_);
	if (!health_or.is_ok()) {
		return health_or.error();
	}
	module_health_ = std::move(health_or).value();
	if (module_health_->size() != bindings.size()) {
		return common::status::internal_error(
			"module health owner did not retain the exact compiled context projection");
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::initialize_active_scheduler_()
{
	if (schedule_ == nullptr || epoch_ledger_ == nullptr || active_scheduler_ != nullptr) {
		return common::status::internal_error("active scheduler construction has invalid owner state");
	}
	if (schedule_->active_stage_instance_indices.empty()) {
		if (!schedule_->async_stage_instance_indices.empty() ||
		    !schedule_->loop_trigger_stage_instance_indices.empty() ||
		    !schedule_->timer_trigger_stage_instance_indices.empty() ||
		    !schedule_->pull_trigger_stage_instance_indices.empty() ||
		    !schedule_->control_trigger_stage_instance_indices.empty()) {
			return common::status::failed_precondition(
				"empty active schedule carries trigger-specific stage ownership");
		}
		return common::status::ok();
	}
	std::vector<active_stage_context_binding> active_contexts;
	active_contexts.reserve(schedule_->active_stage_instance_indices.size());
	for (const uint32_t stage_index : schedule_->active_stage_instance_indices) {
		if (stage_index >= stages_.size() || stages_[stage_index].facts == nullptr) {
			return common::status::failed_precondition(
				"active scheduler context projection is outside compiled stage ownership");
		}
		const auto &stage = *stages_[stage_index].facts;
		if (!stage.module_context_index.has_value()) {
			return common::status::failed_precondition(
				"active scheduler context projection lacks exact module ownership");
		}
		const uint32_t context_index = *stage.module_context_index;
		auto *context = modules_.context(context_index);
		if (context == nullptr || context->epoch_store == nullptr || context->image == nullptr ||
		    context->image->descriptor == nullptr) {
			return common::status::failed_precondition(
				"active scheduler context projection lost its admitted module owner");
		}
		active_contexts.push_back({
			.stage_instance_index = stage_index,
			.module_context_index = context_index,
			.store = context->epoch_store.get(),
			.descriptor = context->image->descriptor,
		});
	}
	auto scheduler_or = worker_active_stage_scheduler::create(
		worker_index_, topology_, active_contexts, *epoch_ledger_,
		active_stage_packet_operations{
			.state = this,
			.emit_origins = &implementation::emit_active_origins_,
			.publish_retained = &implementation::publish_active_retained_,
			.publish_recirculated = &implementation::publish_active_recirculated_,
		});
	if (!scheduler_or.is_ok()) {
		return scheduler_or.error();
	}
	active_scheduler_ = std::move(scheduler_or).value();
	if (active_scheduler_->size() != schedule_->active_stage_instance_indices.size() ||
	    active_scheduler_->has_async_work() != !schedule_->async_stage_instance_indices.empty() ||
	    active_scheduler_->numa_node() != worker_->numa_node || active_scheduler_->storage_bytes() == 0u) {
		return common::status::internal_error(
			"active scheduler did not retain exact compiled schedule and NUMA storage");
	}
	return common::status::ok();
}

// =============================================================================
// Stream and stage materialization
// =============================================================================

common::status packet_worker_kernel::implementation::construction::initialize_transition_batches_()
{
	transition_batches_.resize(topology_.storage_transitions.size());
	transition_flush_schedule_.reserve(schedule_->storage_transition_indices.size());
	transition_lookup_.reserve(schedule_->storage_transition_indices.size());
	uint32_t previous = 0;
	bool have_previous = false;
	for (const uint32_t transition_index : schedule_->storage_transition_indices) {
		if (transition_index >= topology_.storage_transitions.size() ||
		    (have_previous && transition_index <= previous)) {
			return common::status::failed_precondition(
				"worker storage-transition schedule is not a sorted unique compact set");
		}
		const auto &facts = topology_.storage_transitions[transition_index];
		const auto *operations = providers_.storage_transition(transition_index);
		if (facts.transition_index != transition_index || operations == nullptr ||
		    operations->transition_index != transition_index ||
		    operations->generation != providers_.runtime_generation() ||
		    operations->from_storage_domain_index != facts.from_storage_domain_index ||
		    operations->to_storage_domain_index != facts.to_storage_domain_index ||
		    !owns_storage_domain_(facts.from_storage_domain_index) ||
		    !owns_storage_domain_(facts.to_storage_domain_index)) {
			return common::status::failed_precondition(
				"worker storage-transition operation does not match compiled ownership");
		}
		auto &batch = transition_batches_[transition_index];
		batch.owned = true;
		batch.facts = &facts;
		batch.operations = operations;
		batch.admission_reserve = facts.admission_reserve;
		transition_flush_schedule_.push_back(&batch);
		transition_lookup_.push_back({
			.from_kind = facts.from_endpoint.kind,
			.from_index = facts.from_endpoint.endpoint_index,
			.to_kind = facts.to_endpoint.kind,
			.to_index = facts.to_endpoint.endpoint_index,
			.from_storage_domain = facts.from_storage_domain_index,
			.transition_index = transition_index,
		});
		previous = transition_index;
		have_previous = true;
	}
	std::sort(transition_lookup_.begin(), transition_lookup_.end(),
		  [](const auto &left, const auto &right) { return left.key() < right.key(); });
	for (std::size_t index = 1; index < transition_lookup_.size(); ++index) {
		if (transition_lookup_[index - 1].key() == transition_lookup_[index].key()) {
			return common::status::failed_precondition(
				"worker owns competing transitions for one exact packet-path state");
		}
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_streams_()
{
	rx_streams_.resize(topology_.io_streams.size());
	tx_streams_.resize(topology_.io_streams.size());
	tx_batches_.resize(topology_.io_streams.size());
	rx_inputs_.reserve(schedule_->rx_stream_indices.size());
	tx_flush_schedule_.reserve(schedule_->tx_stream_indices.size());

	for (const uint32_t stream_index : schedule_->rx_stream_indices) {
		if (stream_index >= topology_.io_streams.size()) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker RX stream index is outside compiled topology");
		}
		const auto &facts = topology_.io_streams[stream_index];
		const auto *operations = providers_.rx_stream(stream_index);
		if (facts.io_stream_index != stream_index ||
		    facts.direction != provider::compiled_io_stream_direction::RX ||
		    facts.worker_index != worker_index_ ||
		    facts.stage_instance_index >= topology_.stage_instances.size() ||
		    !owns_storage_domain_(facts.rx_storage_domain_index) || !facts.tx_storage_domain_indices.empty() ||
		    operations == nullptr || operations->receive_burst == nullptr ||
		    operations->maximum_burst > MAX_BURST || facts.port_index >= topology_.ports.size() ||
		    operations->logical_port != topology_.ports[facts.port_index].logical_port_id) {
			return common::status::failed_precondition(
				"worker RX stream operation does not equal compiled stream truth");
		}
		auto &stream = rx_streams_[stream_index];
		stream.facts = &facts;
		stream.operations = operations;
		stream.stage_instance_index = facts.stage_instance_index;
		stream.telemetry_ordinal = telemetry_->stream_ordinal(stream_index);
		if (stream.telemetry_ordinal == UINT32_MAX) {
			return common::status::failed_precondition("I/O stream lacks its exact worker telemetry row");
		}
		stream.storage_domain_index = facts.rx_storage_domain_index;
		stream.admission_reserve = facts.admission_reserve;
		rx_inputs_.push_back(&stream);
	}

	for (const uint32_t stream_index : schedule_->tx_stream_indices) {
		if (stream_index >= topology_.io_streams.size()) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker TX stream index is outside compiled topology");
		}
		const auto &facts = topology_.io_streams[stream_index];
		const auto *operations = providers_.tx_stream(stream_index);
		if (facts.io_stream_index != stream_index ||
		    facts.direction != provider::compiled_io_stream_direction::TX ||
		    facts.worker_index != worker_index_ ||
		    facts.stage_instance_index >= topology_.stage_instances.size() ||
		    facts.rx_storage_domain_index != provider::INVALID_COMPILED_PROVIDER_INDEX ||
		    facts.tx_storage_domain_indices.empty() || !kinetum_provider_tx_operations_are_valid(operations) ||
		    operations->maximum_burst == 0 || operations->maximum_burst > MAX_BURST ||
		    facts.port_index >= topology_.ports.size() ||
		    operations->logical_port != topology_.ports[facts.port_index].logical_port_id) {
			return common::status::failed_precondition(
				"worker TX stream operation does not equal compiled stream truth");
		}
		auto &stream = tx_streams_[stream_index];
		stream.owned = true;
		stream.facts = &facts;
		stream.operations = operations;
		stream.stage_instance_index = facts.stage_instance_index;
		stream.telemetry_ordinal = telemetry_->stream_ordinal(stream_index);
		if (stream.telemetry_ordinal == UINT32_MAX) {
			return common::status::failed_precondition("I/O stream lacks its exact worker telemetry row");
		}
		stream.accepted_storage_domains = kinetum::algo::compact_index_set(topology_.storage_domains.size());
		for (const uint32_t domain : facts.tx_storage_domain_indices) {
			if (!owns_storage_domain_(domain) || !stream.accepted_storage_domains.insert(domain)) {
				return common::status::failed_precondition(
					"TX storage admission lacks exact worker-domain ownership");
			}
		}
		stream.transition_by_storage_domain.assign(topology_.storage_domains.size(),
							   provider::INVALID_COMPILED_PROVIDER_INDEX);
		auto &batch = tx_batches_[stream_index];
		batch.owned = true;
		batch.stream = &stream;
		tx_flush_schedule_.push_back(&stream);
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_stages_()
{
	stages_.resize(topology_.stage_instances.size());
	algo::compact_index_set active_schedule(stages_.size());
	for (const uint32_t stage_index : schedule_->active_stage_instance_indices) {
		if (!active_schedule.insert(stage_index)) {
			return common::status::failed_precondition(
				"worker active schedule contains an unknown or duplicate stage instance");
		}
	}
	std::size_t maximum_fanout = 0;
	std::size_t observed_active_stages = 0u;
	std::size_t observed_module_contexts = 0u;
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		if (stage_index >= topology_.stage_instances.size()) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "worker stage index is outside compiled topology");
		}
		const auto &facts = topology_.stage_instances[stage_index];
		if (facts.stage_instance_index != stage_index || facts.worker_index != worker_index_ ||
		    facts.logical_stage_index >= topology_.logical_stages.size() ||
		    facts.region_index >= topology_.execution_regions.size() ||
		    facts.execution_provider_index >= topology_.execution_providers.size() ||
		    providers_.execution_provider(facts.execution_provider_index) == nullptr) {
			return common::status::failed_precondition(
				"worker stage ownership does not equal compiled execution truth");
		}
		const auto &logical = topology_.logical_stages[facts.logical_stage_index];
		const bool active = logical.execution_mode == provider::compiled_stage_execution_mode::ACTIVE;
		const bool scheduled_active = active_schedule.contains(stage_index);
		if (logical.logical_stage_index != facts.logical_stage_index || active != scheduled_active) {
			return common::status::failed_precondition(
				"packet worker active schedule disagrees with exact stage execution mode");
		}
		observed_active_stages += active ? 1u : 0u;

		auto &stage = stages_[stage_index];
		stage.owned = true;
		stage.telemetry_ordinal = telemetry_ != nullptr ? telemetry_->stage_ordinal(stage_index) : UINT32_MAX;
		if (stage.telemetry_ordinal == UINT32_MAX) {
			return common::status::failed_precondition(
				"worker stage lacks its exact owner-local telemetry row");
		}
		stage.facts = &facts;
		if (facts.admission_reserves.size() != facts.reachable_storage_domain_indices.size()) {
			return common::status::failed_precondition(
				"stage admission reserves do not cover the reachable domains");
		}
		stage.admission_reserves.resize(topology_.storage_domains.size());
		for (std::size_t i = 0; i < facts.admission_reserves.size(); ++i) {
			const auto domain = facts.reachable_storage_domain_indices[i];
			if (domain >= stage.admission_reserves.size()) {
				return common::status::failed_precondition(
					"stage admission references a foreign domain");
			}
			stage.admission_reserves[domain] = facts.admission_reserves[i];
		}
		stage.logical = &logical;
		stage.region_id = topology_.execution_regions[facts.region_index].region_id;
		stage.target_by_stage_instance.assign(topology_.stage_instances.size(), INVALID_RUNTIME_ORDINAL);
		stage.group_by_logical_stage.assign(topology_.logical_stages.size(), INVALID_RUNTIME_ORDINAL);
		stage.reachable_storage_domains = kinetum::algo::compact_index_set(topology_.storage_domains.size());
		uint32_t previous_storage_domain = 0;
		bool have_previous_storage_domain = false;
		for (const uint32_t storage_domain : facts.reachable_storage_domain_indices) {
			if ((have_previous_storage_domain && storage_domain <= previous_storage_domain) ||
			    !stage.reachable_storage_domains.insert(storage_domain)) {
				return common::status::failed_precondition(
					"stage reachable storage domains are not a sorted unique compact set");
			}
			previous_storage_domain = storage_domain;
			have_previous_storage_domain = true;
		}
		if (facts.dispatch_mode == provider::compiled_stage_dispatch_mode::UNCONDITIONAL_FANOUT) {
			maximum_fanout = std::max(maximum_fanout, facts.packet_routes.size());
		}

		switch (logical.kind) {
		case provider::compiled_stage_kind::RX:
			stage.mechanism = packet_mechanism_kind::RX;
			if (!facts.io_stream_index.has_value() || *facts.io_stream_index >= rx_streams_.size() ||
			    rx_streams_[*facts.io_stream_index].facts == nullptr ||
			    rx_streams_[*facts.io_stream_index].stage_instance_index != stage_index) {
				return common::status::failed_precondition(
					"RX stage lacks its exact worker-owned stream");
			}
			stage.rx_stream_index = *facts.io_stream_index;
			break;
		case provider::compiled_stage_kind::TX:
			stage.mechanism = packet_mechanism_kind::TX;
			if (!facts.io_stream_index.has_value() || *facts.io_stream_index >= tx_streams_.size() ||
			    !tx_streams_[*facts.io_stream_index].owned ||
			    tx_streams_[*facts.io_stream_index].stage_instance_index != stage_index) {
				return common::status::failed_precondition(
					"TX stage lacks its exact worker-owned stream");
			}
			stage.stage_bound_tx_stream_index = *facts.io_stream_index;
			break;
		case provider::compiled_stage_kind::PARSE_IPV4:
			stage.mechanism = packet_mechanism_kind::PARSE_IPV4;
			break;
		case provider::compiled_stage_kind::MODULE: {
			if (!facts.module_context_index.has_value() ||
			    *facts.module_context_index >= topology_.module_contexts.size()) {
				return common::status::failed_precondition(
					"module stage lacks exact context ownership");
			}
			const auto &compiled_context = topology_.module_contexts[*facts.module_context_index];
			auto *context = modules_.context(compiled_context.module_context_index);
			auto *telemetry_owner =
				compiled_context.module_context_index < module_telemetry_by_context_.size() ?
					module_telemetry_by_context_[compiled_context.module_context_index] :
					nullptr;
			if (context == nullptr || context->epoch_store == nullptr ||
			    telemetry_owner != context->lifecycle_owner.get() ||
			    observed_module_contexts >= module_telemetry_.size() ||
			    module_telemetry_[observed_module_contexts] != telemetry_owner ||
			    context->context_index != compiled_context.module_context_index ||
			    compiled_context.stage_instance_index != stage_index ||
			    compiled_context.worker_index != worker_index_ ||
			    compiled_context.region_id != stage.region_id || context->image == nullptr ||
			    context->image->module_id != logical.module_id) {
				return common::status::failed_precondition(
					"module stage does not equal admitted context ownership");
			}
			if (context->image->descriptor == nullptr ||
			    context->image->descriptor->mode !=
				    (active ? KINETUM_MODULE_ACTIVE : KINETUM_MODULE_PASSIVE)) {
				return common::status::failed_precondition(
					"module executable view mode disagrees with compiled stage execution mode");
			}
			stage.module_store = context->epoch_store.get();
			++observed_module_contexts;
			break;
		}
		}
	}
	if (observed_active_stages != schedule_->active_stage_instance_indices.size() ||
	    observed_module_contexts != module_telemetry_.size()) {
		return common::status::failed_precondition(
			"worker active or module-telemetry schedule is not a complete ownership projection");
	}
	if (maximum_fanout > topology_.stage_instances.size()) {
		return common::status::failed_precondition("compiled fan-out exceeds the executable stage domain");
	}
	fanout_clones_.assign(maximum_fanout > 0 ? maximum_fanout - 1 : 0, nullptr);
	return common::status::ok();
}

// =============================================================================
// Bootstrap epoch binding
// =============================================================================

void packet_worker_kernel::implementation::bind_bootstrap_epoch(uint64_t bootstrap_epoch, uint64_t now_ns) noexcept
{
	if (bootstrap_epoch == 0 || now_ns == 0u || epoch_ledger_ == nullptr || boundary_sender_ == nullptr ||
	    boundary_receiver_ == nullptr || epoch_activation_ == nullptr || commands_ == nullptr ||
	    telemetry_ == nullptr || observed_command_ != nullptr || epoch_ledger_->active_epoch() != 0u ||
	    telemetry_->active_epoch() != 0u) {
		std::terminate();
	}
	const auto *baseline_command = commands_->observe();
	if (baseline_command == nullptr || !baseline_command->valid() ||
	    baseline_command->runtime_generation != providers_.runtime_generation() ||
	    baseline_command->kind != worker_runtime_command_kind::RUN) {
		std::terminate();
	}
	if (!quiescence_reader_.bound()) {
		std::terminate();
	}
	for (const uint32_t stage_index : schedule_->stage_instance_indices) {
		if (stage_index >= stages_.size()) {
			std::terminate();
		}
		const auto &stage = stages_[stage_index];
		if (!stage.owned || stage.facts == nullptr || stage.logical == nullptr) {
			std::terminate();
		}
		if (stage.logical->kind != provider::compiled_stage_kind::MODULE) {
			if (stage.module_store != nullptr) {
				std::terminate();
			}
			continue;
		}
		const auto *view = stage.module_store != nullptr ? stage.module_store->active_view() : nullptr;
		const kinetum_module_mode expected_mode =
			stage.logical->execution_mode == provider::compiled_stage_execution_mode::ACTIVE ?
				KINETUM_MODULE_ACTIVE :
				KINETUM_MODULE_PASSIVE;
		if (view == nullptr || view->epoch != bootstrap_epoch ||
		    !stage.facts->module_context_index.has_value() ||
		    view->context_index != *stage.facts->module_context_index || view->mode != expected_mode) {
			std::terminate();
		}
	}
	for (const auto *owner : module_telemetry_) {
		if (owner == nullptr || owner->telemetry_active_epoch() != bootstrap_epoch) {
			std::terminate();
		}
	}
	if (module_telemetry_.size() == std::numeric_limits<std::size_t>::max() ||
	    !telemetry_->preflight_completed_publications(module_telemetry_.size() + 1u)) {
		std::terminate();
	}
	telemetry_->bind_bootstrap_epoch(bootstrap_epoch, now_ns);
	epoch_ledger_->bind_bootstrap_epoch(bootstrap_epoch);
	boundary_sender_->bind_bootstrap_epoch(bootstrap_epoch);
	boundary_receiver_->bind_bootstrap_epoch(bootstrap_epoch);
	epoch_activation_->bind_bootstrap_epoch(bootstrap_epoch);
	const auto worker_telemetry = telemetry_->service_turn(now_ns);
	if (!worker_telemetry.cadence_due) {
		std::terminate();
	}
	record_telemetry_return_need_(worker_telemetry.return_need);
	for (auto *owner : module_telemetry_) {
		record_telemetry_return_need_(owner->service_telemetry_cadence(now_ns));
	}
	observed_command_ = baseline_command;
	publish_boundary_transport_(true);
}

// =============================================================================
// Cold route and transition resolution
// =============================================================================

common::status packet_worker_kernel::implementation::construction::initialize_stage_routes_(stage_runtime &stage)
{
	if (!stage.owned || stage.facts == nullptr || stage.logical == nullptr) {
		return common::status::failed_precondition("worker route compilation requires one owned stage");
	}

	/** @brief Deduplicate a directed target and resolve its per-domain handoffs. */
	const auto resolve_target = [&](uint32_t destination_index) -> common::status_or<uint32_t> {
		if (destination_index >= topology_.stage_instances.size()) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "stage route destination exceeds the compiled stage domain");
		}
		const uint32_t existing = stage.target_by_stage_instance[destination_index];
		if (existing != INVALID_RUNTIME_ORDINAL) {
			return existing;
		}

		const auto &destination = topology_.stage_instances[destination_index];
		if (destination.stage_instance_index != destination_index ||
		    destination.logical_stage_index >= topology_.logical_stages.size() ||
		    destination.stage_instance_index > std::numeric_limits<uint16_t>::max()) {
			return common::status::failed_precondition(
				"stage route destination has a nonrepresentable executable identity");
		}
		route_target target;
		target.stage_instance_index = destination_index;
		target.logical_stage_index = destination.logical_stage_index;
		target.transition_by_storage_domain.assign(topology_.storage_domains.size(),
							   provider::INVALID_COMPILED_PROVIDER_INDEX);
		if (destination.worker_index != worker_index_) {
			auto *boundary = find_boundary_(stage.facts->stage_instance_index, destination_index);
			if (boundary == nullptr || boundary_sender_ == nullptr) {
				return common::status::failed_precondition(
					"cross-worker stage route lacks its exact sender-policy authority");
			}
			auto sender_ordinal_or = boundary_sender_->sender_ordinal(boundary->boundary_index());
			if (!sender_ordinal_or.is_ok()) {
				return sender_ordinal_or.error();
			}
			target.boundary_index = boundary->boundary_index();
			target.sender_ordinal = sender_ordinal_or.value();
		} else if (find_boundary_(stage.facts->stage_instance_index, destination_index) != nullptr) {
			return common::status::failed_precondition(
				"same-worker stage route unexpectedly owns a boundary channel");
		}

		for (const uint32_t source_domain : stage.facts->reachable_storage_domain_indices) {
			if (source_domain >= target.transition_by_storage_domain.size()) {
				return common::status::failed_precondition(
					"stage route carries an invalid reachable storage identity");
			}
			const uint32_t transition_index =
				find_transition_(provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE,
						 stage.facts->stage_instance_index,
						 provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE,
						 destination_index, source_domain);
			if (transition_index == provider::INVALID_COMPILED_PROVIDER_INDEX) {
				if (!sorted_contains(destination.reachable_storage_domain_indices, source_domain)) {
					return common::status::failed_precondition(
						"domain-preserving stage route is not executable by its destination");
				}
				continue;
			}
			if (transition_index >= topology_.storage_transitions.size()) {
				return common::status::failed_precondition(
					"stage route resolved an invalid storage-transition identity");
			}
			const auto &transition = topology_.storage_transitions[transition_index];
			if (!sorted_contains(destination.reachable_storage_domain_indices,
					     transition.to_storage_domain_index)) {
				return common::status::failed_precondition(
					"stage transition destination is not executable by its target");
			}
			target.transition_by_storage_domain[source_domain] = transition_index;
			const auto result = configure_transition_(transition_index, packet_work_phase::STAGE_DELIVER,
								  target.sender_ordinal != INVALID_RUNTIME_ORDINAL ?
									  transition_post_action::BOUNDARY_SEND :
									  transition_post_action::LOCAL_EXECUTE);
			if (!result.is_ok()) {
				return result;
			}
		}

		if (stage.targets.size() >= std::numeric_limits<uint32_t>::max()) {
			return common::status(common::status_code::OUT_OF_RANGE,
					      "stage route target count exceeds compact runtime range");
		}
		const uint32_t ordinal = static_cast<uint32_t>(stage.targets.size());
		stage.targets.push_back(std::move(target));
		stage.target_by_stage_instance[destination_index] = ordinal;
		return ordinal;
	};

	const auto &routes = stage.facts->packet_routes;
	if ((stage.facts->dispatch_mode == provider::compiled_stage_dispatch_mode::TERMINAL) != routes.empty()) {
		return common::status::failed_precondition("stage dispatch mode disagrees with its packet routes");
	}
	std::map<uint16_t, std::set<uint16_t>> destinations_by_logical_stage;
	for (const auto &route : routes) {
		const auto &destinations = route.destination_stage_instance_indices;
		if (destinations.empty() || !std::is_sorted(destinations.begin(), destinations.end()) ||
		    std::adjacent_find(destinations.begin(), destinations.end()) != destinations.end()) {
			return common::status::failed_precondition("packet route lacks a canonical destination set");
		}
		uint16_t logical_index = provider::INVALID_COMPILED_STAGE_INSTANCE_INDEX;
		for (const uint16_t destination : destinations) {
			auto ordinal_or = resolve_target(destination);
			if (!ordinal_or.is_ok()) {
				return ordinal_or.error();
			}
			const auto &facts = topology_.stage_instances[destination];
			if (logical_index != provider::INVALID_COMPILED_STAGE_INSTANCE_INDEX &&
			    logical_index != facts.logical_stage_index) {
				return common::status::failed_precondition(
					"packet route spans distinct logical destinations");
			}
			logical_index = facts.logical_stage_index;
			destinations_by_logical_stage[logical_index].insert(destination);
		}
	}
	stage.groups.reserve(destinations_by_logical_stage.size());
	for (const auto &[logical_index, destinations] : destinations_by_logical_stage) {
		const auto &logical = topology_.logical_stages[logical_index];
		const bool selected = logical.kind == provider::compiled_stage_kind::MODULE &&
				      logical.context_selection == provider::compiled_module_context_selection::MODULE;
		route_group group;
		group.logical_stage_index = logical_index;
		for (const uint16_t destination_index : destinations) {
			const auto &destination = topology_.stage_instances[destination_index];
			const uint32_t target = stage.target_by_stage_instance[destination_index];
			if (destination.lane_index == stage.facts->lane_index) {
				if (group.direct_target_ordinal != INVALID_RUNTIME_ORDINAL) {
					return common::status::failed_precondition(
						"logical route repeats its same-lane destination");
				}
				group.direct_target_ordinal = target;
			}
			if (!selected) {
				continue;
			}
			if (!destination.module_context_index.has_value() ||
			    *destination.module_context_index >= topology_.module_contexts.size()) {
				return common::status::failed_precondition("selected route lacks a module context");
			}
			const auto &context = topology_.module_contexts[*destination.module_context_index];
			const auto *loaded = modules_.context(context.module_context_index);
			const auto *descriptor =
				loaded != nullptr && loaded->image != nullptr ? loaded->image->descriptor : nullptr;
			if (descriptor == nullptr || descriptor->select_contexts == nullptr ||
			    (descriptor->flags & KINETUM_MOD_F_CONTEXT_SELECTION) == 0u ||
			    context.module_context_count == 0u ||
			    context.module_context_ordinal >= context.module_context_count) {
				return common::status::failed_precondition(
					"selected route lacks its admitted selector or population");
			}
			if (group.select_contexts == nullptr) {
				group.receive_affinity = loaded->packet_context.receive_affinity;
				group.select_contexts = descriptor->select_contexts;
				group.context_count = context.module_context_count;
				group.target_by_context_ordinal.assign(group.context_count, INVALID_RUNTIME_ORDINAL);
				group.permitted_bitmap.assign(
					(static_cast<std::size_t>(group.context_count) + 63u) / 64u, 0u);
			} else if (group.receive_affinity != loaded->packet_context.receive_affinity ||
				   group.select_contexts != descriptor->select_contexts ||
				   group.context_count != context.module_context_count) {
				return common::status::failed_precondition(
					"selected route mixes context populations or selectors");
			}
			auto &context_target = group.target_by_context_ordinal[context.module_context_ordinal];
			if (context_target != INVALID_RUNTIME_ORDINAL) {
				return common::status::failed_precondition("selected route repeats a context ordinal");
			}
			context_target = target;
			group.permitted_ordinals.push_back(context.module_context_ordinal);
			group.permitted_bitmap[context.module_context_ordinal / 64u] |=
				UINT64_C(1) << (context.module_context_ordinal % 64u);
		}
		if (group.direct_target_ordinal == INVALID_RUNTIME_ORDINAL ||
		    (!selected && destinations.size() != 1u)) {
			return common::status::failed_precondition(
				"logical route lacks its exact same-lane destination");
		}
		std::sort(group.permitted_ordinals.begin(), group.permitted_ordinals.end());
		if (group.receive_affinity && group.permitted_ordinals.size() != group.context_count) {
			return common::status::failed_precondition(
				"locality selection requires the complete context population");
		}
		stage.group_by_logical_stage[logical_index] = static_cast<uint32_t>(stage.groups.size());
		stage.groups.push_back(std::move(group));
	}
	for (const auto &route : routes) {
		const uint16_t destination = route.destination_stage_instance_indices.front();
		const uint32_t group =
			stage.group_by_logical_stage[topology_.stage_instances[destination].logical_stage_index];
		if (route.mode != provider::compiled_packet_edge_mode::PUSH &&
		    (route.mode != provider::compiled_packet_edge_mode::PULL ||
		     stage.logical->execution_mode != provider::compiled_stage_execution_mode::ACTIVE ||
		     route.destination_stage_instance_indices.size() != 1u ||
		     topology_.stage_instances[destination].worker_index != worker_index_)) {
			return common::status::failed_precondition(
				"PULL route requires one exact same-worker active source");
		}
		switch (stage.facts->dispatch_mode) {
		case provider::compiled_stage_dispatch_mode::TERMINAL:
			std::terminate();
		case provider::compiled_stage_dispatch_mode::UNCONDITIONAL_FANOUT:
			stage.fanout_group_ordinals.push_back(group);
			break;
		case provider::compiled_stage_dispatch_mode::PRIORITY_ROUTE:
			stage.priority_routes.push_back({route.condition, group,
							 route.mode == provider::compiled_packet_edge_mode::PULL ?
								 stage.target_by_stage_instance[destination] :
								 INVALID_RUNTIME_ORDINAL});
			break;
		}
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::initialize_stream_transitions_()
{
	for (auto *stream : rx_inputs_) {
		auto &stage = stages_[stream->stage_instance_index];
		const uint32_t transition_index = find_transition_(
			provider::compiled_packet_path_endpoint_kind::IO_STREAM, stream->facts->io_stream_index,
			provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE, stream->stage_instance_index,
			stream->storage_domain_index);
		if (transition_index == provider::INVALID_COMPILED_PROVIDER_INDEX) {
			if (!sorted_contains(stage.facts->reachable_storage_domain_indices,
					     stream->storage_domain_index)) {
				return common::status::failed_precondition(
					"RX stream requires a missing storage transition into its stage");
			}
			continue;
		}
		const auto &transition = topology_.storage_transitions[transition_index];
		if (!endpoint_equal(transition.from_endpoint, provider::compiled_packet_path_endpoint_kind::IO_STREAM,
				    stream->facts->io_stream_index) ||
		    !endpoint_equal(transition.to_endpoint,
				    provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE,
				    stream->stage_instance_index) ||
		    !sorted_contains(stage.facts->reachable_storage_domain_indices,
				     transition.to_storage_domain_index)) {
			return common::status::failed_precondition(
				"RX storage transition disagrees with its stream edge");
		}
		stream->transition_index = transition_index;
		const auto result = configure_transition_(transition_index, packet_work_phase::RX_DELIVER,
							  transition_post_action::RX_EXECUTE);
		if (!result.is_ok()) {
			return result;
		}
	}

	for (auto *stream : tx_flush_schedule_) {
		const auto &stage = stages_[stream->stage_instance_index];
		for (const uint32_t source_domain : stage.facts->reachable_storage_domain_indices) {
			const uint32_t transition_index = find_transition_(
				provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE,
				stream->stage_instance_index, provider::compiled_packet_path_endpoint_kind::IO_STREAM,
				stream->facts->io_stream_index, source_domain);
			if (transition_index == provider::INVALID_COMPILED_PROVIDER_INDEX) {
				if (!stream->accepted_storage_domains.contains(source_domain)) {
					return common::status::failed_precondition(
						"TX stream requires a missing storage transition from its stage");
				}
				continue;
			}
			const auto &transition = topology_.storage_transitions[transition_index];
			if (!endpoint_equal(transition.from_endpoint,
					    provider::compiled_packet_path_endpoint_kind::STAGE_INSTANCE,
					    stream->stage_instance_index) ||
			    !endpoint_equal(transition.to_endpoint,
					    provider::compiled_packet_path_endpoint_kind::IO_STREAM,
					    stream->facts->io_stream_index) ||
			    !stream->accepted_storage_domains.contains(transition.to_storage_domain_index)) {
				return common::status::failed_precondition(
					"TX storage transition disagrees with its stream edge");
			}
			stream->transition_by_storage_domain[source_domain] = transition_index;
			const auto result = configure_transition_(transition_index, packet_work_phase::TX_DELIVER,
								  transition_post_action::TX_SUBMIT);
			if (!result.is_ok()) {
				return result;
			}
		}
	}
	return common::status::ok();
}

common::status packet_worker_kernel::implementation::construction::validate_transition_coverage_() const
{
	for (const auto &batch : transition_batches_) {
		if (batch.owned != batch.configured) {
			return common::status::failed_precondition(
				"worker transition schedule and executable edge coverage are not exact");
		}
	}
	if (boundary_sender_ == nullptr) {
		return common::status::failed_precondition("worker lacks its exact outbound sender authority");
	}
	for (std::size_t sender_ordinal = 0u; sender_ordinal < boundary_sender_->size(); ++sender_ordinal) {
		const uint32_t boundary_index = boundary_sender_->boundary_index(static_cast<uint32_t>(sender_ordinal));
		std::size_t uses = 0;
		for (const auto &stage : stages_) {
			if (!stage.owned) {
				continue;
			}
			uses += static_cast<std::size_t>(std::count_if(
				stage.targets.begin(), stage.targets.end(),
				[&](const route_target &target) { return target.boundary_index == boundary_index; }));
		}
		if (uses != 1u) {
			return common::status::failed_precondition(
				"outbound DATA boundary must implement one exact executable route");
		}
	}
	return common::status::ok();
}

uint32_t packet_worker_kernel::implementation::construction::find_transition_(
	provider::compiled_packet_path_endpoint_kind from_kind, uint32_t from_index,
	provider::compiled_packet_path_endpoint_kind to_kind, uint32_t to_index,
	uint32_t from_storage_domain) const noexcept
{
	const auto requested = std::tuple{static_cast<uint8_t>(from_kind), from_index, static_cast<uint8_t>(to_kind),
					  to_index, from_storage_domain};
	const auto iterator = std::lower_bound(transition_lookup_.begin(), transition_lookup_.end(), requested,
					       [](const transition_lookup_entry &entry, const auto &key) {
						       return entry.key() < key;
					       });
	if (iterator == transition_lookup_.end()) {
		return provider::INVALID_COMPILED_PROVIDER_INDEX;
	}
	return iterator->key() == requested ? iterator->transition_index : provider::INVALID_COMPILED_PROVIDER_INDEX;
}

boundary_epoch_channel *
packet_worker_kernel::implementation::construction::find_boundary_(uint32_t from_stage_instance,
								   uint32_t to_stage_instance) const noexcept
{
	const auto &by_source = topology_.transition_topology.boundaries_by_source_stage_instance;
	if (from_stage_instance >= by_source.size()) {
		return nullptr;
	}
	const auto &edges = by_source[from_stage_instance];
	const auto iterator = std::lower_bound(edges.begin(), edges.end(), to_stage_instance,
					       [](const common::compiled_transition_edge &edge, uint32_t destination) {
						       return edge.to_stage_instance_index < destination;
					       });
	if (iterator == edges.end() || iterator->to_stage_instance_index != to_stage_instance ||
	    iterator->boundary_index >= boundaries_by_index_.size()) {
		return nullptr;
	}
	return boundaries_by_index_[iterator->boundary_index];
}

common::status packet_worker_kernel::implementation::construction::configure_transition_(
	uint32_t transition_index, packet_work_phase retry_phase, transition_post_action post_action)
{
	if (transition_index >= transition_batches_.size()) {
		return common::status(common::status_code::OUT_OF_RANGE,
				      "worker route resolved a transition outside the compact table");
	}
	auto &batch = transition_batches_[transition_index];
	if (!batch.owned || batch.facts == nullptr || batch.operations == nullptr) {
		return common::status::failed_precondition(
			"worker route resolved a transition outside its exact schedule");
	}
	if (batch.configured && (batch.retry_phase != retry_phase || batch.post_action != post_action)) {
		return common::status::failed_precondition(
			"one storage transition was assigned competing runtime dispositions");
	}
	batch.configured = true;
	batch.retry_phase = retry_phase;
	batch.post_action = post_action;
	return common::status::ok();
}

// =============================================================================
// Packet ownership and input service
// =============================================================================

local_work_staging *packet_worker_kernel::implementation::local_staging_(uint32_t storage_domain_index) noexcept
{
	return storage_domain_index < local_staging_by_domain_.size() ? local_staging_by_domain_[storage_domain_index] :
									nullptr;
}

bool packet_worker_kernel::implementation::construction::owns_storage_domain_(
	uint32_t storage_domain_index) const noexcept
{
	return storage_domain_index < release_batches_.size() &&
	       release_batches_[storage_domain_index].operations != nullptr;
}

bool packet_worker_kernel::implementation::validate_record_(const packet_record *record,
							    uint32_t expected_domain) const noexcept
{
	if (record == nullptr || expected_domain >= topology_.storage_domains.size() ||
	    expected_domain >= release_batches_.size()) {
		return false;
	}
	const auto *operations = release_batches_[expected_domain].operations;
	return packet_record_matches_storage(record, operations, expected_domain, providers_.runtime_generation());
}

uint32_t packet_worker_kernel::implementation::record_storage_domain_(const packet_record *record) const noexcept
{
	if (record == nullptr) {
		return provider::INVALID_COMPILED_PROVIDER_INDEX;
	}
	const uint32_t domain = record->storage.domain_index;
	return validate_record_(record, domain) ? domain : provider::INVALID_COMPILED_PROVIDER_INDEX;
}

bool packet_worker_kernel::implementation::reserve_local_slot_(local_work_staging *staging,
							       uint32_t protected_slots) noexcept
{
	return staging != nullptr && staging->reserve_active(1u, protected_slots);
}

void packet_worker_kernel::implementation::commit_local_reservation_(uint32_t storage_domain_index, uint32_t key,
								     packet_record *record) noexcept
{
	auto *staging = local_staging_(storage_domain_index);
	if (staging == nullptr || record == nullptr) {
		std::terminate();
	}
	staging->commit_active(key, record);
}

void packet_worker_kernel::implementation::release_local_reservation_(uint32_t storage_domain_index,
								      std::size_t count) noexcept
{
	auto *staging = local_staging_(storage_domain_index);
	if (staging == nullptr) {
		std::terminate();
	}
	staging->release_active_reservation(count);
}

algo::service_result packet_worker_kernel::implementation::poll_one_rx_(rx_stream_runtime &stream,
									receive_burst_function receive_burst,
									uint16_t allowance,
									uint64_t cached_time) noexcept
{
	auto *staging = local_staging_(stream.storage_domain_index);
	if (staging == nullptr || stream.operations == nullptr || receive_burst == nullptr) {
		std::terminate();
	}
	const uint64_t source_epoch = epoch_ledger_->source_epoch();
	const bool future_role = source_epoch != epoch_ledger_->active_epoch();
	/**
	 * @brief Admit one complete provider burst into its preselected epoch role.
	 * Fixed/active admission remains the predicted branch at the call site.
	 * Every returned record inherits the source epoch observed before the call.
	 */
	const auto poll_role = [&]<bool future>() noexcept {
		std::size_t available = 0u;
		if constexpr (future) {
			available = staging->future_available(stream.admission_reserve);
		} else {
			available = staging->active_available(stream.admission_reserve);
		}
		const uint16_t requested = stream.requests.fit(allowance, available);
		if (requested == 0u) {
			return algo::service_result{0u, algo::service_disposition::RETAINED};
		}
		bool reserved = false;
		if constexpr (future) {
			reserved = staging->reserve_future(requested);
		} else {
			reserved = staging->reserve_active(requested);
		}
		if (!reserved) {
			std::terminate();
		}
		packet_rx_burst_result result{};
		uint64_t received_bytes = 0u;
		const auto &input = packet_inputs_[stream.input_ordinal];
		if (input.representation != worker_packet_representation::FULL_RECORD) {
			const local_packet_pool::admission claim{
				.epoch = source_epoch,
				.timestamp = cached_time,
				.key = stream.delivery_key,
				.capacity = requested,
				.future = future,
			};
			result = release_batches_[input.domain].local->receive(input, claim, received_bytes);
		} else {
			result = receive_burst(stream.operations->state, scratch_->rx_records.data(), requested);
			const uint16_t received = result.transferred_count;
			if (kinetum_packet_rx_burst_result_is_valid(result, requested) == 0u) {
				std::terminate();
			}
			if (!std::all_of(scratch_->rx_records.data() + received,
					 scratch_->rx_records.data() + requested,
					 [](const auto *record) noexcept { return record == nullptr; })) {
				// Only the returned prefix can carry ownership across this call.
				std::terminate();
			}
			if (received != 0u) {
				const auto &stage = stages_[stream.stage_instance_index];
				if (!stage.owned || stage.facts == nullptr || stage.logical == nullptr ||
				    stage.facts->stage_instance_index > std::numeric_limits<uint16_t>::max()) {
					std::terminate();
				}
				const auto domain = stream.storage_domain_index;
				const auto *operations = release_batches_[domain].operations;
				if (!packet_storage_matches_domain(operations, domain,
								   providers_.runtime_generation())) {
					std::terminate();
				}
				packet_private incoming;
				reset_packet_private(incoming);
				incoming.timestamp_ns = cached_time;
				incoming.epoch = source_epoch;
				incoming.ingress_port = stream.operations->logical_port;
				incoming.current_stage = stage.logical->logical_stage_index;
				incoming.current_stage_instance =
					static_cast<uint16_t>(stage.facts->stage_instance_index);
				const std::span<packet_record *const> records(scratch_->rx_records.data(), received);
				for (auto *record : records) {
					if (!packet_record_matches_operations(record, *operations)) {
						std::terminate();
					}
					record->metadata = incoming;
					received_bytes += record->storage.length;
				}
				epoch_ledger_->acquire(source_epoch, received);
				if constexpr (future) {
					staging->commit_future_prefix(stream.delivery_key, records);
				} else {
					staging->commit_active_prefix(stream.delivery_key, records);
				}
				std::fill_n(scratch_->rx_records.begin(), received, nullptr);
			}
		}
		const uint16_t received = result.transferred_count;
		if constexpr (future) {
			staging->release_future_reservation(requested - received);
		} else {
			staging->release_active_reservation(requested - received);
		}
		if (received != 0u || result.rejected_count != 0u) {
			telemetry_->record_stream(stream.telemetry_ordinal, received, received_bytes,
						  result.rejected_count);
		}
		const auto work = static_cast<uint16_t>(received + result.rejected_count);
		return algo::service_result{work, work < requested ? algo::service_disposition::YIELDED :
								     algo::service_disposition::RETAINED};
	};
	if (KINETUM_UNLIKELY(future_role)) {
		if (source_epoch != epoch_ledger_->future_epoch() || !staging->has_future()) {
			std::terminate();
		}
		return poll_role.template operator()<true>();
	} else {
		return poll_role.template operator()<false>();
	}
}

algo::service_result packet_worker_kernel::implementation::drain_one_boundary_(boundary_epoch_channel &boundary,
									       bool draining,
									       uint16_t allowance) noexcept
{
	// A CUT or terminal closure may be observed between DATA publication and
	// the arrival hint. Control progress must inspect the actual FIFO.
	if (!draining && !boundary.receive_ready()) {
		return {0u, algo::service_disposition::YIELDED};
	}
	bool capacity_refused = false;
	const uint64_t generation = providers_.runtime_generation();
	const uint64_t active_epoch = epoch_ledger_->active_epoch();
	const uint32_t boundary_index = boundary.boundary_index();
	const uint32_t source = boundary.from_stage_instance_index();
	const uint32_t destination = boundary.to_stage_instance_index();
	if (destination >= stages_.size() || !stages_[destination].owned) {
		std::terminate();
	}
	const auto &stage = stages_[destination];
	const auto validate = [&](const packet_record *record, const packet_storage_domain_operations *operations,
				  uint32_t domain) noexcept {
		if (!packet_record_matches_storage(record, operations, domain, generation)) {
			std::terminate();
		}
		if (record->metadata.epoch != active_epoch) {
			epoch_protocol_fault_code code = epoch_protocol_fault_code::EPOCH_EXECUTION_MISMATCH;
			if (boundary_receiver_ != nullptr && boundary_receiver_->transition_active()) {
				if (record->metadata.epoch == boundary_receiver_->transition_to_epoch() &&
				    active_epoch == boundary_receiver_->transition_from_epoch()) {
					code = epoch_protocol_fault_code::FUTURE_DATA_BEFORE_ACK;
				} else if (record->metadata.epoch == boundary_receiver_->transition_from_epoch() &&
					   active_epoch == boundary_receiver_->transition_to_epoch()) {
					code = epoch_protocol_fault_code::OLD_DATA_AFTER_SEAL;
				}
			}
			record_protocol_fault_(code, epoch_protocol_fault_disposition::TERMINATE, boundary_index,
					       UINT32_MAX, destination, record->metadata.epoch, active_epoch,
					       record->metadata.epoch);
			std::terminate();
		}
		if (record->metadata.current_stage_instance != source ||
		    record->metadata.next_stage_instance != destination) {
			std::terminate();
		}
	};

	// Input service finishes before any local key borrows this same worker scratch.
	auto &records = scratch_->local_records;
	const auto admit = [&](const boundary_epoch_channel::data_prefix &input) noexcept {
		std::size_t first = 0u;
		while (first < input.size()) {
			auto *head = input[first];
			if (head == nullptr) {
				std::terminate();
			}
			const uint32_t domain = head->storage.domain_index;
			if (domain >= topology_.storage_domains.size() || domain >= release_batches_.size() ||
			    !stage.reachable_storage_domains.contains(domain) ||
			    domain >= stage.admission_reserves.size() || domain >= stage.execution_keys.size()) {
				std::terminate();
			}
			const auto *operations = release_batches_[domain].operations;
			validate(head, operations, domain);
			auto *staging = local_staging_(domain);
			const auto key = stage.execution_keys[domain];
			if (staging == nullptr || key == INVALID_RUNTIME_ORDINAL) {
				std::terminate();
			}
			const auto measure = [&](std::size_t limit) noexcept {
				records[0] = head;
				std::size_t length = 1u;
				while (length < limit) {
					auto *next = input[first + length];
					if (next == nullptr) {
						std::terminate();
					}
					if (next->storage.domain_index != domain) {
						break;
					}
					validate(next, operations, domain);
					records[length++] = next;
				}
				return length;
			};
			const auto count = staging->reserve_active_prefix(input.size() - first,
									  stage.admission_reserves[domain], measure);
			if (count == 0u) {
				capacity_refused = true;
				break;
			}
			// Receiving ownership precedes FIFO retirement and completed sequence progress.
			epoch_ledger_->acquire(active_epoch, count);
			const std::span<packet_record *const> run(records.data(), count);
			for (auto *record : run) {
				promote_next_stage_(*record);
			}
			staging->commit_active_prefix(key, run);
			first += count;
		}
		return first;
	};
	const auto result = boundary.receive_data(allowance, admit);
	if (KINETUM_UNLIKELY(result.sequence_exhausted)) {
		record_protocol_fault_(epoch_protocol_fault_code::SEQUENCE_EXHAUSTED,
				       epoch_protocol_fault_disposition::TERMINATE, boundary_index, UINT32_MAX,
				       destination, active_epoch, MAX_BOUNDARY_DATA_SEQUENCE,
				       boundary.data_dequeued_sequence());
		std::terminate();
	}
	if (result.transferred_count > allowance) {
		std::terminate();
	}
	if (result.transferred_count != 0u) {
		received_boundary_work_ = true;
	}
	if (!capacity_refused && result.transferred_count < allowance) {
		boundary.yield_receive();
	}
	return {static_cast<uint16_t>(result.transferred_count),
		capacity_refused || result.transferred_count == allowance ? algo::service_disposition::RETAINED :
									    algo::service_disposition::YIELDED};
}

// =============================================================================
// Bounded stage execution and routing
// =============================================================================

template <bool has_active_scheduler, bool has_async_scheduler>
void packet_worker_kernel::implementation::process_local_queues_() noexcept
{
	static_assert(has_active_scheduler || !has_async_scheduler);
	flush_stage_outputs_();
	for (const auto &entry : local_queue_schedule_) {
		const uint32_t domain = entry.storage_domain_index;
		auto *staging = entry.staging;
		if (staging == nullptr || domain >= topology_.storage_domains.size() ||
		    domain >= release_batches_.size()) {
			std::terminate();
		}
		const auto *operations = release_batches_[domain].operations;
		const uint64_t generation = providers_.runtime_generation();
		const uint64_t active_epoch = epoch_ledger_->active_epoch();
		if (operations == nullptr) {
			std::terminate();
		}
		staging->service_active(
			scratch_->local_records, local_scratch_,
			[&](const packet_work_key &key, auto records) noexcept {
				if (key.stage_instance_index >= stages_.size()) {
					std::terminate();
				}
				auto &stage = stages_[key.stage_instance_index];
				if (!stage.owned || stage.facts == nullptr || stage.logical == nullptr ||
				    !packet_storage_matches_domain(operations, domain, generation)) {
					std::terminate();
				}
				if constexpr (std::is_same_v<decltype(records), std::span<local_packet *const>>) {
					service_local_(key, domain, stage, active_epoch, records);
				} else {
					constexpr std::size_t RECORD_PREFETCH_DISTANCE = 4u;
					for (std::size_t index = 0u;
					     index < std::min(records.size(), RECORD_PREFETCH_DISTANCE); ++index) {
						if (records[index] != nullptr) {
							packet_prefetch_record(records[index]);
						}
					}
					for (std::size_t index = 0u; index < records.size(); ++index) {
						if (index + RECORD_PREFETCH_DISTANCE < records.size() &&
						    records[index + RECORD_PREFETCH_DISTANCE] != nullptr) {
							packet_prefetch_record(
								records[index + RECORD_PREFETCH_DISTANCE]);
						}
						const auto *record = records[index];
						if (!packet_record_matches_operations(record, *operations) ||
						    record->metadata.current_stage_instance !=
							    key.stage_instance_index ||
						    record->metadata.current_stage !=
							    stage.logical->logical_stage_index ||
						    record->metadata.epoch != active_epoch) {
							std::terminate();
						}
					}
					if (key.phase == packet_work_phase::EXECUTE &&
					    stage.logical->kind == provider::compiled_stage_kind::MODULE) {
						execute_module_batch_<has_active_scheduler, has_async_scheduler>(
							records, stage, domain);
					} else {
						process_work_batch_(key.phase, records, stage, domain);
					}
					flush_stage_outputs_();
				}
			});
	}
}

void packet_worker_kernel::implementation::service_local_(const packet_work_key &key, uint32_t domain,
							  stage_runtime &stage, uint64_t epoch,
							  std::span<local_packet *const> packets) noexcept
{
	if (stage.local_input >= packet_inputs_.size() || packets.empty() || packets.size() > MAX_BURST) {
		std::terminate();
	}
	const auto &input = packet_inputs_[stage.local_input];
	auto *pool = release_batches_[domain].local;
	if (input.domain != domain || !pool || input.representation == worker_packet_representation::FULL_RECORD) {
		std::terminate();
	}
	uint64_t bytes = 0;
	for (const auto *packet : packets) {
		if (!packet || packet->epoch != epoch) {
			std::terminate();
		}
		bytes += packet->view.length;
	}
	const auto count = static_cast<uint16_t>(packets.size());
	telemetry_->record_stage_input(stage.telemetry_ordinal, count, bytes);
	if (stage.map_on_entry) {
		pool->map(*input.storage, packets);
	}
	if (stage.logical->kind == provider::compiled_stage_kind::TX) {
		if (key.phase != packet_work_phase::EXECUTE || input.tx_stream != stage.stage_bound_tx_stream_index) {
			std::terminate();
		}
		auto &batch = tx_batches_[input.tx_stream];
		for (auto *packet : packets) {
			const auto port =
				stage.live_fields.mask == 0u ?
					KINETUM_PORT_UNSET :
					packet->metadata(stage.live_fields, input.rx->logical_port).egress_port;
			if (port != KINETUM_PORT_UNSET && port != input.tx->logical_port) {
				pool->drop(*input.storage, *packet, stage.telemetry_ordinal);
			} else {
				batch.local_prefix[batch.count++] = packet;
				if (batch.count == input.tx->maximum_burst) {
					flush_tx_(batch);
				}
			}
		}
		return;
	}
	if (stage.local_next >= stages_.size()) {
		std::terminate();
	}
	const auto &next = stages_[stage.local_next];
	if (next.local_input != stage.local_input || domain >= next.execution_keys.size()) {
		std::terminate();
	}
	auto *staging = local_staging_(domain);
	const auto destination = next.execution_keys[domain];
	const auto ingress = input.rx->logical_port;
	uint64_t forwarded = KINETUM_FORWARD_MASK(count);
	switch (stage.logical->kind) {
	case provider::compiled_stage_kind::RX:
		if (key.phase != packet_work_phase::RX_DELIVER) {
			std::terminate();
		}
		break;
	case provider::compiled_stage_kind::PARSE_IPV4:
		if (key.phase != packet_work_phase::EXECUTE) {
			std::terminate();
		}
		for (uint16_t i = 0; i < count; ++i) {
			auto &packet = *packets[i];
			if (!packet.data) {
				std::terminate();
			}
			auto metadata = packet.metadata(stage.live_fields, ingress);
			if (parse_packet_ipv4(packet.data, packet.view.length, metadata) ==
			    packet_mechanism_outcome::REJECTED) {
				forwarded &= ~(UINT64_C(1) << i);
			} else {
				next.live_fields.save(packet.fields, metadata);
			}
		}
		break;
	case provider::compiled_stage_kind::MODULE:
		if (key.phase != packet_work_phase::EXECUTE || !stage.module_store) {
			std::terminate();
		}
		forwarded = execute_local_module_batch(
			*stage.module_store, static_cast<uint16_t>(key.stage_instance_index), stage.region_id,
			cached_turn_time_ns_, packets, scratch_->module,
			{.ingress = ingress, .input = stage.live_fields, .output = next.live_fields});
		for (uint16_t i = 0; i < count; ++i) {
			if ((forwarded & (UINT64_C(1) << i)) == 0u) {
				continue;
			}
			const auto requested = scratch_->module.batch.next_stage[i];
			if (!stage.selects_single_group(requested)) {
				forwarded &= ~(UINT64_C(1) << i);
			}
		}
		break;
	case provider::compiled_stage_kind::TX:
		std::terminate();
	}
	if (forwarded == KINETUM_FORWARD_MASK(count)) {
		staging->commit_active_prefix(destination, packets);
		telemetry_->record_stage_output(stage.telemetry_ordinal, bytes, count);
		return;
	}
	std::array<local_packet *, MAX_BURST> survivors;
	uint16_t n = 0;
	for (uint16_t i = 0; i < count; ++i) {
		if (forwarded & (UINT64_C(1) << i)) {
			survivors[n++] = packets[i];
		} else {
			bytes -= packets[i]->view.length;
			pool->drop(*input.storage, *packets[i], stage.telemetry_ordinal);
		}
	}
	if (n) {
		staging->commit_active_prefix(destination, std::span<local_packet *const>(survivors.data(), n));
		telemetry_->record_stage_output(stage.telemetry_ordinal, bytes, n);
	}
}

void packet_worker_kernel::implementation::process_work_batch_(packet_work_phase phase,
							       std::span<packet_record *const> records,
							       stage_runtime &stage, uint32_t reserved_domain) noexcept
{
	switch (phase) {
	case packet_work_phase::RX_DELIVER:
		if (process_io_prefix_<true>(records, stage, reserved_domain)) {
			return;
		}
		for (auto *record : records) {
			deliver_rx_(record, stage, reserved_domain);
		}
		return;
	case packet_work_phase::EXECUTE:
		if (stage.mechanism == packet_mechanism_kind::PARSE_IPV4 && stage.single_output_group &&
		    scratch_->pending_count == 0u && stage.reachable_storage_domains.contains(reserved_domain)) {
			dispatch_single_group_(
				records, stage, reserved_domain, [&](packet_record &record, uint16_t) noexcept {
					telemetry_->record_stage_input(stage.telemetry_ordinal, 1u,
								       record.storage.length);
					return execute_packet_mechanism(packet_mechanism_kind::PARSE_IPV4, &record) !=
					       packet_mechanism_outcome::REJECTED;
				});
			return;
		}
		if (stage.mechanism == packet_mechanism_kind::TX &&
		    process_io_prefix_<false>(records, stage, reserved_domain)) {
			return;
		}
		for (auto *record : records) {
			execute_stage_(record, stage, reserved_domain);
		}
		return;
	case packet_work_phase::STAGE_DELIVER:
		for (auto *record : records) {
			deliver_stage_(record, stage, reserved_domain);
		}
		return;
	case packet_work_phase::BOUNDARY_SEND:
		send_boundary_(records, stage, reserved_domain);
		return;
	case packet_work_phase::TX_DELIVER:
		for (auto *record : records) {
			deliver_tx_(record, stage, reserved_domain);
		}
		return;
	}
	std::terminate();
}

template <bool ingress>
bool packet_worker_kernel::implementation::process_io_prefix_(std::span<packet_record *const> records,
							      stage_runtime &stage, uint32_t domain) noexcept
{
	if (records.empty() || scratch_->pending_count != 0u || !stage.reachable_storage_domains.contains(domain)) {
		return false;
	}
	uint32_t destination = INVALID_RUNTIME_ORDINAL;
	tx_batch *batch = nullptr;
	uint16_t capacity = 0u;
	if constexpr (ingress) {
		if (stage.rx_stream_index >= rx_streams_.size()) {
			return false;
		}
		const auto &stream = rx_streams_[stage.rx_stream_index];
		if (stream.storage_domain_index != domain || stream.local_target == INVALID_RUNTIME_ORDINAL) {
			return false;
		}
		destination = stream.local_target;
	} else {
		if (stage.stage_bound_tx_stream_index >= tx_streams_.size()) {
			return false;
		}
		const auto &stream = tx_streams_[stage.stage_bound_tx_stream_index];
		if (!stream.owned || stream.stage_instance_index != stage.facts->stage_instance_index ||
		    !stream.accepted_storage_domains.contains(domain) ||
		    domain >= stream.transition_by_storage_domain.size() ||
		    stream.transition_by_storage_domain[domain] != INVALID_RUNTIME_ORDINAL) {
			return false;
		}
		batch = &tx_batches_[stream.facts->io_stream_index];
		capacity = std::min<uint16_t>(stream.operations->maximum_burst, MAX_BURST);
		if (!batch->owned || batch->stream != &stream || batch->count > capacity ||
		    records.size() > static_cast<std::size_t>(capacity - batch->count)) {
			return false;
		}
	}
	uint64_t bytes = 0u;
	for (auto *record : records) {
		if (!packet_record_has_current_cpu_shape(record) ||
		    record->metadata.module_next_stage != KINETUM_NEXT_STAGE_UNSET ||
		    (!ingress && record->metadata.egress_port != KINETUM_PORT_UNSET) ||
		    execute_packet_mechanism(ingress ? packet_mechanism_kind::RX : packet_mechanism_kind::TX, record) !=
			    (ingress ? packet_mechanism_outcome::FORWARDED_RX :
				       packet_mechanism_outcome::FORWARDED_TX)) {
			return false;
		}
		bytes += record->storage.length;
	}
	telemetry_->record_stage_input(stage.telemetry_ordinal, static_cast<uint16_t>(records.size()), bytes);
	if constexpr (ingress) {
		dispatch_target_prefix_(records, stage, destination, domain);
		return true;
	}
	const auto &model = batch->count == 0u ? records.front()->metadata : batch->metadata[0];
	const bool shared = (batch->count == 0u || (batch->common_metadata && batch->storage_domains[0] == domain)) &&
			    std::all_of(records.begin(), records.end(), [&](const auto *record) {
				    return tx_batch::equal_body(model, record->metadata);
			    });
	if (shared && batch->count == 0u) {
		batch->metadata[0] = model;
		batch->storage_domains[0] = static_cast<uint16_t>(domain);
		batch->common_metadata = true;
		batch->common_bytes = 0u;
	} else if (!shared) {
		batch->expand();
	}
	for (auto *record : records) {
		const auto index = batch->count++;
		batch->records[index] = record;
		batch->lengths[index] = record->storage.length;
		if (shared) {
			batch->metadata[index].timestamp_ns = record->metadata.timestamp_ns;
		} else {
			batch->metadata[index] = record->metadata;
			batch->storage_domains[index] = static_cast<uint16_t>(domain);
		}
	}
	if (shared) {
		batch->common_bytes += static_cast<uint32_t>(bytes);
	}
	if (batch->count == capacity) {
		flush_tx_(*batch);
	}
	return true;
}

void packet_worker_kernel::implementation::execute_stage_(packet_record *record, stage_runtime &stage,
							  uint32_t reserved_domain) noexcept
{
	if (stage.logical->kind == provider::compiled_stage_kind::MODULE) {
		std::terminate();
	}
	telemetry_->record_stage_input(stage.telemetry_ordinal, 1u, record->storage.length);
	if (!stage.reachable_storage_domains.contains(reserved_domain) ||
	    !packet_record_has_current_cpu_shape(record)) {
		telemetry_->record_stage_drop(stage.telemetry_ordinal);
		release_record_(record, reserved_domain);
		return;
	}
	switch (execute_packet_mechanism(stage.mechanism, record)) {
	case packet_mechanism_outcome::FORWARDED_RX:
	case packet_mechanism_outcome::FORWARDED:
	case packet_mechanism_outcome::FORWARDED_TX:
		break;
	case packet_mechanism_outcome::REJECTED:
		telemetry_->record_stage_drop(stage.telemetry_ordinal);
		release_record_(record, reserved_domain);
		return;
	}
	dispatch_stage_result_(record, stage, reserved_domain);
}

template <bool has_active_scheduler, bool has_async_scheduler>
void packet_worker_kernel::implementation::execute_module_batch_(std::span<packet_record *const> records,
								 stage_runtime &stage,
								 uint32_t reserved_domain) noexcept
{
	if (records.empty() || records.size() > MAX_BURST || stage.module_store == nullptr ||
	    stage.facts->stage_instance_index > std::numeric_limits<uint16_t>::max()) {
		std::terminate();
	}
	uint64_t bytes = 0u;
	uint16_t count = 0u;
	const bool reachable = stage.reachable_storage_domains.contains(reserved_domain);
	for (auto *record : records) {
		bytes += record->storage.length;
		if (!reachable || !packet_record_has_current_cpu_shape(record)) {
			telemetry_->record_stage_drop(stage.telemetry_ordinal);
			release_record_(record, reserved_domain);
		} else {
			scratch_->module_records[count++] = record;
		}
	}
	telemetry_->record_stage_input(stage.telemetry_ordinal, static_cast<uint16_t>(records.size()), bytes);
	if (count == 0u) {
		return;
	}
	const std::span<packet_record *const> occupied{scratch_->module_records.data(), count};
	/** @brief Invoke the passive ABI with this stage's exact epoch view. */
	const auto execute_passive = [&]() noexcept {
		return execute_module_batch_mechanism(*stage.module_store,
						      static_cast<uint16_t>(stage.facts->stage_instance_index),
						      stage.region_id, cached_turn_time_ns_, occupied,
						      scratch_->module);
	};
	active_ingest_result result;
	if constexpr (has_active_scheduler) {
		if (stage.logical->execution_mode == provider::compiled_stage_execution_mode::ACTIVE) {
			if (active_scheduler_ == nullptr) {
				std::terminate();
			}
			if constexpr (has_async_scheduler) {
				result = active_scheduler_->ingest_async(stage.facts->stage_instance_index, occupied,
									 stage.region_id, scratch_->module,
									 cached_turn_time_ns_);
			} else {
				result = active_scheduler_->ingest_synchronous(stage.facts->stage_instance_index,
									       occupied, stage.region_id,
									       scratch_->module, cached_turn_time_ns_);
			}
		} else {
			result.forwarded_mask = execute_passive();
		}
	} else {
		result.forwarded_mask = execute_passive();
	}
	if (stage.single_output_group && scratch_->pending_count == 0u && result.retained_mask == 0u &&
	    stage.logical->execution_mode == provider::compiled_stage_execution_mode::PASSIVE) {
		dispatch_single_group_(occupied, stage, reserved_domain, [&](packet_record &, uint16_t lane) noexcept {
			return (result.forwarded_mask & (UINT64_C(1) << lane)) != 0u;
		});
		return;
	}
	for (uint16_t lane = 0u; lane < count; ++lane) {
		auto *record = occupied[lane];
		const uint64_t bit = UINT64_C(1) << lane;
		if ((result.forwarded_mask & bit) != 0u) {
			dispatch_stage_result_(record, stage, reserved_domain);
		} else if ((result.retained_mask & bit) != 0u) {
			release_local_reservation_(reserved_domain);
		} else {
			telemetry_->record_stage_drop(stage.telemetry_ordinal);
			release_record_(record, reserved_domain);
		}
	}
}

void packet_worker_kernel::implementation::dispatch_stage_result_(packet_record *record, stage_runtime &stage,
								  uint32_t reserved_domain) noexcept
{
	if (stage.logical->kind == provider::compiled_stage_kind::TX) {
		flush_stage_outputs_();
		deliver_tx_(record, stage, reserved_domain);
		return;
	}
	if (record->metadata.module_next_stage != KINETUM_NEXT_STAGE_UNSET) {
		const uint16_t logical_target = record->metadata.module_next_stage;
		const auto ordinal = stage.explicit_group(logical_target);
		if (ordinal == INVALID_RUNTIME_ORDINAL) {
			telemetry_->record_stage_drop(stage.telemetry_ordinal);
			release_record_(record, reserved_domain);
			return;
		}
		dispatch_one_group_(record, stage, ordinal, reserved_domain);
		return;
	}

	switch (stage.facts->dispatch_mode) {
	case provider::compiled_stage_dispatch_mode::TERMINAL:
		telemetry_->record_stage_drop(stage.telemetry_ordinal);
		release_record_(record, reserved_domain);
		break;
	case provider::compiled_stage_dispatch_mode::UNCONDITIONAL_FANOUT:
		dispatch_fanout_(record, stage, reserved_domain);
		break;
	case provider::compiled_stage_dispatch_mode::PRIORITY_ROUTE:
		for (const auto &route : stage.priority_routes) {
			if (evaluate_condition(route.condition, &record->metadata)) {
				if (route.pull_target_ordinal != INVALID_RUNTIME_ORDINAL) {
					flush_stage_outputs_();
					dispatch_target_prefix_(std::span(&record, 1u), stage,
								route.pull_target_ordinal, reserved_domain);
				} else {
					dispatch_one_group_(record, stage, route.group_ordinal, reserved_domain);
				}
				return;
			}
		}
		telemetry_->record_stage_drop(stage.telemetry_ordinal);
		release_record_(record, reserved_domain);
		break;
	}
}

template <typename disposition>
void packet_worker_kernel::implementation::dispatch_single_group_(std::span<packet_record *const> records,
								  stage_runtime &stage, uint32_t domain,
								  disposition forward) noexcept
{
	const auto &group = stage.groups.front();
	uint16_t accepted = 0;
	for (std::size_t lane = 0; lane < records.size(); ++lane) {
		auto *record = records[lane];
		const bool forwarded = forward(*record, static_cast<uint16_t>(lane));
		const auto next = record->metadata.module_next_stage;
		if (forwarded && stage.selects_single_group(next)) {
			scratch_->pending_records[accepted++] = record;
		} else {
			telemetry_->record_stage_drop(stage.telemetry_ordinal);
			release_record_(record, domain);
		}
	}
	if (accepted == 0u) {
		return;
	}
	if (group.select_contexts == nullptr) {
		dispatch_target_prefix_({scratch_->pending_records.data(), accepted}, stage,
					group.direct_target_ordinal, domain);
		return;
	}
	scratch_->pending_stage = &stage;
	scratch_->pending_group = &group;
	scratch_->pending_domain = domain;
	scratch_->pending_count = accepted;
	flush_stage_outputs_();
}

void packet_worker_kernel::implementation::dispatch_one_group_(packet_record *record, stage_runtime &stage,
							       uint32_t group_ordinal,
							       uint32_t reserved_domain) noexcept
{
	if (group_ordinal >= stage.groups.size()) {
		std::terminate();
	}
	auto &group = stage.groups[group_ordinal];
	if (scratch_->pending_count != 0u && (scratch_->pending_stage != &stage || scratch_->pending_group != &group ||
					      scratch_->pending_domain != reserved_domain ||
					      scratch_->pending_records[0]->metadata.epoch != record->metadata.epoch)) {
		flush_stage_outputs_();
	}
	if (scratch_->pending_count == 0u) {
		scratch_->pending_stage = &stage;
		scratch_->pending_group = &group;
		scratch_->pending_domain = reserved_domain;
	}
	scratch_->pending_records[scratch_->pending_count++] = record;
	if (scratch_->pending_count == MAX_BURST) {
		flush_stage_outputs_();
	}
}

void packet_worker_kernel::implementation::flush_stage_outputs_() noexcept
{
	const uint16_t count = scratch_->pending_count;
	if (count == 0u) {
		return;
	}
	if (count > MAX_BURST || scratch_->pending_stage == nullptr || scratch_->pending_group == nullptr) {
		std::terminate();
	}
	auto &stage = *scratch_->pending_stage;
	const auto &group = *scratch_->pending_group;
	const uint32_t domain = scratch_->pending_domain;
	const uint64_t occupied = count == KINETUM_MAX_BURST ? UINT64_MAX : (UINT64_C(1) << count) - 1u;
	uint64_t selected = occupied;
	if (group.select_contexts != nullptr) {
		auto &batch = scratch_->selection;
		batch.count = count;
		for (uint16_t lane = 0u; lane < count; ++lane) {
			const auto &metadata = scratch_->pending_records[lane]->metadata;
			batch.src_ip[lane] = metadata.src_ipv4;
			batch.dst_ip[lane] = metadata.dst_ipv4;
			batch.src_port[lane] = metadata.src_port;
			batch.dst_port[lane] = metadata.dst_port;
			batch.proto[lane] = metadata.l4_proto;
			batch.input_port[lane] = metadata.ingress_port;
			batch.platform_flags[lane] = metadata.platform_flags;
			batch.flow_hash[lane] = metadata.flow_hash;
			scratch_->selected_contexts[lane] = INVALID_RUNTIME_ORDINAL;
		}
		kinetum_context_selection_targets targets{
			.context_count = group.context_count,
			.permitted_count = static_cast<uint32_t>(group.permitted_ordinals.size()),
			.permitted_ordinals = group.permitted_ordinals.data(),
			.permitted_bitmap = group.permitted_bitmap.data(),
			.receive_affinity = group.receive_affinity,
		};
		selected = invoke_with_receive_view(targets.receive_affinity, [&]() noexcept {
			return group.select_contexts(&batch, &targets, scratch_->selected_contexts.data());
		});
		if ((selected & ~occupied) != 0u || batch.count != count ||
		    std::any_of(std::begin(batch.padding), std::end(batch.padding),
				[](uint8_t value) { return value != 0u; }) ||
		    targets.context_count != group.context_count ||
		    targets.permitted_count != group.permitted_ordinals.size() ||
		    targets.permitted_ordinals != group.permitted_ordinals.data() ||
		    targets.permitted_bitmap != group.permitted_bitmap.data()) {
			std::terminate();
		}
		for (uint16_t lane = 0u; lane < count; ++lane) {
			const auto &metadata = scratch_->pending_records[lane]->metadata;
			const uint32_t context = scratch_->selected_contexts[lane];
			if (batch.src_ip[lane] != metadata.src_ipv4 || batch.dst_ip[lane] != metadata.dst_ipv4 ||
			    batch.src_port[lane] != metadata.src_port || batch.dst_port[lane] != metadata.dst_port ||
			    batch.proto[lane] != metadata.l4_proto || batch.input_port[lane] != metadata.ingress_port ||
			    batch.platform_flags[lane] != metadata.platform_flags ||
			    batch.flow_hash[lane] != metadata.flow_hash ||
			    ((selected & (UINT64_C(1) << lane)) != 0u &&
			     (context >= group.target_by_context_ordinal.size() ||
			      group.target_by_context_ordinal[context] == INVALID_RUNTIME_ORDINAL))) {
				std::terminate();
			}
		}
	}
	// All foreign output is admitted before any packet leaves this prefix.
	scratch_->pending_count = 0u;
	scratch_->pending_stage = nullptr;
	scratch_->pending_group = nullptr;
	scratch_->pending_domain = provider::INVALID_COMPILED_PROVIDER_INDEX;
	const std::span<packet_record *const> records{scratch_->pending_records.data(), count};
	if (group.select_contexts == nullptr) {
		dispatch_target_prefix_(records, stage, group.direct_target_ordinal, domain);
		return;
	}
	std::size_t first = 0u;
	while (first < count) {
		if ((selected & (UINT64_C(1) << first)) == 0u) {
			telemetry_->record_stage_drop(stage.telemetry_ordinal);
			release_record_(records[first], domain);
			++first;
			continue;
		}
		const uint32_t target = group.target_by_context_ordinal[scratch_->selected_contexts[first]];
		std::size_t end = first + 1u;
		while (end < count && (selected & (UINT64_C(1) << end)) != 0u &&
		       group.target_by_context_ordinal[scratch_->selected_contexts[end]] == target) {
			++end;
		}
		dispatch_target_prefix_(records.subspan(first, end - first), stage, target, domain);
		first = end;
	}
}

void packet_worker_kernel::implementation::dispatch_target_prefix_(std::span<packet_record *const> records,
								   stage_runtime &stage, uint32_t target_ordinal,
								   uint32_t reserved_domain) noexcept
{
	if (records.empty() || records.size() > MAX_BURST || target_ordinal >= stage.targets.size()) {
		std::terminate();
	}
	const auto &target = stage.targets[target_ordinal];
	if (reserved_domain >= target.transition_by_storage_domain.size()) {
		std::terminate();
	}
	uint64_t bytes = 0u;
	for (auto *record : records) {
		if (record == nullptr) {
			std::terminate();
		}
		bytes += record->storage.length;
		stamp_route_(*record, target);
	}
	telemetry_->record_stage_output(stage.telemetry_ordinal, bytes, static_cast<uint16_t>(records.size()));
	if (target.transition_by_storage_domain[reserved_domain] == provider::INVALID_COMPILED_PROVIDER_INDEX) {
		if (target.sender_ordinal != INVALID_RUNTIME_ORDINAL) {
			send_boundary_(records, stage, reserved_domain);
			return;
		}
		const auto index = target.stage_instance_index;
		if (index >= stages_.size() || !stages_[index].owned ||
		    index >= stage.target_by_stage_instance.size() ||
		    stage.target_by_stage_instance[index] != target_ordinal ||
		    !stages_[index].reachable_storage_domains.contains(reserved_domain) ||
		    reserved_domain >= stages_[index].execution_keys.size()) {
			std::terminate();
		}
		auto *staging = local_staging_(reserved_domain);
		if (staging == nullptr) {
			std::terminate();
		}
		for (auto *record : records) {
			promote_next_stage_(*record);
		}
		staging->commit_active_prefix(stages_[index].execution_keys[reserved_domain], records);
		return;
	}
	for (auto *record : records) {
		deliver_stage_(record, stage, reserved_domain);
	}
}

void packet_worker_kernel::implementation::dispatch_fanout_(packet_record *record, stage_runtime &stage,
							    uint32_t reserved_domain) noexcept
{
	const std::size_t target_count = stage.fanout_group_ordinals.size();
	if (target_count == 0 || target_count - 1u > fanout_clones_.size()) {
		std::terminate();
	}
	const auto *operations = record->storage.operations;
	for (std::size_t index = 1; index < target_count; ++index) {
		fanout_clones_[index - 1u] = nullptr;
		if (!reserve_local_slot_(local_staging_(reserved_domain), stage.admission_reserves[reserved_domain])) {
			telemetry_->record_fanout_overflow();
			continue;
		}
		auto *clone = operations != nullptr && operations->clone_writable != nullptr ?
				      operations->clone_writable(operations->state, record) :
				      nullptr;
		if (clone == nullptr) {
			release_local_reservation_(reserved_domain);
			telemetry_->record_fanout_overflow();
			continue;
		}
		if (clone == record || !validate_record_(clone, reserved_domain) ||
		    std::memcmp(&clone->metadata, &record->metadata, sizeof(packet_private)) != 0) {
			std::terminate();
		}
		epoch_ledger_->acquire(clone->metadata.epoch);
		fanout_clones_[index - 1u] = clone;
	}

	dispatch_one_group_(record, stage, stage.fanout_group_ordinals[0], reserved_domain);
	for (std::size_t index = 1; index < target_count; ++index) {
		auto *clone = fanout_clones_[index - 1u];
		if (clone != nullptr) {
			dispatch_one_group_(clone, stage, stage.fanout_group_ordinals[index], reserved_domain);
			fanout_clones_[index - 1u] = nullptr;
		}
	}
}

packet_worker_kernel::implementation::~implementation() noexcept
{
	if ((run_started_ && !run_finished_) || (run_finished_ && !outbound_closed_) || !local_work_empty_() ||
	    (epoch_ledger_ != nullptr && !epoch_ledger_->empty()) || module_telemetry_remaining_ != 0u ||
	    telemetry_cadence_returns_expected_ != 0u || module_telemetry_sweep_queued_ ||
	    telemetry_return_poll_requested_ || telemetry_ == nullptr || telemetry_->active_epoch() != 0u ||
	    (epoch_activation_ != nullptr && (module_telemetry_.empty() != (module_health_ == nullptr))) ||
	    std::any_of(module_telemetry_.begin(), module_telemetry_.end(),
			[](const auto *owner) { return owner == nullptr || owner->telemetry_active_epoch() != 0u; })) {
		std::terminate();
	}
	if (scratch_ != nullptr) {
		std::destroy_at(scratch_);
	}
	for (auto *owner : release_flush_schedule_) {
		if (owner->local) {
			std::destroy_at(owner->local);
		}
	}
}

void packet_worker_kernel::implementation::deliver_rx_(packet_record *record, stage_runtime &stage,
						       uint32_t reserved_domain) noexcept
{
	if (stage.rx_stream_index >= rx_streams_.size()) {
		std::terminate();
	}
	const auto &stream = rx_streams_[stage.rx_stream_index];
	if (stream.facts == nullptr || stream.stage_instance_index != stage.facts->stage_instance_index ||
	    stream.storage_domain_index != reserved_domain) {
		std::terminate();
	}
	if (stream.transition_index != provider::INVALID_COMPILED_PROVIDER_INDEX) {
		(void)queue_transition_(stream.transition_index, record, reserved_domain);
		return;
	}
	execute_stage_(record, stage, reserved_domain);
}

void packet_worker_kernel::implementation::deliver_stage_(packet_record *record, stage_runtime &stage,
							  uint32_t reserved_domain) noexcept
{
	const uint16_t destination_index = record->metadata.next_stage_instance;
	if (destination_index >= stage.target_by_stage_instance.size()) {
		std::terminate();
	}
	const uint32_t target_ordinal = stage.target_by_stage_instance[destination_index];
	if (target_ordinal == INVALID_RUNTIME_ORDINAL || target_ordinal >= stage.targets.size()) {
		std::terminate();
	}
	const auto &target = stage.targets[target_ordinal];
	if (reserved_domain >= target.transition_by_storage_domain.size()) {
		std::terminate();
	}
	const uint32_t transition_index = target.transition_by_storage_domain[reserved_domain];
	if (transition_index != provider::INVALID_COMPILED_PROVIDER_INDEX) {
		(void)queue_transition_(transition_index, record, reserved_domain);
		return;
	}
	if (target.sender_ordinal != INVALID_RUNTIME_ORDINAL) {
		send_boundary_(std::span(&record, 1u), stage, reserved_domain);
		return;
	}
	if (target.stage_instance_index >= stages_.size() || !stages_[target.stage_instance_index].owned ||
	    !stages_[target.stage_instance_index].reachable_storage_domains.contains(reserved_domain)) {
		std::terminate();
	}
	promote_next_stage_(*record);
	commit_local_reservation_(reserved_domain, stages_[target.stage_instance_index].execution_keys[reserved_domain],
				  record);
}

void packet_worker_kernel::implementation::send_boundary_(std::span<packet_record *const> records, stage_runtime &stage,
							  uint32_t reserved_domain) noexcept
{
	if (records.size() > MAX_BURST || boundary_sender_ == nullptr) {
		std::terminate();
	}
	auto *staging = local_staging_(reserved_domain);
	if (staging == nullptr || reserved_domain >= stage.boundary_send_keys.size()) {
		std::terminate();
	}
	std::size_t first = 0u;
	while (first < records.size()) {
		const auto *record = records[first];
		if (record == nullptr) {
			std::terminate();
		}
		const uint16_t destination = record->metadata.next_stage_instance;
		if (destination >= stage.target_by_stage_instance.size()) {
			std::terminate();
		}
		const uint32_t target_ordinal = stage.target_by_stage_instance[destination];
		if (target_ordinal == INVALID_RUNTIME_ORDINAL || target_ordinal >= stage.targets.size()) {
			std::terminate();
		}
		const uint32_t sender_ordinal = stage.targets[target_ordinal].sender_ordinal;
		if (sender_ordinal == INVALID_RUNTIME_ORDINAL) {
			std::terminate();
		}
		const uint64_t epoch = record->metadata.epoch;
		std::size_t end = first;
		while (end < records.size()) {
			const auto *candidate = records[end];
			if (candidate == nullptr || candidate->storage.domain_index != reserved_domain) {
				std::terminate();
			}
			if (candidate->metadata.next_stage_instance != destination ||
			    candidate->metadata.epoch != epoch) {
				break;
			}
			++end;
		}
		const auto prefix = records.subspan(first, end - first);
		sent_boundary_work_ = true;
		const std::size_t accepted = boundary_sender_->try_send(sender_ordinal, prefix);
		if (accepted > prefix.size()) {
			std::terminate();
		}
		// The accepted pointers may already be reclaimed. Only retained
		// reservations and the still-owned suffix are touched after publication.
		staging->release_active_reservation(accepted);
		for (std::size_t index = accepted; index < prefix.size(); ++index) {
			staging->commit_active(stage.boundary_send_keys[reserved_domain], prefix[index]);
		}
		first = end;
	}
}

void packet_worker_kernel::implementation::deliver_tx_(packet_record *record, stage_runtime &stage,
						       uint32_t reserved_domain) noexcept
{
	auto *stream = resolve_tx_stream_(*record, stage);
	if (stream == nullptr) {
		telemetry_->record_stage_drop(stage.telemetry_ordinal);
		release_record_(record, reserved_domain);
		return;
	}
	if (stream->stage_instance_index == stage.facts->stage_instance_index &&
	    reserved_domain < stream->transition_by_storage_domain.size()) {
		const uint32_t transition_index = stream->transition_by_storage_domain[reserved_domain];
		if (transition_index != provider::INVALID_COMPILED_PROVIDER_INDEX) {
			// An authored edge conversion executes even when TX also admits the
			// original domain. Admission never overrides explicit graph intent.
			(void)queue_transition_(transition_index, record, reserved_domain);
			return;
		}
	}
	if (stream->accepted_storage_domains.contains(reserved_domain)) {
		queue_tx_(*stream, record, reserved_domain);
		return;
	}
	telemetry_->record_stage_drop(stage.telemetry_ordinal);
	release_record_(record, reserved_domain);
}

packet_worker_kernel::implementation::tx_stream_runtime *
packet_worker_kernel::implementation::resolve_tx_stream_(const packet_record &record,
							 const stage_runtime &stage) noexcept
{
	uint32_t stream_index = provider::INVALID_COMPILED_PROVIDER_INDEX;
	if (record.metadata.egress_port == KINETUM_PORT_UNSET) {
		stream_index = stage.stage_bound_tx_stream_index;
	} else if (record.metadata.egress_port != KINETUM_PORT_DROP &&
		   record.metadata.egress_port < schedule_->tx_stream_index_by_logical_port.size()) {
		stream_index = schedule_->tx_stream_index_by_logical_port[record.metadata.egress_port];
	}
	if (stream_index >= tx_streams_.size() || !tx_streams_[stream_index].owned) {
		return nullptr;
	}
	return &tx_streams_[stream_index];
}

// =============================================================================
// Storage transitions, TX and terminal release
// =============================================================================

bool packet_worker_kernel::implementation::queue_transition_(uint32_t transition_index, packet_record *record,
							     uint32_t reserved_domain) noexcept
{
	if (transition_index >= transition_batches_.size()) {
		std::terminate();
	}
	auto &batch = transition_batches_[transition_index];
	if (!batch.owned || !batch.configured || batch.facts == nullptr || batch.operations == nullptr ||
	    reserved_domain != batch.facts->from_storage_domain_index || !validate_record_(record, reserved_domain)) {
		std::terminate();
	}
	if (batch.count == MAX_BURST) {
		flush_transition_(batch);
	}
	if (batch.count >= MAX_BURST) {
		std::terminate();
	}
	const uint32_t destination_domain = batch.facts->to_storage_domain_index;
	if (destination_domain != reserved_domain &&
	    !reserve_local_slot_(local_staging_(destination_domain), batch.admission_reserve)) {
		commit_local_reservation_(reserved_domain, batch.retry_key, record);
		return false;
	}
	const uint16_t index = batch.count;
	batch.sources[index] = record;
	batch.metadata[index] = record->metadata;
	++batch.count;
	if (batch.count == MAX_BURST) {
		flush_transition_(batch);
	}
	return true;
}

void packet_worker_kernel::implementation::flush_transition_(transition_batch &batch) noexcept
{
	if (batch.count == 0) {
		return;
	}
	if (!batch.owned || !batch.configured || batch.facts == nullptr || batch.operations == nullptr) {
		std::terminate();
	}
	const uint16_t attempted = batch.count;
	const uint32_t source_domain = batch.facts->from_storage_domain_index;
	const uint32_t destination_domain = batch.facts->to_storage_domain_index;
	// Transfer consumes the accepted source ownership. Validate returned
	// destinations against snapshots; only unaccepted sources retain their old identity.
	const uint16_t accepted = batch.operations->transfer_burst(batch.operations->state, batch.sources.data(),
								   batch.destinations.data(), attempted);
	if (accepted > attempted) {
		std::terminate();
	}
	for (uint16_t index = 0; index < accepted; ++index) {
		auto *destination = batch.destinations[index];
		if (!validate_record_(destination, destination_domain) ||
		    std::memcmp(&destination->metadata, &batch.metadata[index], sizeof(packet_private)) != 0) {
			std::terminate();
		}
		if ((batch.operations->mode == KINETUM_PROVIDER_TRANSITION_ZERO_COPY_SHARE &&
		     destination != batch.sources[index]) ||
		    (batch.operations->mode == KINETUM_PROVIDER_TRANSITION_BOUNDED_COPY &&
		     destination == batch.sources[index])) {
			std::terminate();
		}
	}
	for (uint16_t index = accepted; index < attempted; ++index) {
		if (batch.destinations[index] != nullptr || !validate_record_(batch.sources[index], source_domain) ||
		    std::memcmp(&batch.sources[index]->metadata, &batch.metadata[index], sizeof(packet_private)) != 0) {
			std::terminate();
		}
	}

	if (destination_domain != source_domain) {
		release_local_reservation_(source_domain, accepted);
		release_local_reservation_(destination_domain, attempted - accepted);
	}
	for (uint16_t index = 0; index < accepted; ++index) {
		auto *destination = batch.destinations[index];
		switch (batch.post_action) {
		case transition_post_action::RX_EXECUTE:
			commit_local_reservation_(destination_domain, batch.completed_key, destination);
			break;
		case transition_post_action::LOCAL_EXECUTE:
			promote_next_stage_(*destination);
			commit_local_reservation_(destination_domain, batch.completed_key, destination);
			break;
		case transition_post_action::BOUNDARY_SEND:
			commit_local_reservation_(destination_domain, batch.completed_key, destination);
			break;
		case transition_post_action::TX_SUBMIT: {
			if (batch.facts->to_endpoint.kind != provider::compiled_packet_path_endpoint_kind::IO_STREAM ||
			    batch.facts->to_endpoint.endpoint_index >= tx_streams_.size()) {
				std::terminate();
			}
			auto &stream = tx_streams_[batch.facts->to_endpoint.endpoint_index];
			if (!stream.owned) {
				std::terminate();
			}
			queue_tx_(stream, destination, destination_domain);
			break;
		}
		}
		batch.destinations[index] = nullptr;
	}
	for (uint16_t index = accepted; index < attempted; ++index) {
		commit_local_reservation_(source_domain, batch.retry_key, batch.sources[index]);
	}
	batch.count = 0;
}

void packet_worker_kernel::implementation::flush_transitions_() noexcept
{
	for (auto *batch : transition_flush_schedule_) {
		if (batch == nullptr) {
			std::terminate();
		}
		flush_transition_(*batch);
	}
}

void packet_worker_kernel::implementation::queue_tx_(tx_stream_runtime &stream, packet_record *record,
						     uint32_t reserved_domain) noexcept
{
	if (!stream.owned || stream.facts == nullptr || stream.operations == nullptr ||
	    !stream.accepted_storage_domains.contains(reserved_domain) || !validate_record_(record, reserved_domain) ||
	    stream.facts->io_stream_index >= tx_batches_.size()) {
		std::terminate();
	}
	auto &batch = tx_batches_[stream.facts->io_stream_index];
	if (!batch.owned || batch.stream != &stream) {
		std::terminate();
	}
	if (batch.count == stream.operations->maximum_burst || batch.count == MAX_BURST) {
		flush_tx_(batch);
	}
	if (batch.count >= stream.operations->maximum_burst || batch.count >= MAX_BURST) {
		std::terminate();
	}
	batch.expand();
	const uint16_t index = batch.count;
	batch.records[index] = record;
	batch.metadata[index] = record->metadata;
	batch.lengths[index] = record->storage.length;
	batch.storage_domains[index] = record->storage.domain_index;
	++batch.count;
	if (batch.count == stream.operations->maximum_burst || batch.count == MAX_BURST) {
		flush_tx_(batch);
	}
}

void packet_worker_kernel::implementation::flush_tx_(tx_batch &batch) noexcept
{
	if (batch.count == 0) {
		return;
	}
	if (!batch.owned || batch.stream == nullptr || batch.stream->operations == nullptr) {
		std::terminate();
	}
	const auto *operations = batch.stream->operations;
	if (batch.stream->stage_instance_index >= stages_.size() ||
	    !stages_[batch.stream->stage_instance_index].owned) {
		std::terminate();
	}
	const uint16_t attempted = batch.count;
	if (batch.local_prefix) {
		const auto &stage = stages_[batch.stream->stage_instance_index];
		const auto &input = packet_inputs_[stage.local_input];
		release_batches_[input.domain].local->transmit(input, {batch.local_prefix, attempted},
							       stage.telemetry_ordinal);
		batch.count = 0u;
		return;
	}
	const uint16_t accepted = operations->transmit_burst(operations->state, batch.records.data(), attempted);
	if (accepted > attempted) {
		std::terminate();
	}
	// A partial submission needs independent suffix receipts. Expand only the pre-call samples.
	if (accepted != attempted) {
		batch.expand();
	}
	for (uint16_t index = accepted; index < attempted; ++index) {
		if (!validate_record_(batch.records[index], batch.storage_domains[index]) ||
		    batch.records[index]->storage.length != batch.lengths[index] ||
		    std::memcmp(&batch.records[index]->metadata, &batch.metadata[index], sizeof(packet_private)) != 0) {
			std::terminate();
		}
	}
	// TX may already have reclaimed accepted records. All accepted accounting
	// below uses the pre-call snapshots, never those record pointers.
	uint64_t accepted_bytes = 0u;
	if (batch.common_metadata) {
		accepted_bytes = batch.common_bytes;
		epoch_ledger_->retire(batch.metadata[0].epoch, accepted);
		release_local_reservation_(batch.storage_domains[0], accepted);
		telemetry_->record_stage_output(stages_[batch.metadata[0].current_stage_instance].telemetry_ordinal,
						accepted_bytes, accepted);
	} else {
		for (uint16_t first = 0; first < accepted;) {
			const uint64_t epoch = batch.metadata[first].epoch;
			const uint32_t domain = batch.storage_domains[first];
			const uint16_t stage = batch.metadata[first].current_stage_instance;
			uint16_t end = first;
			uint64_t bytes = 0u;
			do {
				bytes += batch.lengths[end++];
			} while (end < accepted && batch.metadata[end].epoch == epoch &&
				 batch.storage_domains[end] == domain &&
				 batch.metadata[end].current_stage_instance == stage);
			const uint16_t count = static_cast<uint16_t>(end - first);
			epoch_ledger_->retire(epoch, count);
			release_local_reservation_(domain, count);
			telemetry_->record_stage_output(stages_[stage].telemetry_ordinal, bytes, count);
			accepted_bytes += bytes;
			first = end;
		}
	}
	for (uint16_t index = accepted; index < attempted; ++index) {
		const uint32_t stage_ordinal = stages_[batch.metadata[index].current_stage_instance].telemetry_ordinal;
		telemetry_->record_stage_drop(stage_ordinal);
		release_record_(batch.records[index], batch.storage_domains[index]);
	}
	telemetry_->record_stream(batch.stream->telemetry_ordinal, accepted, accepted_bytes,
				  static_cast<uint16_t>(attempted - accepted));
	batch.common_metadata = false;
	batch.count = 0;
}

void packet_worker_kernel::implementation::flush_tx_batches_() noexcept
{
	for (auto *stream : tx_flush_schedule_) {
		if (stream == nullptr || stream->facts == nullptr ||
		    stream->facts->io_stream_index >= tx_batches_.size()) {
			std::terminate();
		}
		flush_tx_(tx_batches_[stream->facts->io_stream_index]);
	}
}

void packet_worker_kernel::implementation::maybe_flush_tx_() noexcept
{
	for (auto *stream : tx_flush_schedule_) {
		if (stream == nullptr || stream->operations == nullptr) {
			std::terminate();
		}
		const uint8_t requested = stream->operations->maybe_flush(stream->operations->state);
		if (requested > UINT8_C(1)) {
			std::terminate();
		}
		if (requested != 0) {
			stream->operations->flush(stream->operations->state);
		}
	}
}

void packet_worker_kernel::implementation::final_flush_tx_() noexcept
{
	flush_tx_batches_();
	flush_releases_();
	for (auto *stream : tx_flush_schedule_) {
		if (stream == nullptr || stream->operations == nullptr) {
			std::terminate();
		}
		stream->operations->flush(stream->operations->state);
	}
}

void packet_worker_kernel::implementation::release_record_(packet_record *record, uint32_t reserved_domain) noexcept
{
	if (!validate_record_(record, reserved_domain) || reserved_domain >= release_batches_.size()) {
		std::terminate();
	}
	auto &batch = release_batches_[reserved_domain];
	if (batch.operations == nullptr || batch.operations != record->storage.operations) {
		std::terminate();
	}
	if (batch.count == MAX_BURST) {
		flush_release_(batch);
	}
	if (batch.count >= MAX_BURST) {
		std::terminate();
	}
	epoch_ledger_->retire(record->metadata.epoch);
	batch.records[batch.count++] = record;
	telemetry_->record_drop();
	if (batch.count == MAX_BURST) {
		flush_release_(batch);
	}
}

void packet_worker_kernel::implementation::flush_release_(release_batch &batch) noexcept
{
	if (batch.count == 0) {
		return;
	}
	if (batch.operations == nullptr) {
		std::terminate();
	}
	const uint32_t domain = batch.operations->domain_index;
	const uint16_t count = batch.count;
	for (uint16_t index = 0; index < count; ++index) {
		if (!validate_record_(batch.records[index], domain)) {
			std::terminate();
		}
	}
	batch.operations->release_burst(batch.operations->state, batch.records.data(), count);
	auto *staging = local_staging_(domain);
	if (staging == nullptr) {
		std::terminate();
	}
	staging->release_active_reservation(count);
	batch.count = 0;
}

void packet_worker_kernel::implementation::flush_releases_() noexcept
{
	for (auto *batch : release_flush_schedule_) {
		if (batch == nullptr) {
			std::terminate();
		}
		flush_release_(*batch);
		if (batch->local) {
			batch->local->flush_drops();
		}
	}
}

// =============================================================================
// Packet state, draining and coherent observations
// =============================================================================

void packet_worker_kernel::implementation::promote_next_stage_(packet_record &record) const noexcept
{
	if (record.metadata.next_stage == INVALID_STAGE_ID || record.metadata.next_stage_instance == INVALID_STAGE_ID) {
		std::terminate();
	}
	record.metadata.current_stage = record.metadata.next_stage;
	record.metadata.current_stage_instance = record.metadata.next_stage_instance;
	record.metadata.next_stage = INVALID_STAGE_ID;
	record.metadata.next_stage_instance = INVALID_STAGE_ID;
	record.metadata.module_next_stage = INVALID_STAGE_ID;
}

void packet_worker_kernel::implementation::stamp_route_(packet_record &record,
							const route_target &target) const noexcept
{
	if (target.stage_instance_index > std::numeric_limits<uint16_t>::max()) {
		std::terminate();
	}
	record.metadata.next_stage = target.logical_stage_index;
	record.metadata.next_stage_instance = static_cast<uint16_t>(target.stage_instance_index);
	record.metadata.module_next_stage = INVALID_STAGE_ID;
}

bool packet_worker_kernel::implementation::local_work_empty_() const noexcept
{
	if (scratch_ != nullptr && scratch_->pending_count != 0u) {
		return false;
	}
	if (module_health_ != nullptr && !module_health_->quiescent()) {
		return false;
	}
	if (active_scheduler_ != nullptr && !active_scheduler_->empty()) {
		return false;
	}
	for (const auto &entry : local_queue_schedule_) {
		if (entry.staging == nullptr) {
			std::terminate();
		}
		if (!entry.staging->empty()) {
			return false;
		}
	}
	if (boundary_sender_ != nullptr && !boundary_sender_->packet_ownership_empty()) {
		return false;
	}
	for (const auto *batch : transition_flush_schedule_) {
		if (batch == nullptr) {
			std::terminate();
		}
		if (batch->count != 0) {
			return false;
		}
	}
	for (const auto *stream : tx_flush_schedule_) {
		if (stream == nullptr || stream->facts == nullptr ||
		    stream->facts->io_stream_index >= tx_batches_.size()) {
			std::terminate();
		}
		if (tx_batches_[stream->facts->io_stream_index].count != 0) {
			return false;
		}
	}
	for (const auto *batch : release_flush_schedule_) {
		if (batch == nullptr) {
			std::terminate();
		}
		if (batch->count != 0 || (batch->local != nullptr && !batch->local->empty())) {
			return false;
		}
	}
	for (const auto *record : fanout_clones_) {
		if (record != nullptr) {
			return false;
		}
	}
	return true;
}

bool packet_worker_kernel::implementation::inbound_closed_and_empty_() const noexcept
{
	for (const auto *boundary : inbound_boundaries_) {
		if (boundary == nullptr || !boundary->sender_closed() || !boundary->empty()) {
			return false;
		}
	}
	return true;
}

void packet_worker_kernel::implementation::publish_boundary_transport_(bool force) noexcept
{
	if (KINETUM_UNLIKELY(boundary_sender_ == nullptr)) {
		std::terminate();
	}
	if (force || sent_boundary_work_) {
		boundary_sender_->publish_transport();
		sent_boundary_work_ = false;
	}
	if (!force && !received_boundary_work_) {
		return;
	}
	received_boundary_work_ = false;
	for (auto *boundary : inbound_boundaries_) {
		if (KINETUM_UNLIKELY(boundary == nullptr)) {
			std::terminate();
		}
		boundary->publish_receiver_transport();
	}
}

void packet_worker_kernel::implementation::service_telemetry_returns_() noexcept
{
	if (telemetry_ == nullptr) {
		std::terminate();
	}
	runtime_telemetry_bank_token token{};
	for (std::size_t count = 0u; count < MAX_BURST && telemetry_->take_returned(token); ++count) {
		if (token.reason == runtime_telemetry_publication_reason::CADENCE) {
			if (telemetry_cadence_returns_expected_ == 0u) {
				std::terminate();
			}
			--telemetry_cadence_returns_expected_;
		} else if (token.reason != runtime_telemetry_publication_reason::RECLAIMED) {
			std::terminate();
		}
		if (token.owner_kind == runtime_telemetry_bank_owner_kind::WORKER) {
			telemetry_->accept_returned(token);
			continue;
		}
		if (token.owner_kind != runtime_telemetry_bank_owner_kind::MODULE ||
		    token.owner_index >= module_telemetry_by_context_.size() ||
		    module_telemetry_by_context_[token.owner_index] == nullptr) {
			std::terminate();
		}
		module_telemetry_by_context_[token.owner_index]->accept_returned_telemetry(token);
	}
	telemetry_return_poll_requested_ = telemetry_->returned_tokens_pending();
}

void packet_worker_kernel::implementation::record_telemetry_return_need_(runtime_telemetry_return_need need) noexcept
{
	switch (need) {
	case runtime_telemetry_return_need::NONE:
		return;
	case runtime_telemetry_return_need::EXPECTED:
		if (telemetry_cadence_returns_expected_ == std::numeric_limits<std::size_t>::max()) {
			std::terminate();
		}
		++telemetry_cadence_returns_expected_;
		return;
	case runtime_telemetry_return_need::POLL_REQUIRED:
		telemetry_return_poll_requested_ = true;
		return;
	}
	std::terminate();
}

void packet_worker_kernel::implementation::record_protocol_fault_(epoch_protocol_fault_code code,
								  epoch_protocol_fault_disposition disposition,
								  uint32_t boundary_index, uint32_t context_index,
								  uint32_t stage_instance_index,
								  uint64_t observed_epoch, uint64_t expected_value,
								  uint64_t observed_value) noexcept
{
	if (telemetry_ == nullptr || protocol_faults_ == nullptr || !valid_epoch_protocol_fault_code(code)) {
		std::terminate();
	}
	telemetry_->record_protocol_fault(code);
	const bool transition_active = boundary_receiver_ != nullptr && boundary_receiver_->transition_active();
	(void)protocol_faults_->record(epoch_protocol_first_fault{
		.runtime_generation = providers_.runtime_generation(),
		.transition_generation = transition_active ? boundary_receiver_->transition_generation() : 0u,
		.from_epoch = transition_active ? boundary_receiver_->transition_from_epoch() : 0u,
		.to_epoch = transition_active ? boundary_receiver_->transition_to_epoch() : 0u,
		.observed_epoch = observed_epoch,
		.expected_value = expected_value,
		.observed_value = observed_value,
		.observed_monotonic_ns = common::cached_ns(),
		.worker_index = worker_index_,
		.boundary_index = boundary_index,
		.context_index = context_index,
		.stage_instance_index = stage_instance_index,
		.code = code,
		.disposition = disposition,
		.padding = {},
	});
}

void packet_worker_kernel::implementation::schedule_module_telemetry_sweep_() noexcept
{
	if (module_telemetry_.empty()) {
		return;
	}
	if (module_telemetry_remaining_ == 0u) {
		module_telemetry_remaining_ = module_telemetry_.size();
		return;
	}
	if (!module_telemetry_sweep_queued_) {
		module_telemetry_sweep_queued_ = true;
		return;
	}
	telemetry_->record_publication_skip();
}

void packet_worker_kernel::implementation::close_outbound_boundaries_() noexcept
{
	if (outbound_closed_ || boundary_sender_ == nullptr) {
		std::terminate();
	}
	bool complete = true;
	for (const auto &group : cuts_) {
		if (boundary_sender_->closed(group.outputs.front())) {
			continue;
		}
		const bool terminal = std::all_of(group.inputs.begin(), group.inputs.end(), [this](uint32_t i) {
			const auto *channel = inbound_boundaries_[i];
			return channel->sender_closed() && channel->empty();
		});
		if (terminal) {
			boundary_sender_->close_for_shutdown(group.outputs);
		} else {
			complete = false;
		}
	}
	outbound_closed_ = complete;
}

// =============================================================================
// ACTIVE origin, retention and recirculation
// =============================================================================

uint32_t packet_worker_kernel::implementation::emit_active_origins_(void *state, uint32_t stage_instance_index,
								    uint64_t epoch, uint64_t now_ns,
								    const kinetum_emit_batch_t *batch, uint32_t budget,
								    std::span<packet_origin_view> origin_scratch,
								    std::span<packet_record *> record_scratch) noexcept
{
	auto *owner = static_cast<implementation *>(state);
	if (owner == nullptr || owner->epoch_ledger_ == nullptr || stage_instance_index >= owner->stages_.size() ||
	    epoch != owner->epoch_ledger_->active_epoch() || epoch != owner->epoch_ledger_->source_epoch() ||
	    now_ns != owner->cached_turn_time_ns_ || origin_scratch.size() < MAX_BURST ||
	    record_scratch.size() < MAX_BURST) {
		std::terminate();
	}
	if (batch == nullptr || batch->count == 0u || batch->count > KINETUM_MAX_BURST || budget == 0u) {
		return 0u;
	}
	auto &stage = owner->stages_[stage_instance_index];
	if (!stage.owned || stage.facts == nullptr || stage.logical == nullptr ||
	    stage.logical->execution_mode != provider::compiled_stage_execution_mode::ACTIVE ||
	    !stage.facts->active_origin_storage_domain_index.has_value()) {
		std::terminate();
	}
	const uint32_t domain = *stage.facts->active_origin_storage_domain_index;
	auto *staging = owner->local_staging_(domain);
	if (staging == nullptr || domain >= owner->release_batches_.size()) {
		std::terminate();
	}
	const auto *operations = owner->release_batches_[domain].operations;
	if (!kinetum_provider_packet_storage_operations_are_valid(operations) || operations->domain_index != domain ||
	    operations->generation != owner->providers_.runtime_generation()) {
		std::terminate();
	}
	if (!validate_active_origin_batch(batch, operations->maximum_packet_length,
					  owner->topology_.logical_stages.size())) {
		return 0u;
	}
	const std::size_t requested =
		std::min<std::size_t>({static_cast<std::size_t>(batch->count), static_cast<std::size_t>(budget),
				       MAX_BURST, staging->active_available(stage.admission_reserves[domain])});
	if (requested == 0u) {
		return 0u;
	}
	if (!staging->reserve_active(requested)) {
		std::terminate();
	}
	for (std::size_t index = 0u; index < requested; ++index) {
		origin_scratch[index] = packet_origin_view{
			.data = static_cast<const uint8_t *>(batch->data[index]),
			.length = batch->len[index],
			.padding = 0u,
		};
	}
	const uint16_t accepted = operations->copy_origins_burst(
		operations->state, origin_scratch.data(), record_scratch.data(), static_cast<uint16_t>(requested));
	for (std::size_t index = 0u; index < requested; ++index) {
		origin_scratch[index] = {};
	}
	if (accepted > requested) {
		std::terminate();
	}
	if (!std::all_of(record_scratch.data() + accepted, record_scratch.data() + requested,
			 [](const auto *record) noexcept { return record == nullptr; })) {
		std::terminate();
	}
	staging->release_active_reservation(requested - accepted);
	if (accepted != 0u) {
		owner->epoch_ledger_->acquire(epoch, accepted);
	}
	for (uint16_t index = 0u; index < accepted; ++index) {
		auto *record = record_scratch[index];
		if (!owner->validate_record_(record, domain) || record->storage.length != batch->len[index]) {
			std::terminate();
		}
		initialize_packet_record(*record);
		auto &metadata = record->metadata;
		metadata.timestamp_ns = batch->ts_ns[index] == 0u ? now_ns : batch->ts_ns[index];
		metadata.epoch = epoch;
		metadata.user_meta = batch->user_meta[index];
		metadata.flow_hash = batch->flow_hash[index];
		metadata.platform_flags = batch->platform_flags[index];
		metadata.user_flags = batch->user_flags[index];
		metadata.ingress_port = batch->input_port[index];
		metadata.egress_port = batch->output_port[index];
		metadata.module_next_stage = batch->next_stage[index];
		metadata.user_meta_valid = batch->user_meta_valid[index] != 0u ? 1u : 0u;
		metadata.src_ipv4 = batch->src_ip[index];
		metadata.dst_ipv4 = batch->dst_ip[index];
		metadata.src_port = batch->src_port[index];
		metadata.dst_port = batch->dst_port[index];
		metadata.ip_offset = batch->l3_off[index];
		metadata.l4_offset = batch->l4_off[index];
		metadata.l4_proto = batch->proto[index];
		metadata.dscp = batch->dscp[index];
		metadata.current_stage = stage.logical->logical_stage_index;
		metadata.current_stage_instance = static_cast<uint16_t>(stage_instance_index);
		owner->dispatch_stage_result_(record, stage, domain);
		record_scratch[index] = nullptr;
	}
	return accepted;
}

bool packet_worker_kernel::implementation::publish_active_retained_(void *state, uint32_t stage_instance_index,
								    packet_record *record, uint16_t next_stage,
								    bool drop) noexcept
{
	auto *owner = static_cast<implementation *>(state);
	if (owner == nullptr || stage_instance_index >= owner->stages_.size() || record == nullptr) {
		std::terminate();
	}
	auto &stage = owner->stages_[stage_instance_index];
	const uint32_t domain = owner->record_storage_domain_(record);
	if (!stage.owned || stage.logical == nullptr || stage.facts == nullptr ||
	    stage.logical->execution_mode != provider::compiled_stage_execution_mode::ACTIVE ||
	    record->metadata.current_stage_instance != stage_instance_index ||
	    record->metadata.epoch != owner->epoch_ledger_->active_epoch() ||
	    domain == provider::INVALID_COMPILED_PROVIDER_INDEX ||
	    (!drop && next_stage != KINETUM_NEXT_STAGE_UNSET && next_stage >= owner->topology_.logical_stages.size())) {
		std::terminate();
	}
	if (drop) {
		// A retained record owns a credit but no staging slot. Its terminal
		// release must progress even when every input slot is occupied.
		if (!owner->validate_record_(record, domain)) {
			std::terminate();
		}
		const auto *operations = owner->release_batches_[domain].operations;
		owner->epoch_ledger_->retire(record->metadata.epoch);
		operations->release_burst(operations->state, &record, 1u);
		owner->telemetry_->record_stage_drop(stage.telemetry_ordinal);
		owner->telemetry_->record_drop();
		return true;
	}
	if (!reserve_local_slot_(owner->local_staging_(domain), stage.admission_reserves[domain])) {
		return false;
	}
	record->metadata.module_next_stage = next_stage;
	owner->dispatch_stage_result_(record, stage, domain);
	return true;
}

bool packet_worker_kernel::implementation::publish_active_recirculated_(void *state, uint32_t stage_instance_index,
									packet_record *record) noexcept
{
	auto *owner = static_cast<implementation *>(state);
	if (owner == nullptr || owner->epoch_ledger_ == nullptr || stage_instance_index >= owner->stages_.size() ||
	    record == nullptr) {
		std::terminate();
	}
	auto &stage = owner->stages_[stage_instance_index];
	const uint32_t domain = owner->record_storage_domain_(record);
	if (!stage.owned || stage.logical == nullptr || stage.facts == nullptr ||
	    stage.logical->execution_mode != provider::compiled_stage_execution_mode::ACTIVE ||
	    record->metadata.current_stage_instance != stage_instance_index ||
	    record->metadata.current_stage != stage.logical->logical_stage_index ||
	    record->metadata.epoch != owner->epoch_ledger_->active_epoch() ||
	    domain == provider::INVALID_COMPILED_PROVIDER_INDEX || !stage.reachable_storage_domains.contains(domain) ||
	    domain >= stage.execution_keys.size() || stage.execution_keys[domain] == INVALID_RUNTIME_ORDINAL) {
		std::terminate();
	}
	if (!reserve_local_slot_(owner->local_staging_(domain), stage.admission_reserves[domain])) {
		return false;
	}
	record->metadata.next_stage = INVALID_STAGE_ID;
	record->metadata.next_stage_instance = INVALID_STAGE_ID;
	record->metadata.module_next_stage = INVALID_STAGE_ID;
	owner->telemetry_->record_stage_output(stage.telemetry_ordinal, record->storage.length);
	owner->commit_local_reservation_(domain, stage.execution_keys[domain], record);
	return true;
}

// =============================================================================
// Worker commands, transition progress and the owner loop
// =============================================================================

KINETUM_ALWAYS_INLINE bool packet_worker_kernel::implementation::consume_runtime_command_() noexcept
{
	const auto *command = commands_->observe();
	if (KINETUM_LIKELY(command == observed_command_)) {
		return false;
	}
	return consume_changed_runtime_command_(command);
}

KINETUM_COLD KINETUM_NOINLINE bool packet_worker_kernel::implementation::consume_changed_runtime_command_(
	const worker_runtime_command_record *command) noexcept
{
	if (command == nullptr || !command->valid() || command->runtime_generation != providers_.runtime_generation()) {
		std::terminate();
	}
	switch (command->kind) {
	case worker_runtime_command_kind::RUN:
		// RUN is the immutable startup baseline and is never republished.
		std::terminate();
	case worker_runtime_command_kind::STOP:
		// Do not consume STOP into the pointer-equality fast state. Shutdown is
		// level-triggered: every later drain turn must continue suppressing RX
		// until all producers have closed and drained. Re-entering this cold branch is
		// shutdown-only and leaves fixed RUN execution unchanged.
		return true;
	case worker_runtime_command_kind::TRANSITION:
		break;
	}

	const bool activation_preflight = epoch_activation_->preflight_begin_transition(
		command->transition_generation, command->from_epoch, command->to_epoch);
	const bool sender_preflight = boundary_sender_->preflight_begin_transition(
		command->transition_generation, command->from_epoch, command->to_epoch);
	const bool receiver_preflight = boundary_receiver_->preflight_begin_transition(
		command->transition_generation, command->from_epoch, command->to_epoch);
	if (!activation_preflight || !sender_preflight || !receiver_preflight) {
		std::terminate();
	}

	epoch_ledger_->bind_future_epoch(command->to_epoch);
	if (!boundary_sender_->begin_transition(command->transition_generation, command->from_epoch,
						command->to_epoch) ||
	    !boundary_receiver_->begin_transition(command->transition_generation, command->from_epoch,
						  command->to_epoch) ||
	    (active_scheduler_ != nullptr &&
	     !active_scheduler_->begin_transition(command->transition_generation, command->from_epoch,
						  command->to_epoch))) {
		std::terminate();
	}
	epoch_ledger_->advance_source_epoch(command->to_epoch);
	// A prior generation may have returned one reclaimed target standby after
	// this worker's last cadence. Probe the exact return lane on the next rare
	// transition turn so rapid successive commits never depend on cadence time.
	telemetry_return_poll_requested_ = true;
	observed_command_ = command;
	return false;
}

void packet_worker_kernel::implementation::service_transition_after_packet_work_(uint64_t now_ns) noexcept
{
	if (boundary_sender_ == nullptr || boundary_receiver_ == nullptr || epoch_activation_ == nullptr ||
	    now_ns == 0u || !boundary_sender_->transition_active() || !boundary_receiver_->transition_active() ||
	    boundary_sender_->transition_generation() != boundary_receiver_->transition_generation() ||
	    boundary_sender_->transition_from_epoch() != boundary_receiver_->transition_from_epoch() ||
	    boundary_sender_->transition_to_epoch() != boundary_receiver_->transition_to_epoch()) {
		std::terminate();
	}

	boundary_receiver_->refresh_cut_progress();
	const bool receiver_activation_ready = boundary_receiver_->activation_ready();
	const bool active_scheduler_ready =
		active_scheduler_ == nullptr ||
		active_scheduler_->activation_ready(boundary_receiver_->transition_generation(),
						    boundary_receiver_->transition_from_epoch(),
						    boundary_receiver_->transition_to_epoch());
	// A later old arrival may still execute locally. The compiled walk proves
	// that it cannot reach a sealed output. Activation still waits for all inputs.
	if (epoch_ledger_->active_epoch() == boundary_sender_->transition_from_epoch() &&
	    !boundary_sender_->all_cuts_published()) {
		worker_boundary_sender::cut_batch batch;
		for (const auto &group : cuts_) {
			const bool ready = active_scheduler_ready && boundary_receiver_->cuts_drained(group.inputs);
			boundary_sender_->publish_cuts(group.outputs, ready, batch);
		}
	}
	if (receiver_activation_ready && active_scheduler_ready && boundary_sender_->all_cuts_published()) {
		const uint64_t generation = boundary_receiver_->transition_generation();
		const uint64_t from_epoch = boundary_receiver_->transition_from_epoch();
		const uint64_t to_epoch = boundary_receiver_->transition_to_epoch();
		const auto activated = epoch_activation_->activate(generation, from_epoch, to_epoch, now_ns);
		if (!activated.is_ok() || epoch_activation_->active_epoch() != to_epoch ||
		    epoch_activation_->last_transition_generation() != generation) {
			std::terminate();
		}
		boundary_receiver_->acknowledge_activation(generation, to_epoch);
		if (quiescence_reader_.publish_quiescent() == 0u) {
			std::terminate();
		}
	}
	(void)boundary_sender_->service_held_output(MAX_BURST);
	if (boundary_receiver_->all_acks_published() && boundary_sender_->all_gates_open() &&
	    boundary_sender_->packet_ownership_empty()) {
		const uint64_t generation = boundary_receiver_->transition_generation();
		boundary_receiver_->complete_receiver_transition(generation);
		boundary_sender_->complete_sender_transition(generation);
	}
}

template <bool has_active_scheduler, bool has_async_scheduler, typename poll_source_type>
void packet_worker_kernel::implementation::run_loop_(poll_source_type poll_source) noexcept
{
	static_assert(has_active_scheduler || !has_async_scheduler,
		      "tracked-async worker loops require the active scheduler");
	for (;;) {
		const bool stopping = consume_runtime_command_();
		if constexpr (has_active_scheduler) {
			if (active_scheduler_ == nullptr) {
				std::terminate();
			}
			if (stopping) {
				active_scheduler_->begin_shutdown();
			}
		}
		if (stopping || telemetry_cadence_returns_expected_ != 0u || telemetry_return_poll_requested_) {
			service_telemetry_returns_();
		}
		if (stopping) {
			module_telemetry_remaining_ = 0u;
			module_telemetry_sweep_queued_ = false;
		}
		uint64_t cached_time = 0u;
		if (KINETUM_LIKELY(module_telemetry_remaining_ == 0u)) {
			cached_time = refresh_turn_time_();
		} else {
			if (module_telemetry_.empty() || module_health_ == nullptr) {
				std::terminate();
			}
			if (module_telemetry_cursor_ >= module_telemetry_.size()) {
				module_telemetry_cursor_ = 0u;
			}
			const std::size_t context_ordinal = module_telemetry_cursor_++;
			auto *module_telemetry_owner = module_telemetry_[context_ordinal];
			if (module_telemetry_owner == nullptr) {
				std::terminate();
			}
			auto health_invocation = module_health_->begin(context_ordinal);
			cached_time = refresh_turn_time_();
			uint64_t publication_time = cached_time;
			if (health_invocation.has_value()) {
				health_invocation->invoke(cached_time);
				// This rare post-return sample measures health and may timestamp
				// only this context bank; cached_time remains the turn authority.
				publication_time = common::now_ns();
				health_invocation->complete(publication_time);
			}
			record_telemetry_return_need_(
				module_telemetry_owner->service_telemetry_cadence(publication_time));
			--module_telemetry_remaining_;
			if (module_telemetry_remaining_ == 0u && module_telemetry_sweep_queued_) {
				module_telemetry_remaining_ = module_telemetry_.size();
				module_telemetry_sweep_queued_ = false;
			}
		}
		// Service scheduled work before inputs. Flush staged operations before evaluating cuts.
		const auto service_queued_work = [&](bool draining) noexcept {
			if constexpr (has_async_scheduler) {
				active_scheduler_->service_turn_async(cached_time);
			} else if constexpr (has_active_scheduler) {
				active_scheduler_->service_turn_synchronous(cached_time);
			}
			input_scheduler_->service([&](const worker_input_endpoint &input,
						      uint16_t allowance) noexcept -> algo::service_result {
				switch (input.kind) {
				case worker_input_kind::RX_STREAM:
					if (stopping) {
						return {0u, algo::service_disposition::YIELDED};
					}
					return poll_source(input.ordinal, allowance, cached_time);
				case worker_input_kind::BOUNDARY:
					return drain_one_boundary_(*inbound_boundaries_[input.ordinal], draining,
								   allowance);
				}
				std::terminate();
			});
			process_local_queues_<has_active_scheduler, has_async_scheduler>();
			flush_transitions_();
			flush_tx_batches_();
			flush_releases_();
			maybe_flush_tx_();
		};
		const bool sender_transition_active = boundary_sender_->transition_active();
		const bool receiver_transition_active = boundary_receiver_->transition_active();
		// A bitwise combine keeps fixed execution on one predicted branch. Exact
		// sender/receiver agreement is checked only after entering the rare arm.
		const bool transition_active = sender_transition_active | receiver_transition_active;
		if (KINETUM_UNLIKELY(transition_active)) {
			if (sender_transition_active != receiver_transition_active) {
				std::terminate();
			}
			boundary_receiver_->service_control();
			boundary_sender_->service_acks();
			service_queued_work(true);
			service_transition_after_packet_work_(cached_time);
		} else {
			service_queued_work(stopping);
		}
		if (!stopping) {
			const auto telemetry_result = telemetry_->service_turn(cached_time);
			record_telemetry_return_need_(telemetry_result.return_need);
			if (telemetry_result.cadence_due) {
				schedule_module_telemetry_sweep_();
			}
		}
		epoch_ledger_->publish();
		publish_boundary_transport_(transition_active || stopping);

		if (stopping && local_work_empty_() && !boundary_sender_->transition_active()) {
			if (!outbound_closed_) {
				close_outbound_boundaries_();
			}
			if (!outbound_closed_ || !inbound_closed_and_empty_()) {
				continue;
			}
			if (!epoch_ledger_->empty()) {
				std::terminate();
			}
			service_telemetry_returns_();
			if (module_telemetry_.size() == std::numeric_limits<std::size_t>::max() ||
			    telemetry_cadence_returns_expected_ != 0u || telemetry_return_poll_requested_ ||
			    !telemetry_->preflight_completed_publications(module_telemetry_.size() + 1u) ||
			    !telemetry_->preflight_shutdown(epoch_ledger_->active_epoch()) ||
			    !std::all_of(module_telemetry_.begin(), module_telemetry_.end(), [this](const auto *owner) {
				    return owner != nullptr &&
					   owner->preflight_publish_shutdown_telemetry(epoch_ledger_->active_epoch());
			    })) {
				continue;
			}
			final_flush_tx_();
			if (!local_work_empty_()) {
				std::terminate();
			}
			for (auto *owner : module_telemetry_) {
				owner->publish_shutdown_telemetry(epoch_ledger_->active_epoch(), cached_time);
			}
			telemetry_->publish_shutdown(epoch_ledger_->active_epoch(), cached_time);
			run_finished_ = true;
			return;
		}
	}
}

void packet_worker_kernel::implementation::run() noexcept
{
	if (run_started_ || epoch_ledger_ == nullptr || epoch_ledger_->active_epoch() == 0u || commands_ == nullptr ||
	    observed_command_ == nullptr || boundary_sender_ == nullptr || boundary_receiver_ == nullptr ||
	    epoch_activation_ == nullptr || input_scheduler_ == nullptr ||
	    (module_telemetry_.empty() != (module_health_ == nullptr))) {
		std::terminate();
	}
	run_started_ = true;
	const bool has_active_scheduler = active_scheduler_ != nullptr;
	const bool has_async_scheduler = has_active_scheduler && active_scheduler_->has_async_work();
	switch (source_kernel_) {
	case source_kernel_kind::NO_SOURCES: {
		/** @brief Reject RX polling for a worker with no configured native source. */
		const auto poll_source = [](uint32_t, uint16_t, uint64_t) noexcept -> algo::service_result {
			std::terminate();
		};
		if (!has_active_scheduler) {
			run_loop_<false, false>(poll_source);
		} else if (has_async_scheduler) {
			run_loop_<true, true>(poll_source);
		} else {
			run_loop_<true, false>(poll_source);
		}
		return;
	}
	case source_kernel_kind::HOMOGENEOUS: {
		const receive_burst_function receive_burst = homogeneous_receive_burst_;
		if (receive_burst == nullptr) {
			std::terminate();
		}
		/** @brief Poll through the shared callback selected during construction. */
		const auto poll_source = [this, receive_burst](uint32_t ordinal, uint16_t allowance,
							       uint64_t cached_time) noexcept {
			return poll_one_rx_(*rx_inputs_[ordinal], receive_burst, allowance, cached_time);
		};
		if (!has_active_scheduler) {
			run_loop_<false, false>(poll_source);
		} else if (has_async_scheduler) {
			run_loop_<true, true>(poll_source);
		} else {
			run_loop_<true, false>(poll_source);
		}
		return;
	}
	case source_kernel_kind::HETEROGENEOUS: {
		/** @brief Poll the exact callback belonging to the selected RX stream. */
		const auto poll_source = [this](uint32_t ordinal, uint16_t allowance, uint64_t cached_time) noexcept {
			auto &stream = *rx_inputs_[ordinal];
			return poll_one_rx_(stream, stream.operations->receive_burst, allowance, cached_time);
		};
		if (!has_active_scheduler) {
			run_loop_<false, false>(poll_source);
		} else if (has_async_scheduler) {
			run_loop_<true, true>(poll_source);
		} else {
			run_loop_<true, false>(poll_source);
		}
		return;
	}
	}
	std::terminate();
}

// =============================================================================
// Public kernel interface
// =============================================================================

common::status_or<numa_owner<packet_worker_kernel>> packet_worker_kernel::create(
	uint32_t worker_index, const provider::compiled_provider_topology &topology,
	const provider::materialized_provider_runtime &providers, module::module_manager &modules,
	worker_runtime_command_publication &commands, const std::vector<boundary_epoch_channel *> &boundaries,
	numa_owner<worker_boundary_sender> boundary_sender, numa_owner<worker_boundary_receiver> boundary_receiver,
	worker_runtime_telemetry &telemetry, epoch_protocol_fault_latch &protocol_faults,
	std::span<lifecycle::lifecycle_context_owner *const> module_telemetry)
{
	try {
		implementation::construction construction(worker_index, topology, providers, modules, commands,
							  telemetry, protocol_faults, module_telemetry);
		const auto result =
			construction.initialize(boundaries, std::move(boundary_sender), std::move(boundary_receiver));
		if (!result.is_ok()) {
			return result;
		}
		return construction.materialize();
	} catch (const std::bad_alloc &) {
		return common::status::resource_exhausted("packet worker cold-table allocation failed");
	} catch (const std::length_error &) {
		return common::status(common::status_code::OUT_OF_RANGE,
				      "packet worker cold-table extent exceeds the host size domain");
	} catch (...) {
		return common::status::internal_error("packet worker cold construction failed unexpectedly");
	}
}

packet_worker_kernel::packet_worker_kernel(implementation *implementation) noexcept
	: implementation_(implementation)
{
	if (implementation_ == nullptr) {
		std::terminate();
	}
}

packet_worker_kernel::~packet_worker_kernel()
{
	std::destroy_at(implementation_);
}

void packet_worker_kernel::bind_bootstrap_epoch(uint64_t bootstrap_epoch, uint64_t now_ns) noexcept
{
	implementation_->bind_bootstrap_epoch(bootstrap_epoch, now_ns);
}

void packet_worker_kernel::run() noexcept
{
	implementation_->run();
}

std::span<const worker_packet_input_binding> packet_worker_kernel::packet_inputs() const noexcept
{
	return implementation_->packet_inputs();
}

uint32_t packet_worker_kernel::worker_index() const noexcept
{
	return implementation_->worker_index();
}

publication_read_result packet_worker_kernel::try_read_epoch_ownership(worker_epoch_ledger_snapshot &out) const noexcept
{
	return implementation_->try_read_epoch_ownership(out);
}

kinetum::algo::quiescence_reader &packet_worker_kernel::quiescence_reader_registration() noexcept
{
	return implementation_->quiescence_reader_registration();
}

worker_lifecycle_context &packet_worker_kernel::lifecycle_record() noexcept
{
	return implementation_->lifecycle_record();
}

epoch_transition_certificate_worker_source packet_worker_kernel::transition_certificate_source() const noexcept
{
	return implementation_->transition_certificate_source();
}

}  // namespace kinetum::dp
