// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file dpdk_io.hpp
 * @brief Exact DPDK packet-storage and ethdev I/O role owners.
 * @author Fleming Patel
 *
 * DPDK storage and I/O are independent component roles. A storage instance
 * owns one exact mbuf population and the provider-neutral storage operation
 * table. An I/O instance owns configured ethdev ports and immutable RX/TX
 * queue tables, borrowing exact storage domains through component dependency
 * handles. Neither role initializes EAL; both depend on one
 * dpdk_process_facility that outlives them.
 *
 * @par Performance
 * Native function tables below are cold construction/test seams only. Published
 * RX/TX and storage callbacks call DPDK burst/mempool primitives directly, so
 * no second indirect call, provider branch, allocation, lock, protobuf, or
 * string operation is added to the packet path.
 */

#include <cstdint>
#include <memory>

#include <rte_ethdev.h>
#include <rte_mempool.h>

#include "src/dp/backends/dpdk/dpdk_native_visibility.hpp"
#include "src/dp/backends/dpdk/dpdk_process_facility.hpp"
#include "src/provider/provider_component_abi.h"

namespace kinetum::provider::dpdk_component
{

/** @brief Cold mbuf-pool construction and retirement API. */
struct dpdk_mempool_api {
	void *state;  ///< Optional injected native state.
	rte_mempool *(*create)(void *state, const char *name, uint32_t count, uint32_t cache_size,
			       uint16_t private_size, uint16_t data_room_size,
			       int socket_id) noexcept;	 ///< Create one mbuf pool.
	uint32_t (*iterate)(void *state, rte_mempool *pool, rte_mempool_obj_cb_t *callback,
			    void *argument) noexcept;  ///< Inspect every native pool object.
	uint16_t (*private_size)(void *state,
				 const rte_mempool *pool) noexcept;		  ///< Read exact mbuf private bytes.
	uint32_t (*in_use_count)(void *state, const rte_mempool *pool) noexcept;  ///< Cold occupancy read.
	void (*free)(void *state, rte_mempool *pool) noexcept;			  ///< Retire one quiescent pool.
};

/** @return Complete mempool operation table backed by the native DPDK calls. */
[[nodiscard]] dpdk_mempool_api default_dpdk_mempool_api() noexcept;

/** @brief Cold ethdev configuration and retirement API. */
struct dpdk_ethdev_api {
	void *state;  ///< Optional injected native state.
	int (*device_info)(void *state, uint16_t port_id,
			   rte_eth_dev_info *info) noexcept;	       ///< Read immutable PMD capabilities.
	int (*device_socket)(void *state, uint16_t port_id) noexcept;  ///< Read exact/unknown device NUMA.
	int (*configure)(void *state, uint16_t port_id, uint16_t rx_queues, uint16_t tx_queues,
			 const rte_eth_conf *configuration) noexcept;	       ///< Configure port.
	int (*set_mtu)(void *state, uint16_t port_id, uint16_t mtu) noexcept;  ///< Apply exact MTU.
	int (*setup_rx_queue)(void *state, uint16_t port_id, uint16_t queue_id, uint16_t descriptors,
			      unsigned int socket_id, const rte_eth_rxconf *configuration,
			      rte_mempool *pool) noexcept;  ///< Construct one RX queue.
	int (*setup_tx_queue)(void *state, uint16_t port_id, uint16_t queue_id, uint16_t descriptors,
			      unsigned int socket_id,
			      const rte_eth_txconf *configuration) noexcept;  ///< Construct one TX queue.
	int (*start)(void *state, uint16_t port_id) noexcept;		      ///< Start one fully configured port.
	int (*stop)(void *state, uint16_t port_id) noexcept;		      ///< Stop one started port.
	int (*close)(void *state, uint16_t port_id) noexcept;		      ///< Close one stopped configured port.
	int (*mac_address)(void *state, uint16_t port_id,
			   rte_ether_addr *address) noexcept;  ///< Read exact device MAC.
	int (*update_reta)(void *state, uint16_t port_id, rte_eth_rss_reta_entry64 *entries,
			   uint16_t reta_size) noexcept;  ///< Program the complete exact RETA.
	int (*rss_hash_conf_get)(
		void *state, uint16_t port_id,
		rte_eth_rss_conf *configuration) noexcept;  ///< Read the complete native key and hash classes.
	/** Read a bounded native register dump for receive-query admission. */
	int (*read_registers)(void *state, uint16_t port_id, rte_dev_reg_info *info) noexcept;
	int (*reta_query)(void *state, uint16_t port_id, rte_eth_rss_reta_entry64 *entries,
			  uint16_t reta_size) noexcept;	 ///< Read every requested RETA entry.
	int (*statistics)(void *state, uint16_t port_id,
			  rte_eth_stats *statistics) noexcept;	///< Read one cold native port snapshot.
};

/** @return Complete ethdev operation table backed by the native DPDK calls. */
[[nodiscard]] dpdk_ethdev_api default_dpdk_ethdev_api() noexcept;

/**
 * @brief One exact DPDK mbuf-backed packet-storage domain.
 *
 * The owner validates the shared compiled budget, exact NUMA/data-room/
 * headroom/alignment facts, and the facility's matching memory-domain row.
 * Every native pool object is inspected before publication to prove private
 * packet-record placement and payload alignment. Destruction fails stop if
 * any record remains outside the pool.
 */
class dpdk_packet_storage final {
    public:
	/** @brief Disable copying because one object owns one native pool. */
	dpdk_packet_storage(const dpdk_packet_storage &) = delete;
	/** @brief Disable copy assignment because pool ownership is linear. */
	dpdk_packet_storage &operator=(const dpdk_packet_storage &) = delete;
	/** @brief Disable moves because the published operation table retains this address. */
	dpdk_packet_storage(dpdk_packet_storage &&) = delete;
	/** @brief Disable move assignment because operation state is address-stable. */
	dpdk_packet_storage &operator=(dpdk_packet_storage &&) = delete;

	/** @brief Retire one quiescent exact mbuf pool. */
	~dpdk_packet_storage() noexcept;

	/**
	 * @brief Construct one exact DPDK packet-storage dependency.
	 *
	 * @param request Canonical storage request with one exact DPDK facility.
	 * @param api Complete cold native pool API.
	 * @param[out] output Empty owner receiving the initialized storage domain.
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return OK only after every native pool object passes layout validation.
	 */
	[[nodiscard]] static kinetum_provider_status create(const kinetum_provider_factory_request &request,
							    const dpdk_mempool_api &api,
							    std::unique_ptr<dpdk_packet_storage> &output,
							    kinetum_provider_diagnostic *diagnostic) noexcept;

	/** @return Borrowed immutable storage table, valid for this owner's lifetime. */
	[[nodiscard]] const kinetum_packet_storage_domain_operations &operations() const noexcept;
	/** @return Verification and reclamation for synchronous native views from this exact pool. */
	[[nodiscard]] const kinetum_packet_native_storage_operations &native_operations() const noexcept
	{
		return native_operations_;
	}
	/** @return Native pool borrowed by dependent RX queues while this storage owner remains alive. */
	[[nodiscard]] rte_mempool *native_pool() const noexcept;
	/** @return Exact host NUMA node required for native queue memory. */
	[[nodiscard]] int32_t host_numa_node() const noexcept;

	/**
	 * @brief Resolve the process facility that owns this native pool's memory domain.
	 * @return Exact borrowed facility, retained by this storage owner's dependencies.
	 */
	[[nodiscard]] const dpdk_process_facility *facility() const noexcept;

    private:
	struct implementation;

	/**
	 * @brief Adopt one completely validated native pool owner.
	 * @param state Sole implementation owner transferred into this storage domain.
	 */
	explicit dpdk_packet_storage(std::unique_ptr<implementation> state) noexcept;

	/**
	 * @brief Acquire one all-or-none bounded native record burst.
	 * @param state Borrowed storage owner.
	 * @param records Destination for newly owned records.
	 * @param capacity Available output slots, capped to the platform burst bound.
	 * @return Complete attempted count, or zero on invalid input or allocation failure.
	 */
	static uint16_t acquire_burst_(void *state, kinetum_packet_record **records, uint16_t capacity) noexcept;
	/**
	 * @brief Deep-clone one exact writable DPDK record.
	 * @param state Borrowed storage owner.
	 * @param source Live record from this domain, borrowed without transfer.
	 * @return Newly owned payload and metadata copy, or nullptr on rejection or exhaustion.
	 */
	static kinetum_packet_record *clone_writable_(void *state, const kinetum_packet_record *source) noexcept;
	/**
	 * @brief Validate and copy a bounded active-origin prefix into native records.
	 * @param state Borrowed storage owner.
	 * @param origins Borrowed input payload views.
	 * @param records Destination for newly owned records.
	 * @param count Input and output extent, capped to the platform burst bound.
	 * @return Complete attempted count, or zero with no transferred records on failure.
	 */
	static uint16_t copy_origins_burst_(void *state, const kinetum_packet_origin_view *origins,
					    kinetum_packet_record **records, uint16_t count) noexcept;
	/**
	 * @brief Validate then retire one complete exact native record burst.
	 * @param state Borrowed storage owner; invalid state fails stop.
	 * @param records Distinct live records from this domain, transferred back to the pool.
	 * @param count Positive count within the platform burst bound; invalid or duplicate ownership fails stop.
	 */
	static void release_burst_(void *state, kinetum_packet_record *const *records, uint16_t count) noexcept;
	/** @param state Original storage owner. @param views Retained receipts. @param count Suffix length.
	 * @return One when every retained native buffer still has its admitted pool and byte range.
	 */
	static uint8_t verify_native_(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept;
	/** @param state Original storage owner. @param views Verified views to retire. @param count View count. */
	static void release_native_(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept;
	/**
	 * @brief Publish one cold approximate native-pool occupancy observation.
	 * @param state Borrowed storage owner.
	 * @param observation Destination for domain identity and occupancy classification.
	 * @param diagnostic Optional caller-owned diagnostic buffer, cleared on success.
	 * @return OK with approximate counts or READ_FAILED state; INVALID_ARGUMENT for malformed arguments.
	 */
	[[nodiscard]] static kinetum_provider_status
	observe_statistics_(void *state, kinetum_provider_storage_observation *observation,
			    kinetum_provider_diagnostic *diagnostic) noexcept;

	std::unique_ptr<implementation> state_;	 ///< Exact native storage ownership.
	/** @brief Validate the original contiguous ranges and borrow their CPU addresses for one occupied prefix.
	 * @param state The bound DPDK storage domain.
	 * @param views Live buffer and original-range witnesses.
	 * @param[out] bytes Writable CPU address for each occupied range.
	 * @param count Number of owned views to map.
	 * @return One only when the entire prefix is valid.
	 */
	static uint8_t map_writable_(void *state, const kinetum_packet_native_view *views, uint16_t count,
				     uint8_t **bytes) noexcept;
	kinetum_packet_native_storage_operations native_operations_{};	///< Original native storage authority.
	kinetum_packet_storage_domain_operations operations_{};		///< Published cache-line-aligned storage table.
};

/**
 * @brief One exact DPDK ethdev I/O-driver instance.
 *
 * Construction preflights every device, queue, descriptor, MTU, resolved MAC,
 * NUMA relation, RSS field/key, and RETA entry before the first port is
 * configured. Configured ownership is claimed immediately and unwound in
 * reverse order, but every port remains stopped. The cold lifecycle edge
 * starts each port, programs its exact RETA, and verifies RSS readback before
 * packet readiness. The owner never adjusts descriptor counts, enables
 * promiscuous mode, infers queue zero, or accepts a PMD default RSS mapping.
 */
class dpdk_io_driver final {
    public:
	/** @brief Disable copying because configured port/queue ownership is linear. */
	dpdk_io_driver(const dpdk_io_driver &) = delete;
	/** @brief Disable copy assignment because native ownership is linear. */
	dpdk_io_driver &operator=(const dpdk_io_driver &) = delete;
	/** @brief Disable moves because published queue state retains stable addresses. */
	dpdk_io_driver(dpdk_io_driver &&) = delete;
	/** @brief Disable move assignment because published queue tables are immutable. */
	dpdk_io_driver &operator=(dpdk_io_driver &&) = delete;

	/** @brief Close every already-stopped configured port before dependencies retire. */
	~dpdk_io_driver() noexcept;

	/**
	 * @brief Construct one exact DPDK I/O-driver instance.
	 *
	 * @param request Canonical driver request with facility then storage dependencies.
	 * @param api Complete cold native ethdev API.
	 * @param[out] output Empty owner receiving the configured driver.
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return OK only after every exact queue is configured and the complete
	 *         driver remains cold.
	 */
	[[nodiscard]] static kinetum_provider_status create(const kinetum_provider_factory_request &request,
							    const dpdk_ethdev_api &api,
							    std::unique_ptr<dpdk_io_driver> &output,
							    kinetum_provider_diagnostic *diagnostic) noexcept;

	/** @return Borrowed immutable RX/TX operation tables, valid for this driver's lifetime. */
	[[nodiscard]] const kinetum_provider_io_driver_operations &operations() const noexcept;

    private:
	struct implementation;

	/**
	 * @brief Adopt one preallocated I/O owner before its first port configuration.
	 * @param state Sole implementation owner transferred into this driver.
	 */
	explicit dpdk_io_driver(std::unique_ptr<implementation> state) noexcept;

	/**
	 * @brief Start and verify every configured port before publishing the live driver.
	 *
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return OK after complete activation, or failure after checked rollback from cold state.
	 *         An uncertain native start or rollback terminates without returning.
	 */
	[[nodiscard]] kinetum_provider_status activate_packet_io_(kinetum_provider_diagnostic *diagnostic) noexcept;
	/**
	 * @brief Stop every live port in reverse order.
	 *
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return OK only after the complete driver is cold.
	 */
	[[nodiscard]] kinetum_provider_status deactivate_packet_io_(kinetum_provider_diagnostic *diagnostic) noexcept;
	/**
	 * @brief Resolve an immutable transport projection before first activation.
	 * @param state Cold driver instance.
	 * @param port_index Compiled logical input port.
	 * @param[out] result Borrowed mapping written only on success.
	 * @return One on success, zero for an unsupported or unavailable query.
	 */
	static uint8_t bind_receive_query_(void *state, uint32_t port_index,
					   kinetum_provider_receive_query *result) noexcept;
	/**
	 * @brief Exact C-ABI adapter for whole-driver activation.
	 *
	 * @param state Exact DPDK I/O-driver instance.
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return Exact valid provider status from whole-driver activation.
	 */
	[[nodiscard]] static kinetum_provider_status
	activate_packet_io_callback_(void *state, kinetum_provider_diagnostic *diagnostic) noexcept;
	/**
	 * @brief Exact C-ABI adapter for whole-driver deactivation.
	 *
	 * @param state Exact DPDK I/O-driver instance.
	 * @param diagnostic Optional caller-owned bounded diagnostic.
	 * @return Exact valid provider status from whole-driver deactivation.
	 */
	[[nodiscard]] static kinetum_provider_status
	deactivate_packet_io_callback_(void *state, kinetum_provider_diagnostic *diagnostic) noexcept;
	/**
	 * @brief Fill one complete caller-owned cold driver observation batch.
	 * @param state Borrowed I/O-driver owner.
	 * @param observations Caller-owned port rows with fixed identities and storage.
	 * @param diagnostic Optional caller-owned bounded failure diagnostic.
	 * @return OK after classifying every requested row, or an explicit argument or identity error.
	 */
	[[nodiscard]] static kinetum_provider_status
	observe_statistics_callback_(void *state, kinetum_provider_io_observation_batch *observations,
				     kinetum_provider_diagnostic *diagnostic) noexcept;

	/**
	 * @brief Poll one exact native RX queue and publish valid record pointers.
	 * @param state Exact pre-resolved native queue state.
	 * @param[out] records Caller-owned array receiving the compact transferred prefix.
	 * @param capacity Maximum native input population to consume.
	 * @return Transferred record count and native inputs discarded before admission.
	 */
	static kinetum_packet_rx_burst_result receive_burst_(void *state, kinetum_packet_record **records,
							     uint16_t capacity) noexcept;
	/** @param state Bound RX queue. @param[out] views Zeroed output slots. @param capacity Reserved input capacity.
	 * @return Compact ownership transfers and provider-retired rejections.
	 */
	static kinetum_packet_rx_burst_result receive_native_(void *state, kinetum_packet_native_view *views,
							      uint16_t capacity) noexcept;
	/** @param state Bound TX queue. @param views Borrowed submitted receipts. @param count Offered population.
	 * @return Exact accepted native prefix from one submission.
	 */
	static uint16_t transmit_native_(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept;
	/**
	 * @brief Transfer exactly the accepted prefix to one native TX queue.
	 * @param state Borrowed materialized TX queue.
	 * @param records Candidate records; only the returned prefix transfers to DPDK.
	 * @param count Candidate extent within the platform burst bound; an oversized batch fails stop.
	 * @return Native accepted count within the valid prefix; the caller retains every suffix record.
	 */
	static uint16_t transmit_burst_(void *state, kinetum_packet_record *const *records, uint16_t count) noexcept;
	/**
	 * @brief Require queue state; direct ethdev bursts retain no software TX buffer to flush.
	 * @param state Non-null materialized TX queue; null fails stop.
	 */
	static void flush_(void *state) noexcept;
	/**
	 * @param state Non-null materialized TX queue; null fails stop.
	 * @return Zero because direct ethdev bursts require no timed flush.
	 */
	static uint8_t maybe_flush_(void *state) noexcept;

	std::unique_ptr<implementation> state_;		      ///< Exact ethdev and queue ownership.
	kinetum_provider_io_driver_operations operations_{};  ///< Published I/O role table.
};

}  // namespace kinetum::provider::dpdk_component
