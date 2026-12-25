// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file dpdk_io.cpp
 * @brief Exact DPDK packet-storage and ethdev I/O role implementation.
 * @author Fleming Patel
 */

#include "src/dp/backends/dpdk/dpdk_io.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <new>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <rte_dev_info.h>
#include <rte_mbuf.h>
#include <rte_mempool.h>

#include "src/common/runtime_sizing.hpp"
#include "src/dp/backends/dpdk/dpdk_packet_record.hpp"
#include "src/provider/components/component_support.hpp"

namespace kinetum::provider::dpdk_component
{
namespace
{

using component_support::fail;

/** Exact contract used to resolve the native EAL lifetime dependency. */
constexpr char DPDK_FACILITY_TYPE_URL[] = "type.googleapis.com/kinetum.facility.dpdk.v1.DpdkFacilityConfig";
/** Exact contract admitted by the ethdev driver factory. */
constexpr char DPDK_DRIVER_TYPE_URL[] = "type.googleapis.com/kinetum.io.dpdk.v1.DpdkDriverConfig";
/** Exact contract used to resolve mbuf storage dependencies. */
constexpr char DPDK_STORAGE_TYPE_URL[] = "type.googleapis.com/kinetum.storage.dpdk.v1.DpdkStorageConfig";
/** Canonical IPv4 tuple field required by the admitted RSS contract. */
constexpr char RSS_FIELD_IPV4[] = "ipv4";
/** Canonical UDP tuple field required by the admitted RSS contract. */
constexpr char RSS_FIELD_UDP[] = "udp";
/** Include TCP ports in the IPv4 transport hash. */
constexpr char RSS_FIELD_TCP[] = "tcp";
/** Maximum prefix supported by fixed packet-path native-pointer arrays. */
constexpr uint16_t MAX_BURST = static_cast<uint16_t>(common::runtime_sizing::PACKET_MAX_BURST_SIZE);
/** Request granularity accepted across ethdev vector receive implementations. */
constexpr uint16_t RX_REQUEST_MULTIPLE = 8;
/** One worker request gives the driver one opportunity to replenish RX descriptors. */
constexpr uint16_t MAX_RX_BURST = 32;
static_assert(MAX_RX_BURST > 0u && MAX_RX_BURST <= MAX_BURST && MAX_RX_BURST % RX_REQUEST_MULTIPLE == 0u);

/** Byte-access and writable-clone capabilities proved for each materialized mbuf pool. */
constexpr uint32_t DPDK_STORAGE_CAPABILITIES =
	KINETUM_PACKET_STORAGE_CPU_CONTIGUOUS_READ | KINETUM_PACKET_STORAGE_CPU_CONTIGUOUS_WRITE |
	KINETUM_PACKET_STORAGE_NIC_RX_DMA | KINETUM_PACKET_STORAGE_NIC_TX_DMA | KINETUM_PACKET_STORAGE_WRITABLE_CLONE;
/** Agents whose access is admitted for DPDK-owned packet storage. */
constexpr uint8_t DPDK_STORAGE_ACCESS_AGENTS = KINETUM_PROVIDER_ACCESS_AGENT_CPU |
					       KINETUM_PROVIDER_ACCESS_AGENT_NIC_DMA;

/**
 * @brief Report a cold native-port failure with its exact ethdev identity.
 * @param code Provider status selected by the owning operation.
 * @param diagnostic Optional caller-owned bounded output.
 * @param port Exact native port involved in the failed operation.
 * @param reason Static operation and failure description.
 * @return The supplied status after composing the bounded diagnostic.
 */
[[nodiscard]] kinetum_provider_status fail_port(kinetum_provider_status code, kinetum_provider_diagnostic *diagnostic,
						uint16_t port, const char *reason) noexcept
{
	std::array<char, 256> message{};
	const int written = std::snprintf(message.data(), message.size(), "DPDK port %u: %s",
					  static_cast<unsigned int>(port), reason);
	if (written <= 0 || static_cast<std::size_t>(written) >= message.size()) {
		std::terminate();
	}
	return fail(code, diagnostic, message.data());
}

/**
 * @brief Terminate after an uncertain native start without retiring any native owner.
 * @param logging Instance-bound cold diagnostic capability retained at construction.
 * @param port Native port whose start failed.
 * @param result Exact nonzero native return value.
 */
[[noreturn]] void fail_stop_native_start(const kinetum_provider_cold_log &logging, uint16_t port, int result) noexcept
{
	std::array<char, 256> message{};
	const int written =
		std::snprintf(message.data(), message.size(),
			      "DPDK port %u: ethdev start failed (result=%d); native state is uncertain; terminating",
			      static_cast<unsigned int>(port), result);
	if (written <= 0 || static_cast<std::size_t>(written) >= message.size()) {
		std::fputs("DPDK native start failed; diagnostic construction failed; terminating\n", stderr);
		std::terminate();
	}
	std::fprintf(stderr, "%s\n", message.data());
	logging.write(logging.context, KINETUM_PROVIDER_LOG_CRITICAL,
		      component_support::static_text_view("dpdk.port.start_failed"),
		      component_support::static_text_view("fail_stop_native_start"),
		      {message.data(), static_cast<uint32_t>(written), 0});
	std::terminate();
}

/**
 * @brief Return true only for a complete cold mempool API.
 * @param api Borrowed candidate operation table.
 * @return true only when every required pool operation is present.
 */
[[nodiscard]] bool mempool_api_is_complete(const dpdk_mempool_api &api) noexcept
{
	return api.create != nullptr && api.iterate != nullptr && api.private_size != nullptr &&
	       api.in_use_count != nullptr && api.free != nullptr;
}

/**
 * @brief Return true only for a complete cold ethdev API.
 * @param api Borrowed candidate operation table.
 * @return true only when every required configuration, readback, and retirement operation is present.
 */
[[nodiscard]] bool ethdev_api_is_complete(const dpdk_ethdev_api &api) noexcept
{
	return api.device_info != nullptr && api.device_socket != nullptr && api.configure != nullptr &&
	       api.set_mtu != nullptr && api.setup_rx_queue != nullptr && api.setup_tx_queue != nullptr &&
	       api.start != nullptr && api.stop != nullptr && api.close != nullptr && api.mac_address != nullptr &&
	       api.update_reta != nullptr && api.rss_hash_conf_get != nullptr && api.reta_query != nullptr &&
	       api.statistics != nullptr;
}

/**
 * @brief Production wrapper creating one exact mbuf pool.
 * @param state Opaque API context; unused by this native wrapper.
 * @param name NUL-terminated pool identity.
 * @param count Requested mbuf population.
 * @param cache_size Per-lcore object cache size.
 * @param private_size Private bytes reserved for the platform record.
 * @param data_room_size Mbuf data-room bytes including headroom.
 * @param socket_id Required NUMA socket for the pool backing.
 * @return Sole native pool owner, or nullptr when DPDK cannot create it.
 */
rte_mempool *native_mempool_create(void *state, const char *name, uint32_t count, uint32_t cache_size,
				   uint16_t private_size, uint16_t data_room_size, int socket_id) noexcept
{
	(void)state;
	static_assert(sizeof(unsigned int) == sizeof(uint32_t));
	return rte_pktmbuf_pool_create(name, static_cast<unsigned int>(count), static_cast<unsigned int>(cache_size),
				       private_size, data_room_size, socket_id);
}

/**
 * @brief Production wrapper inspecting every object in one mempool.
 * @param state Opaque API context; unused by this native wrapper.
 * @param pool Borrowed materialized pool.
 * @param callback Callback invoked for each native object.
 * @param argument Callback state borrowed for the iteration.
 * @return Number of objects visited by the native iterator.
 */
uint32_t native_mempool_iterate(void *state, rte_mempool *pool, rte_mempool_obj_cb_t *callback, void *argument) noexcept
{
	(void)state;
	return rte_mempool_obj_iter(pool, callback, argument);
}

/**
 * @brief Production wrapper returning exact mbuf private bytes.
 * @param state Opaque API context; unused by this native wrapper.
 * @param pool Borrowed materialized mbuf pool.
 * @return Native private-area size in bytes.
 */
uint16_t native_mempool_private_size(void *state, const rte_mempool *pool) noexcept
{
	(void)state;
	// DPDK derives this immutable value through an accessor that accepts a
	// mutable pool pointer. Cast only at the native boundary; no state changes.
	return rte_pktmbuf_priv_size(const_cast<rte_mempool *>(pool));
}

/**
 * @brief Production wrapper returning cold pool occupancy.
 * @param state Opaque API context; unused by this native wrapper.
 * @param pool Borrowed materialized mbuf pool.
 * @return Approximate native count of objects held outside the pool.
 */
uint32_t native_mempool_in_use_count(void *state, const rte_mempool *pool) noexcept
{
	(void)state;
	return rte_mempool_in_use_count(pool);
}

/**
 * @brief Production wrapper retiring one exact mbuf pool.
 * @param state Opaque API context; unused by this native wrapper.
 * @param pool Sole quiescent pool transferred for destruction.
 */
void native_mempool_free(void *state, rte_mempool *pool) noexcept
{
	(void)state;
	rte_mempool_free(pool);
}

/**
 * @brief Production wrapper reading immutable PMD device information.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param info Caller-owned destination for native device capabilities.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_device_info(void *state, uint16_t port_id, rte_eth_dev_info *info) noexcept
{
	(void)state;
	return rte_eth_dev_info_get(port_id, info);
}

/**
 * @brief Production wrapper reading one ethdev socket identity.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @return Native NUMA socket identity or its error/unknown sentinel.
 */
int native_device_socket(void *state, uint16_t port_id) noexcept
{
	(void)state;
	return rte_eth_dev_socket_id(port_id);
}

/**
 * @brief Production wrapper configuring one exact ethdev.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param rx_queues Number of RX queues to configure.
 * @param tx_queues Number of TX queues to configure.
 * @param configuration Borrowed native port configuration.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_configure(void *state, uint16_t port_id, uint16_t rx_queues, uint16_t tx_queues,
		     const rte_eth_conf *configuration) noexcept
{
	(void)state;
	return rte_eth_dev_configure(port_id, rx_queues, tx_queues, configuration);
}

/**
 * @brief Production wrapper applying one exact MTU.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param mtu Requested MTU in bytes.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_set_mtu(void *state, uint16_t port_id, uint16_t mtu) noexcept
{
	(void)state;
	return rte_eth_dev_set_mtu(port_id, mtu);
}

/**
 * @brief Production wrapper constructing one RX queue.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param queue_id Dense RX queue identity.
 * @param descriptors Requested descriptor population.
 * @param socket_id Required NUMA socket for queue memory.
 * @param configuration Borrowed native RX configuration.
 * @param pool Borrowed packet pool retained throughout queue ownership.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_setup_rx_queue(void *state, uint16_t port_id, uint16_t queue_id, uint16_t descriptors,
			  unsigned int socket_id, const rte_eth_rxconf *configuration, rte_mempool *pool) noexcept
{
	(void)state;
	return rte_eth_rx_queue_setup(port_id, queue_id, descriptors, socket_id, configuration, pool);
}

/**
 * @brief Production wrapper constructing one TX queue.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param queue_id Dense TX queue identity.
 * @param descriptors Requested descriptor population.
 * @param socket_id Required NUMA socket for queue memory.
 * @param configuration Borrowed native TX configuration.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_setup_tx_queue(void *state, uint16_t port_id, uint16_t queue_id, uint16_t descriptors,
			  unsigned int socket_id, const rte_eth_txconf *configuration) noexcept
{
	(void)state;
	return rte_eth_tx_queue_setup(port_id, queue_id, descriptors, socket_id, configuration);
}

/**
 * @brief Production wrapper starting one configured ethdev.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_start(void *state, uint16_t port_id) noexcept
{
	(void)state;
	return rte_eth_dev_start(port_id);
}

/**
 * @brief Production wrapper stopping one started ethdev.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_stop(void *state, uint16_t port_id) noexcept
{
	(void)state;
	return rte_eth_dev_stop(port_id);
}

/**
 * @brief Production wrapper closing one stopped ethdev.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_close(void *state, uint16_t port_id) noexcept
{
	(void)state;
	return rte_eth_dev_close(port_id);
}

/**
 * @brief Production wrapper reading one ethdev MAC address.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param address Caller-owned destination for the native MAC address.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_mac_address(void *state, uint16_t port_id, rte_ether_addr *address) noexcept
{
	(void)state;
	return rte_eth_macaddr_get(port_id, address);
}

/**
 * @brief Production wrapper programming one complete RSS redirection table.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param entries Borrowed RETA groups and update masks.
 * @param reta_size Exact number of redirection entries represented by the groups.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_update_reta(void *state, uint16_t port_id, rte_eth_rss_reta_entry64 *entries, uint16_t reta_size) noexcept
{
	(void)state;
	return rte_eth_dev_rss_reta_update(port_id, entries, reta_size);
}

/**
 * @brief Read one complete hardware RSS key and enabled hash-class set.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param configuration Caller-owned output with the key buffer and capacity already set.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_rss_hash_conf_get(void *state, uint16_t port_id, rte_eth_rss_conf *configuration) noexcept
{
	(void)state;
	return rte_eth_dev_rss_hash_conf_get(port_id, configuration);
}

/**
 * @brief Read one complete native RSS redirection table.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param entries Caller-owned output groups carrying the complete read mask.
 * @param reta_size Exact device-reported table extent.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_reta_query(void *state, uint16_t port_id, rte_eth_rss_reta_entry64 *entries, uint16_t reta_size) noexcept
{
	(void)state;
	return rte_eth_dev_rss_reta_query(port_id, entries, reta_size);
}

/**
 * @brief Production wrapper reading one cold ethdev statistics snapshot.
 * @param state Opaque API context; unused by this native wrapper.
 * @param port_id Exact DPDK ethdev port identity.
 * @param statistics Caller-owned destination for native port counters.
 * @return Unmodified native result: zero on success, or a native error code.
 */
int native_statistics(void *state, uint16_t port_id, rte_eth_stats *statistics) noexcept
{
	(void)state;
	return rte_eth_stats_get(port_id, statistics);
}

/**
 * @brief Return whether one descriptor count satisfies exact PMD limits.
 * @param count Candidate descriptor population.
 * @param limits Native minimum, maximum, and alignment constraints; zero leaves that constraint unspecified.
 * @return true only when every specified native limit is satisfied.
 */
[[nodiscard]] bool descriptor_count_is_exact(uint16_t count, const rte_eth_desc_lim &limits) noexcept
{
	if ((limits.nb_min != 0 && count < limits.nb_min) || (limits.nb_max != 0 && count > limits.nb_max) ||
	    (limits.nb_align != 0 && count % limits.nb_align != 0)) {
		return false;
	}
	return true;
}

/**
 * @brief Return true only when one six-byte fact equals a native MAC.
 * @param expected Six authenticated MAC bytes.
 * @param actual Native device MAC observation.
 * @return true for byte-exact equality.
 */
[[nodiscard]] bool mac_matches(const uint8_t expected[6], const rte_ether_addr &actual) noexcept
{
	return std::memcmp(expected, actual.addr_bytes, RTE_ETHER_ADDR_LEN) == 0;
}

/**
 * @brief Return one exact facility dependency owned by this component.
 * @param request Borrowed factory request with admitted dependency handles.
 * @return Unique matching facility, or nullptr for absence, duplicates, or inconsistent identity.
 */
[[nodiscard]] const dpdk_process_facility *facility_dependency(const kinetum_provider_factory_request &request) noexcept
{
	const dpdk_process_facility *match = nullptr;
	for (uint32_t index = 0; index < request.dependency_count; ++index) {
		const auto &dependency = request.dependencies[index];
		if (dependency.role != KINETUM_PROVIDER_ROLE_PROCESS_FACILITY) {
			continue;
		}
		if (match != nullptr || !component_support::text_equals(dependency.type_url, DPDK_FACILITY_TYPE_URL)) {
			return nullptr;
		}
		match = static_cast<const dpdk_process_facility *>(dependency.instance);
		if (match == nullptr || dependency.operations != &match->operations()) {
			return nullptr;
		}
	}
	return match;
}

/** @brief Cold native queue setup borrowing one admitted storage dependency. */
struct dpdk_queue_setup {
	uint16_t descriptors{0};		      ///< Authored bound for native queue-held buffers.
	const dpdk_packet_storage *storage{nullptr};  ///< RX pool and common queue NUMA authority.
};

/** The i40e register API reports the sparse image extent in bytes through GLGEN_STAT_CLEAR. */
constexpr uint32_t REGISTER_BYTES = 0x00390008;
/** Single cold buffer reused while checking a driver's ports in activation order. */
using register_image = std::array<uint32_t, REGISTER_BYTES / sizeof(uint32_t)>;

/** @brief One preflighted native port and reverse-order rollback ledger row. */
struct dpdk_port_state {
	/** Toeplitz low-bit contributions indexed by wire byte position and value. */
	using tuple_tables = std::array<std::array<uint16_t, 256>, 12>;
	std::unique_ptr<tuple_tables> tuple_index;  ///< Cold, requested once for a physical input.
	bool ipv4_transport_rss{false};		    ///< Only the admitted PCI driver can verify this tuple shape.
	uint16_t physical_port{0};		    ///< Exact facility-resolved ethdev port.
	uint16_t mtu{0};			    ///< Exact configured MTU.
	uint32_t port_index{0};			    ///< Compact generic port identity.
	uint32_t rx_queue_count{0};		    ///< Authored RX population before native capability admission.
	uint32_t tx_queue_count{0};		    ///< Authored TX population before native capability admission.

	std::vector<dpdk_queue_setup> native_rx_queues;	 ///< Complete native RX setup, including TAP counterparts.
	std::vector<dpdk_queue_setup> native_tx_queues;	 ///< Complete native TX setup, including TAP counterparts.

	rte_eth_conf configuration{};		     ///< Fully preflighted port configuration.
	rte_eth_rxconf rx_configuration{};	     ///< PMD-provided RX queue defaults.
	rte_eth_txconf tx_configuration{};	     ///< PMD-provided TX queue defaults.
	std::vector<uint8_t> rss_expected_key;	     ///< Exact authored bytes, independent of native buffers.
	std::vector<uint32_t> rss_program_key;	     ///< Aligned native configuration backing retained through close.
	std::vector<uint32_t> rss_read_key;	     ///< Aligned independent readback destination.
	uint64_t rss_expected_hf{0};		     ///< Exact native alias set derived from the compiled profile.
	std::vector<uint16_t> expected_reta;	     ///< Authored queue for each device table position.
	std::vector<rte_eth_rss_reta_entry64> reta;  ///< Complete exact RETA update.
	std::vector<rte_eth_rss_reta_entry64> read_reta;  ///< Independent complete RETA readback destination.
	uint16_t reta_size{0};				  ///< Exact PMD RETA size.
	bool configured{false};				  ///< Native configuration ownership exists.
	bool started{false};				  ///< Native started ownership exists.
};

/**
 * @brief Prepare the low Toeplitz bits that address this port's indirection table.
 * @param port Preflighted receive port, exclusively held before activation.
 * @return True if the exact query can be bound. Hardware readback follows start.
 */
[[nodiscard]] bool prepare_tuple_index(dpdk_port_state &port) noexcept
{
	if (port.tuple_index) {
		return true;
	}
	if (!port.ipv4_transport_rss || port.reta_size != RTE_ETH_RSS_RETA_SIZE_512 ||
	    port.rss_expected_key.size() != 52u || port.expected_reta.size() != port.reta_size) {
		return false;
	}
	std::unique_ptr<dpdk_port_state::tuple_tables> tables(new (std::nothrow) dpdk_port_state::tuple_tables{});
	if (!tables) {
		return false;
	}
	for (std::size_t byte = 0; byte < tables->size(); ++byte) {
		auto &row = (*tables)[byte];
		// Wire bits are consumed most significant first. A one-bit change
		// contributes the corresponding 32-bit window of the configured key.
		for (unsigned bit = 0; bit < 8; ++bit) {
			uint32_t window = 0;
			for (unsigned offset = 0; offset < 32; ++offset) {
				const auto pos = byte * 8 + bit + offset;
				const auto key = static_cast<uint32_t>(port.rss_expected_key[pos / 8]);
				window = (window << 1u) | ((key >> (7u - pos % 8u)) & 1u);
			}
			row[128u >> bit] = static_cast<uint16_t>(window & (port.reta_size - 1u));
		}
		for (unsigned value = 1; value < row.size(); ++value) {
			const unsigned rest = value & (value - 1u);
			row[value] = static_cast<uint16_t>(row[rest] ^ row[value ^ rest]);
		}
	}
	port.tuple_index = std::move(tables);
	return true;
}

/**
 * @brief Predict one IPv4 transport arrival from host-order fields.
 * @param state Exact, immutable port mapping.
 * @param src Source address.
 * @param dst Destination address.
 * @param sport Source port.
 * @param dport Destination port.
 * @param protocol IP protocol number.
 * @return Driver queue or UINT32_MAX for an uncovered tuple.
 */
[[nodiscard]] uint32_t receive_queue(const void *state, uint32_t src, uint32_t dst, uint16_t sport, uint16_t dport,
				     uint8_t protocol) noexcept
{
	const auto &port = *static_cast<const dpdk_port_state *>(state);
	const uint64_t flag = protocol == 6u  ? RTE_ETH_RSS_NONFRAG_IPV4_TCP :
			      protocol == 17u ? RTE_ETH_RSS_NONFRAG_IPV4_UDP :
						0u;
	if ((port.rss_expected_hf & flag) == 0u) {
		return UINT32_MAX;
	}
	const auto &t = *port.tuple_index;
	const auto bucket = static_cast<unsigned>(t[0][src >> 24] ^ t[1][(src >> 16) & 255u] ^ t[2][(src >> 8) & 255u] ^
						  t[3][src & 255u] ^ t[4][dst >> 24] ^ t[5][(dst >> 16) & 255u] ^
						  t[6][(dst >> 8) & 255u] ^ t[7][dst & 255u] ^ t[8][sport >> 8] ^
						  t[9][sport & 255u] ^ t[10][dport >> 8] ^ t[11][dport & 255u]);
	return port.expected_reta[bucket];
}

}  // namespace

/** @brief Complete retained state for one exact DPDK storage domain. */
struct dpdk_packet_storage::implementation {
	dpdk_mempool_api api{};				 ///< Complete cold native pool API.
	const dpdk_process_facility *facility{nullptr};	 ///< Exact borrowed native memory authority.
	rte_mempool *pool{nullptr};			 ///< Sole owned native mbuf pool.
	uint32_t buffer_count{0};			 ///< Exact native object population.
	uint32_t alignment_bytes{0};			 ///< Required record/data alignment.
	int32_t host_numa_node{-1};			 ///< Exact pool NUMA placement.
};

/** @brief Complete retained state for one exact DPDK I/O driver. */
struct dpdk_io_driver::implementation {
	/** @brief One stable hot-path RX queue state. */
	struct rx_queue {
		/**
		 * @param[out] buffers Native buffers in receive order.
		 * @param capacity Exact worker reservation in multiples of RX_REQUEST_MULTIPLE.
		 * @return Raw prefix length, including packets the provider must reject.
		 */
		[[nodiscard]] uint16_t receive(rte_mbuf **buffers, uint16_t capacity) const noexcept
		{
			if (capacity > MAX_RX_BURST || capacity % RX_REQUEST_MULTIPLE != 0u) {
				std::terminate();
			}
			if (capacity == 0u) {
				return 0u;
			}
			const auto count = rte_eth_rx_burst(physical_port, queue_id, buffers, capacity);
			if (count > capacity) {
				std::terminate();
			}
			return count;
		}

		uint16_t physical_port{0};		      ///< Exact ethdev port.
		uint16_t queue_id{0};			      ///< Exact dense RX queue.
		uint16_t logical_port{0};		      ///< Immutable logical ingress identity.
		uint16_t descriptors{0};		      ///< Exact configured descriptor count.
		const dpdk_packet_storage *storage{nullptr};  ///< Exact RX storage owner.
	};

	/** @brief One stable hot-path TX queue state. */
	struct tx_queue {
		/**
		 * @param buffers FIFO-ordered native buffers validated for this queue.
		 * @param count Extent of the valid prefix; zero performs no native call.
		 * @return Exactly the prefix accepted by the PMD.
		 */
		[[nodiscard]] uint16_t submit(rte_mbuf **buffers, uint16_t count) const noexcept
		{
			if (count == 0u) {
				return 0u;
			}
			const auto accepted = rte_eth_tx_burst(physical_port, queue_id, buffers, count);
			if (accepted > count) {
				std::terminate();
			}
			return accepted;
		}
		uint16_t physical_port{0};   ///< Exact ethdev port.
		uint16_t queue_id{0};	     ///< Exact dense TX queue.
		uint16_t logical_port{0};    ///< Immutable logical egress identity.
		uint16_t descriptors{0};     ///< Exact configured descriptor count.
		int32_t host_numa_node{-1};  ///< Common proven NUMA placement for queue and admitted pools.
		std::vector<const dpdk_packet_storage *> storage_by_domain;  ///< O(1) owner lookup. Null rejects TX.
		const dpdk_packet_storage *sole_storage{nullptr};	     ///< Prebound owner for a single domain.
	};

	dpdk_ethdev_api api{};				 ///< Complete cold native ethdev API.
	kinetum_provider_cold_log logging{};		 ///< Exact host capability retained through destruction.
	const dpdk_process_facility *facility{nullptr};	 ///< Borrowed exact facility owner.
	std::unique_ptr<register_image> registers;	 ///< Owned only when a receive query was requested.
	std::unique_ptr<dpdk_port_state[]> ports;	 ///< Stable port ownership rows.
	uint32_t port_count{0};				 ///< Exact port row count.
	std::unique_ptr<rx_queue[]> rx_queues;		 ///< Stable hot RX queue states.
	uint32_t rx_queue_count{0};			 ///< Exact RX operation count.
	std::unique_ptr<tx_queue[]> tx_queues;		 ///< Stable hot TX queue states.
	uint32_t tx_queue_count{0};			 ///< Exact TX operation count.
	std::unique_ptr<kinetum_packet_rx_burst_operations[]> rx_operations;  ///< Published RX rows.
	std::unique_ptr<kinetum_packet_tx_burst_operations[]> tx_operations;  ///< Published TX rows.
	bool active{false};  ///< Whether every configured port owns live packet I/O.
};

namespace
{

/** @brief Population probe proving every DPDK packet-record and payload address. */
struct dpdk_pool_population_probe {
	uint32_t observed{0};	      ///< Native objects inspected.
	uint32_t alignment_bytes{0};  ///< Required power-of-two data alignment.
	uint32_t data_room_bytes{0};  ///< Exact expected native buffer bytes.
	uint32_t headroom_bytes{0};   ///< Exact expected initial data offset.
	bool valid{true};	      ///< Remains true only while every object is exact.
};

/**
 * @brief Inspect one materialized mbuf without beginning record ownership.
 * @param pool Native callback pool, unused by this probe.
 * @param argument Mutable population proof accumulated across this iteration.
 * @param object Borrowed mbuf to inspect.
 * @param object_index Native object ordinal, unused by this probe.
 */
void inspect_pool_object(rte_mempool *pool, void *argument, void *object, unsigned int object_index) noexcept
{
	(void)pool;
	(void)object_index;
	auto *probe = static_cast<dpdk_pool_population_probe *>(argument);
	if (probe == nullptr) {
		std::terminate();
	}
	++probe->observed;
	auto *mbuf = static_cast<rte_mbuf *>(object);
	if (mbuf == nullptr || !dp::dpdk_packet_record_private_area_is_aligned(rte_mbuf_to_priv(mbuf)) ||
	    mbuf->buf_len != probe->data_room_bytes || mbuf->data_off != probe->headroom_bytes) {
		probe->valid = false;
		return;
	}
	const auto address = reinterpret_cast<std::uintptr_t>(rte_pktmbuf_mtod(mbuf, uint8_t *));
	if (probe->alignment_bytes == 0 || address % probe->alignment_bytes != 0) {
		probe->valid = false;
	}
}

/**
 * @brief Resolve one exact DPDK storage dependency by compact domain.
 * @param request Borrowed factory request with admitted dependency handles.
 * @param storage_domain_index Required compiled storage-domain identity.
 * @return Unique matching storage owner, or nullptr for absence or ambiguity.
 */
[[nodiscard]] const dpdk_packet_storage *storage_dependency(const kinetum_provider_factory_request &request,
							    uint32_t storage_domain_index) noexcept
{
	const dpdk_packet_storage *match = nullptr;
	for (uint32_t index = 0; index < request.dependency_count; ++index) {
		const auto &dependency = request.dependencies[index];
		if (dependency.role != KINETUM_PROVIDER_ROLE_PACKET_STORAGE) {
			continue;
		}
		const auto *candidate = static_cast<const dpdk_packet_storage *>(dependency.instance);
		if (!component_support::text_equals(dependency.type_url, DPDK_STORAGE_TYPE_URL) ||
		    candidate == nullptr || dependency.operations != &candidate->operations() ||
		    candidate->operations().domain_index != storage_domain_index) {
			continue;
		}
		if (match != nullptr) {
			return nullptr;
		}
		match = candidate;
	}
	return match;
}

/**
 * @brief Find one exact compiled port fact by compact global identity.
 * @param facts Borrowed complete driver facts.
 * @param port_index Required global port identity.
 * @return Unique matching port row, or nullptr for absence or duplicates.
 */
[[nodiscard]] const kinetum_provider_io_port_fact *find_port_fact(const kinetum_provider_io_driver_facts &facts,
								  uint32_t port_index) noexcept
{
	const kinetum_provider_io_port_fact *match = nullptr;
	for (uint32_t index = 0; index < facts.port_count; ++index) {
		if (facts.ports[index].port_index != port_index) {
			continue;
		}
		if (match != nullptr) {
			return nullptr;
		}
		match = &facts.ports[index];
	}
	return match;
}

/**
 * @brief Find one exact steering fact by compact identity.
 * @param facts Borrowed complete driver facts.
 * @param steering_index Required compiled steering identity.
 * @return Unique matching steering row, or nullptr for absence or duplicates.
 */
[[nodiscard]] const kinetum_provider_steering_fact *find_steering_fact(const kinetum_provider_io_driver_facts &facts,
								       uint32_t steering_index) noexcept
{
	const kinetum_provider_steering_fact *match = nullptr;
	for (uint32_t index = 0; index < facts.steering_profile_count; ++index) {
		if (facts.steering_profiles[index].steering_profile_index != steering_index) {
			continue;
		}
		if (match != nullptr) {
			return nullptr;
		}
		match = &facts.steering_profiles[index];
	}
	return match;
}

/**
 * @brief Return whether one logical port admits one stream direction.
 * @param port Compiled RX, TX, or bidirectional port direction.
 * @param stream Candidate RX or TX stream direction.
 * @return true only when the port admits the candidate direction.
 */
[[nodiscard]] bool direction_matches(kinetum_provider_io_direction port, kinetum_provider_io_direction stream) noexcept
{
	return stream == KINETUM_PROVIDER_IO_DIRECTION_RX ?
		       (port == KINETUM_PROVIDER_IO_DIRECTION_RX ||
			port == KINETUM_PROVIDER_IO_DIRECTION_BIDIRECTIONAL) :
		       stream == KINETUM_PROVIDER_IO_DIRECTION_TX &&
			       (port == KINETUM_PROVIDER_IO_DIRECTION_TX ||
				port == KINETUM_PROVIDER_IO_DIRECTION_BIDIRECTIONAL);
}

/**
 * @brief Return whether one exact stream belongs to one exact port/direction.
 * @param stream Borrowed compiled stream row.
 * @param port_index Required global port identity.
 * @param direction Required RX or TX direction.
 * @return true only when both identities match.
 */
[[nodiscard]] bool stream_matches(const kinetum_provider_io_stream_fact &stream, uint32_t port_index,
				  kinetum_provider_io_direction direction) noexcept
{
	return stream.port_index == port_index && stream.direction == direction;
}

/**
 * @brief Validate one exact steering profile against a live PMD and RX stream set.
 * @param facts Borrowed complete driver facts.
 * @param port Exact compiled port row.
 * @param device_info Native steering capabilities observed for that port.
 * @param native_port Materialization state receiving independent expected, program, and readback storage.
 * @param diagnostic Optional caller-owned bounded failure diagnostic.
 * @return OK after preparing admitted steering state, or a precise contract/capability failure.
 * @throws std::bad_alloc Steering storage allocation fails; the driver factory owns the exception boundary.
 */
[[nodiscard]] kinetum_provider_status prepare_rss(const kinetum_provider_io_driver_facts &facts,
						  const kinetum_provider_io_port_fact &port,
						  const rte_eth_dev_info &device_info, dpdk_port_state &native_port,
						  kinetum_provider_diagnostic *diagnostic)
{
	const kinetum_provider_steering_fact *steering = nullptr;
	uint32_t rx_stream_count = 0;
	for (uint32_t index = 0; index < facts.stream_count; ++index) {
		const auto &stream = facts.streams[index];
		if (!stream_matches(stream, port.port_index, KINETUM_PROVIDER_IO_DIRECTION_RX)) {
			continue;
		}
		++rx_stream_count;
		if (stream.has_steering_profile == 0) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK RX queue has no exact steering profile");
		}
		const auto *candidate = find_steering_fact(facts, stream.steering_profile_index);
		if (candidate == nullptr || (steering != nullptr && steering != candidate)) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK RX queues do not share one exact steering profile");
		}
		steering = candidate;
	}
	if (rx_stream_count != native_port.rx_queue_count) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK RX queue ownership is incomplete");
	}
	if (rx_stream_count == 0) {
		if (steering != nullptr) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK port without RX queues references steering");
		}
		return KINETUM_PROVIDER_STATUS_OK;
	}
	if (steering == nullptr) {
		return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
			    "DPDK exact RX steering resolution lost its admitted profile");
	}
	if (steering->io_stream_count != rx_stream_count) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK steering stream set is incomplete");
	}
	for (uint32_t index = 0; index < steering->io_stream_count; ++index) {
		bool matched = false;
		for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
			const auto &stream = facts.streams[stream_index];
			matched = matched ||
				  (stream.io_stream_index == steering->io_stream_indices[index] &&
				   stream_matches(stream, port.port_index, KINETUM_PROVIDER_IO_DIRECTION_RX));
		}
		if (!matched) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK steering references a foreign RX stream");
		}
	}
	if (steering->kind == KINETUM_PROVIDER_STEERING_NONE) {
		return rx_stream_count == 1 && steering->symmetric == 0 && steering->hash_field_count == 0 &&
				       steering->hash_key.size == 0 ?
			       KINETUM_PROVIDER_STATUS_OK :
			       fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK NONE steering is not one exact queue");
	}
	if (steering->symmetric != 0) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK driver does not support symmetric RSS");
	}
	const bool include_tcp = steering->hash_field_count == 3;
	if (steering->kind != KINETUM_PROVIDER_STEERING_RSS || rx_stream_count < 2 ||
	    (steering->hash_field_count != 2 && !include_tcp) ||
	    !component_support::text_equals(steering->hash_fields[0], RSS_FIELD_IPV4) ||
	    !component_support::text_equals(steering->hash_fields[1], RSS_FIELD_UDP) ||
	    (include_tcp && !component_support::text_equals(steering->hash_fields[2], RSS_FIELD_TCP))) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK RSS shape does not match the exact current contract");
	}
	if (steering->hash_key.size == 0 || steering->hash_key.size > std::numeric_limits<uint8_t>::max() ||
	    device_info.hash_key_size == 0 || steering->hash_key.size != device_info.hash_key_size) {
		std::array<char, 160> message{};
		const int written = std::snprintf(
			message.data(), message.size(),
			"DPDK port %u RSS key extent mismatch: authored %u bytes, device requires %u bytes",
			static_cast<unsigned int>(native_port.physical_port), steering->hash_key.size,
			static_cast<unsigned int>(device_info.hash_key_size));
		if (written <= 0 || static_cast<std::size_t>(written) >= message.size()) {
			std::terminate();
		}
		return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic, message.data());
	}
	if (device_info.reta_size == 0) {
		return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
			    "DPDK PMD exposes no RSS redirection table");
	}
	const uint64_t rss_hf = RTE_ETH_RSS_IPV4 | RTE_ETH_RSS_NONFRAG_IPV4_UDP |
				(include_tcp ? RTE_ETH_RSS_NONFRAG_IPV4_TCP : UINT64_C(0));
	if ((device_info.flow_type_rss_offloads & rss_hf) != rss_hf) {
		return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
			    "DPDK PMD does not support the exact RSS field set");
	}
	native_port.rss_expected_key.assign(steering->hash_key.data, steering->hash_key.data + steering->hash_key.size);
	const std::size_t key_words = (steering->hash_key.size + sizeof(uint32_t) - 1u) / sizeof(uint32_t);
	native_port.rss_program_key.resize(key_words);
	native_port.rss_read_key.resize(key_words);
	std::memcpy(native_port.rss_program_key.data(), steering->hash_key.data, steering->hash_key.size);
	native_port.rss_expected_hf = rss_hf | RTE_ETH_RSS_NONFRAG_IPV4_OTHER;
	std::vector<uint8_t> queue_seen(rx_stream_count, 0);
	for (uint32_t index = 0; index < steering->io_stream_count; ++index) {
		const kinetum_provider_io_stream_fact *matched_stream = nullptr;
		for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
			const auto &stream = facts.streams[stream_index];
			if (stream.io_stream_index != steering->io_stream_indices[index] ||
			    !stream_matches(stream, port.port_index, KINETUM_PROVIDER_IO_DIRECTION_RX)) {
				continue;
			}
			if (matched_stream != nullptr) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK steering stream identity is duplicated");
			}
			matched_stream = &stream;
		}
		if (matched_stream == nullptr || matched_stream->driver_queue_id >= rx_stream_count) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK steering queue is missing or outside the authored RX queue range");
		}
		const uint32_t queue = matched_stream->driver_queue_id;
		if (queue_seen[queue] != 0) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK steering queue identity is duplicated");
		}
		queue_seen[queue] = 1;
	}
	native_port.configuration.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
	native_port.configuration.rx_adv_conf.rss_conf.rss_hf = rss_hf;
	native_port.configuration.rx_adv_conf.rss_conf.rss_key =
		reinterpret_cast<uint8_t *>(native_port.rss_program_key.data());
	native_port.configuration.rx_adv_conf.rss_conf.rss_key_len = static_cast<uint8_t>(steering->hash_key.size);
	native_port.reta_size = device_info.reta_size;
	const std::size_t group_count =
		(static_cast<std::size_t>(native_port.reta_size) + RTE_ETH_RETA_GROUP_SIZE - 1u) /
		RTE_ETH_RETA_GROUP_SIZE;
	native_port.reta.assign(group_count, rte_eth_rss_reta_entry64{});
	native_port.read_reta.assign(group_count, rte_eth_rss_reta_entry64{});
	native_port.expected_reta.resize(native_port.reta_size);
	for (uint16_t reta_index = 0; reta_index < native_port.reta_size; ++reta_index) {
		const std::size_t group = reta_index / RTE_ETH_RETA_GROUP_SIZE;
		const uint16_t offset = reta_index % RTE_ETH_RETA_GROUP_SIZE;
		native_port.reta[group].mask |= UINT64_C(1) << offset;
		const auto queue = static_cast<uint16_t>(reta_index % native_port.rx_queue_count);
		native_port.expected_reta[reta_index] = queue;
		native_port.reta[group].reta[offset] = queue;
	}
	return KINETUM_PROVIDER_STATUS_OK;
}

/**
 * @brief Verify the hash function and transport inputs before opening the packet gate.
 *
 * The pinned i40e PMD reports DEFAULT through the generic key getter. Its
 * register query returns a sparse byte-addressed image through GLGEN_STAT_CLEAR.
 * These offsets and PCTYPE assignments are specific to the XL710 register map.
 * Every requested transport class must hash both IPv4 addresses and both
 * ports without symmetry, masks or a modified input set.
 *
 * @param api Native cold ethdev operations.
 * @param port Started port with exact key and class readback.
 * @param image Cold driver storage, reused sequentially across ports.
 * @return True only for the tuple contract used by receive_queue().
 */
[[nodiscard]] bool verify_transport_hash(const dpdk_ethdev_api &api, const dpdk_port_state &port,
					 register_image &image) noexcept
{
	constexpr uint32_t GLOBAL_HASH_CONTROL = 0x00269ba4;
	constexpr uint32_t PORT_HASH_CONTROL = 0x00256e60;
	constexpr uint32_t HASH_ENABLE = 0x00245900;
	constexpr uint32_t SYMMETRIC = 0x00269d00;
	constexpr uint32_t INPUT_SET = 0x00267600;
	constexpr uint32_t INPUT_MASK = 0x00267a00;
	constexpr uint64_t TRANSPORT_INPUT = UINT64_C(0x0001801e00000000);
	constexpr uint32_t UDP = 31, TCP = 33;
	rte_dev_reg_info info{};
	if (api.read_registers == nullptr || api.read_registers(api.state, port.physical_port, &info) != 0 ||
	    info.length != REGISTER_BYTES || info.width != sizeof(uint32_t)) {
		return false;
	}
	// A short read must never inherit a previous port's successful settings.
	image.fill(UINT32_MAX);
	info.data = image.data();
	if (api.read_registers(api.state, port.physical_port, &info) != 0 || info.length != REGISTER_BYTES ||
	    info.width != sizeof(uint32_t)) {
		return false;
	}
	const auto read = [&](uint32_t address) { return image[address / sizeof(uint32_t)]; };
	const auto global = read(GLOBAL_HASH_CONTROL);
	if (global == UINT32_MAX || (global & 2u) == 0 || (read(PORT_HASH_CONTROL) & 1u) != 0) {
		return false;
	}
	const auto low = read(HASH_ENABLE);
	const auto high = read(HASH_ENABLE + 128u);
	if (low == UINT32_MAX || high == UINT32_MAX) {
		return false;
	}
	const uint64_t enabled = low | (static_cast<uint64_t>(high) << 32u);
	if ((enabled & (UINT64_C(1) << UDP)) == 0 ||
	    ((enabled & (UINT64_C(1) << TCP)) != 0) != ((port.rss_expected_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP) != 0)) {
		return false;
	}
	// Include the optional unicast/multicast UDP and SYN-only TCP classes.
	for (uint32_t type = 29; type <= TCP; ++type) {
		if ((enabled & (UINT64_C(1) << type)) == 0) {
			continue;
		}
		const auto offset = type * 8u;
		const uint64_t inset = read(INPUT_SET + offset) |
				       (static_cast<uint64_t>(read(INPUT_SET + offset + 4u)) << 32);
		if (inset != TRANSPORT_INPUT || read(INPUT_MASK + offset) != 0 || read(INPUT_MASK + offset + 4u) != 0 ||
		    (read(SYMMETRIC + type * 4u) & 1u) != 0) {
			return false;
		}
	}
	return true;
}

/**
 * @brief Compare complete RSS readback with independently retained compiled expectations.
 * @param api Borrowed native readback API.
 * @param port Started port retaining bounded expected and readback buffers.
 * @param registers Preallocated image for an explicitly requested queue query.
 * @param diagnostic Optional caller-owned bounded failure diagnostic.
 * @return OK for NONE without native reads, or for exact RSS key, hash classes, and RETA.
 */
[[nodiscard]] kinetum_provider_status verify_rss_readback(const dpdk_ethdev_api &api, dpdk_port_state &port,
							  register_image *registers,
							  kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (port.reta_size == 0) {
		return KINETUM_PROVIDER_STATUS_OK;
	}
	auto reject = [&](const char *reason) noexcept {
		return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic, port.physical_port, reason);
	};
	if (!port.started || port.rss_expected_key.empty() || port.expected_reta.size() != port.reta_size) {
		return reject("RSS readback expectations are incomplete");
	}
	auto *key = reinterpret_cast<uint8_t *>(port.rss_read_key.data());
	for (std::size_t index = 0; index < port.rss_expected_key.size(); ++index) {
		key[index] = static_cast<uint8_t>(port.rss_expected_key[index] ^ UINT8_MAX);
	}
	rte_eth_rss_conf observed{};
	observed.rss_key = key;
	observed.rss_key_len = static_cast<uint8_t>(port.rss_expected_key.size());
	if (api.rss_hash_conf_get(api.state, port.physical_port, &observed) != 0) {
		return reject("RSS key/hash query failed");
	}
	if (observed.rss_key_len != port.rss_expected_key.size()) {
		return reject("RSS key readback extent differs from the admitted device extent");
	}
	if (!std::equal(port.rss_expected_key.begin(), port.rss_expected_key.end(), key)) {
		return reject("RSS key readback differs from the authored profile");
	}
	if (observed.rss_hf != port.rss_expected_hf) {
		return reject("RSS hash readback differs from the exact i40e profile");
	}
	if (port.tuple_index && (!registers || !verify_transport_hash(api, port, *registers))) {
		return reject("RSS transport tuple and Toeplitz readback failed");
	}
	for (uint16_t index = 0; index < port.reta_size; ++index) {
		const std::size_t group = index / RTE_ETH_RETA_GROUP_SIZE;
		const uint16_t offset = index % RTE_ETH_RETA_GROUP_SIZE;
		port.read_reta[group].mask |= UINT64_C(1) << offset;
		port.read_reta[group].reta[offset] = UINT16_MAX;
	}
	if (api.reta_query(api.state, port.physical_port, port.read_reta.data(), port.reta_size) != 0) {
		return reject("RSS RETA query failed");
	}
	for (uint16_t index = 0; index < port.reta_size; ++index) {
		if (port.read_reta[index / RTE_ETH_RETA_GROUP_SIZE].reta[index % RTE_ETH_RETA_GROUP_SIZE] !=
		    port.expected_reta[index]) {
			return reject("RSS RETA readback differs from the authored queue mapping");
		}
	}
	return KINETUM_PROVIDER_STATUS_OK;
}

/**
 * @brief Retire one live port without releasing configured ownership.
 * @param api Borrowed native ethdev API.
 * @param port Configured live port whose started ownership is retired.
 * @param diagnostic Optional caller-owned bounded failure diagnostic.
 * @return OK after stopping the port; failure preserves unresolved ownership in the port state.
 */
[[nodiscard]] kinetum_provider_status deactivate_dpdk_port(const dpdk_ethdev_api &api, dpdk_port_state &port,
							   kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (!port.configured || !port.started) {
		return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
			    "DPDK deactivation found a port outside the exact live state");
	}
	if (api.stop(api.state, port.physical_port) != 0) {
		return fail_port(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic, port.physical_port,
				 "ethdev stop failed");
	}
	port.started = false;
	return KINETUM_PROVIDER_STATUS_OK;
}

}  // namespace

dpdk_mempool_api default_dpdk_mempool_api() noexcept
{
	return dpdk_mempool_api{
		.state = nullptr,
		.create = native_mempool_create,
		.iterate = native_mempool_iterate,
		.private_size = native_mempool_private_size,
		.in_use_count = native_mempool_in_use_count,
		.free = native_mempool_free,
	};
}

dpdk_ethdev_api default_dpdk_ethdev_api() noexcept
{
	return dpdk_ethdev_api{
		.state = nullptr,
		.device_info = native_device_info,
		.device_socket = native_device_socket,
		.configure = native_configure,
		.set_mtu = native_set_mtu,
		.setup_rx_queue = native_setup_rx_queue,
		.setup_tx_queue = native_setup_tx_queue,
		.start = native_start,
		.stop = native_stop,
		.close = native_close,
		.mac_address = native_mac_address,
		.update_reta = native_update_reta,
		.rss_hash_conf_get = native_rss_hash_conf_get,
		.read_registers = [](void *, uint16_t id,
				     rte_dev_reg_info *info) noexcept { return rte_eth_dev_get_reg_info(id, info); },
		.reta_query = native_reta_query,
		.statistics = native_statistics,
	};
}

dpdk_packet_storage::dpdk_packet_storage(std::unique_ptr<implementation> state) noexcept
	: state_(std::move(state))
{
	operations_.state = this;
	operations_.acquire_burst = acquire_burst_;
	operations_.clone_writable = clone_writable_;
	operations_.copy_origins_burst = copy_origins_burst_;
	operations_.release_burst = release_burst_;
	operations_.observe_statistics = observe_statistics_;
	native_operations_ = {&operations_, verify_native_, release_native_, map_writable_};
}

dpdk_packet_storage::~dpdk_packet_storage() noexcept
{
	if (state_->pool != nullptr) {
		if (state_->api.in_use_count(state_->api.state, state_->pool) != 0) {
			std::terminate();
		}
		state_->api.free(state_->api.state, state_->pool);
		state_->pool = nullptr;
	}
}

kinetum_provider_status dpdk_packet_storage::create(const kinetum_provider_factory_request &request,
						    const dpdk_mempool_api &api,
						    std::unique_ptr<dpdk_packet_storage> &output,
						    kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (output != nullptr || !mempool_api_is_complete(api) ||
	    kinetum_provider_factory_request_is_valid(&request) == 0 ||
	    request.role != KINETUM_PROVIDER_ROLE_PACKET_STORAGE ||
	    !component_support::text_equals(request.type_url, DPDK_STORAGE_TYPE_URL) ||
	    request.runtime_generation > UINT32_MAX || request.dependency_count != 1) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK storage received a malformed exact request");
	}
	const auto *facility = facility_dependency(request);
	const auto &facts = *request.compiled_facts.packet_storage;
	if (facility == nullptr || !facility->active() ||
	    facility->operations().generation != request.runtime_generation ||
	    !facility->contains_memory_domain(facts) || facts.storage_domain_index >= KINETUM_INVALID_STORAGE_DOMAIN ||
	    facts.buffer_count == 0 || facts.buffer_count < facts.required_buffer_count || facts.data_room_bytes == 0 ||
	    facts.data_room_bytes > UINT16_MAX || facts.headroom_bytes != RTE_PKTMBUF_HEADROOM ||
	    facts.headroom_bytes >= facts.data_room_bytes || facts.alignment_bytes < alignof(kinetum_packet_record) ||
	    (facts.alignment_bytes & (facts.alignment_bytes - 1u)) != 0 ||
	    facts.cache_size_per_worker > RTE_MEMPOOL_CACHE_MAX_SIZE ||
	    facts.cache_size_per_worker > facts.buffer_count ||
	    facts.maximum_packet_length != facts.data_room_bytes - facts.headroom_bytes ||
	    facts.access_agents != DPDK_STORAGE_ACCESS_AGENTS || facts.has_host_numa_node != 1 ||
	    facts.host_numa_node < 0) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK storage facts do not describe one exact native domain");
	}

	try {
		auto state = std::make_unique<implementation>();
		state->api = api;
		state->buffer_count = facts.buffer_count;
		state->facility = facility;
		state->alignment_bytes = facts.alignment_bytes;
		state->host_numa_node = facts.host_numa_node;
		std::array<char, RTE_MEMPOOL_NAMESIZE> pool_name{};
		const int name_size = std::snprintf(pool_name.data(), pool_name.size(), "kntm_g%u_d%u",
						    static_cast<uint32_t>(request.runtime_generation),
						    facts.storage_domain_index);
		if (name_size <= 0 || static_cast<std::size_t>(name_size) >= pool_name.size()) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK storage identity does not fit a native pool name");
		}
		auto candidate = std::unique_ptr<dpdk_packet_storage>(new dpdk_packet_storage(std::move(state)));
		candidate->state_->pool = api.create(api.state, pool_name.data(), facts.buffer_count,
						     facts.cache_size_per_worker, dp::DPDK_PACKET_RECORD_PRIVATE_SIZE,
						     static_cast<uint16_t>(facts.data_room_bytes),
						     facts.host_numa_node);
		if (candidate->state_->pool == nullptr) {
			return fail(KINETUM_PROVIDER_STATUS_RESOURCE_EXHAUSTED, diagnostic,
				    "DPDK could not allocate the exact mbuf population");
		}
		candidate->operations_.generation = static_cast<uint32_t>(request.runtime_generation);
		candidate->operations_.domain_index = static_cast<uint16_t>(facts.storage_domain_index);
		candidate->operations_.maximum_packet_length = facts.maximum_packet_length;
		candidate->operations_.capabilities = DPDK_STORAGE_CAPABILITIES;
		if (candidate->state_->api.private_size(candidate->state_->api.state, candidate->state_->pool) <
		    sizeof(kinetum_packet_record)) {
			return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
				    "DPDK mbuf private storage is smaller than packet_record");
		}
		dpdk_pool_population_probe probe{
			.observed = 0,
			.alignment_bytes = facts.alignment_bytes,
			.data_room_bytes = facts.data_room_bytes,
			.headroom_bytes = facts.headroom_bytes,
			.valid = true,
		};
		const uint32_t iterated = candidate->state_->api.iterate(
			candidate->state_->api.state, candidate->state_->pool, inspect_pool_object, &probe);
		if (iterated != facts.buffer_count || probe.observed != facts.buffer_count || !probe.valid ||
		    !kinetum_provider_packet_storage_operations_are_valid(&candidate->operations_)) {
			return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
				    "DPDK mbuf population failed exact record or payload layout proof");
		}
		output = std::move(candidate);
		component_support::write_diagnostic(diagnostic, std::string_view{});
		return KINETUM_PROVIDER_STATUS_OK;
	} catch (const std::bad_alloc &) {
		return fail(KINETUM_PROVIDER_STATUS_RESOURCE_EXHAUSTED, diagnostic,
			    "DPDK storage host-state allocation failed");
	} catch (...) {
		return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
			    "DPDK storage construction raised an unexpected failure");
	}
}

const kinetum_packet_storage_domain_operations &dpdk_packet_storage::operations() const noexcept
{
	return operations_;
}

rte_mempool *dpdk_packet_storage::native_pool() const noexcept
{
	return state_->pool;
}

int32_t dpdk_packet_storage::host_numa_node() const noexcept
{
	return state_->host_numa_node;
}

const dpdk_process_facility *dpdk_packet_storage::facility() const noexcept
{
	return state_->facility;
}

uint16_t dpdk_packet_storage::acquire_burst_(void *state, kinetum_packet_record **records, uint16_t capacity) noexcept
{
	auto *storage = static_cast<dpdk_packet_storage *>(state);
	if (storage == nullptr || storage->state_->pool == nullptr || records == nullptr || capacity == 0) {
		return 0;
	}
	const uint16_t attempted = std::min(capacity, MAX_BURST);
	std::array<rte_mbuf *, common::runtime_sizing::PACKET_MAX_BURST_SIZE> native;
	if (rte_pktmbuf_alloc_bulk(storage->state_->pool, native.data(), attempted) != 0) {
		return 0;
	}
	for (uint16_t index = 0; index < attempted; ++index) {
		records[index] = dp::initialize_dpdk_packet_record(native[index], storage->operations_);
		if (records[index] == nullptr) {
			std::terminate();
		}
	}
	return attempted;
}

namespace
{
/**
 * @param record Live full record presented for byte access.
 * @param storage Original pool and generation admitted for this operation.
 * @return Its mbuf when identity, backing room and the domain length bound agree.
 */
rte_mbuf *record_buffer(const kinetum_packet_record *record, const dpdk_packet_storage &storage) noexcept
{
	if (!dp::dpdk_packet_record_matches_storage(record, storage.operations()) || record->storage.length == 0u ||
	    record->storage.length > storage.operations().maximum_packet_length) {
		return nullptr;
	}
	auto *mbuf = static_cast<rte_mbuf *>(record->storage.native_handle);
	return mbuf->pool == storage.native_pool() && dp::dpdk_packet_range_is_valid(*mbuf) ? mbuf : nullptr;
}
}  // namespace

kinetum_packet_record *dpdk_packet_storage::clone_writable_(void *state, const kinetum_packet_record *source) noexcept
{
	auto *storage = static_cast<dpdk_packet_storage *>(state);
	if (storage == nullptr || storage->state_->pool == nullptr || record_buffer(source, *storage) == nullptr) {
		return nullptr;
	}
	rte_mbuf *native = rte_pktmbuf_alloc(storage->state_->pool);
	if (native == nullptr) {
		return nullptr;
	}
	auto *destination = rte_pktmbuf_append(native, static_cast<uint16_t>(source->storage.length));
	if (destination == nullptr) {
		rte_pktmbuf_free(native);
		return nullptr;
	}
	std::memcpy(destination, source->storage.data, source->storage.length);
	auto *record = dp::initialize_dpdk_packet_record(native, storage->operations_);
	if (record == nullptr) {
		std::terminate();
	}
	record->metadata = source->metadata;
	return record;
}

uint16_t dpdk_packet_storage::copy_origins_burst_(void *state, const kinetum_packet_origin_view *origins,
						  kinetum_packet_record **records, uint16_t count) noexcept
{
	auto *storage = static_cast<dpdk_packet_storage *>(state);
	if (storage == nullptr || storage->state_->pool == nullptr || origins == nullptr || records == nullptr ||
	    count == 0) {
		return 0;
	}
	const uint16_t attempted = std::min(count, MAX_BURST);
	for (uint16_t index = 0; index < attempted; ++index) {
		if (origins[index].data == nullptr || origins[index].length == 0 || origins[index].padding != 0 ||
		    origins[index].length > storage->operations_.maximum_packet_length) {
			return 0;
		}
	}
	std::array<rte_mbuf *, common::runtime_sizing::PACKET_MAX_BURST_SIZE> native;
	if (rte_pktmbuf_alloc_bulk(storage->state_->pool, native.data(), attempted) != 0) {
		return 0;
	}
	for (uint16_t index = 0; index < attempted; ++index) {
		auto *destination = rte_pktmbuf_append(native[index], static_cast<uint16_t>(origins[index].length));
		if (destination == nullptr) {
			rte_pktmbuf_free_bulk(native.data(), attempted);
			return 0;
		}
		std::memcpy(destination, origins[index].data, origins[index].length);
	}
	for (uint16_t index = 0; index < attempted; ++index) {
		records[index] = dp::initialize_dpdk_packet_record(native[index], storage->operations_);
		if (records[index] == nullptr) {
			std::terminate();
		}
	}
	return attempted;
}

void dpdk_packet_storage::release_burst_(void *state, kinetum_packet_record *const *records, uint16_t count) noexcept
{
	auto *storage = static_cast<dpdk_packet_storage *>(state);
	if (storage == nullptr || storage->state_->pool == nullptr || records == nullptr || count == 0 ||
	    count > MAX_BURST) {
		std::terminate();
	}
	std::array<rte_mbuf *, common::runtime_sizing::PACKET_MAX_BURST_SIZE> native;
	for (uint16_t index = 0; index < count; ++index) {
		if (!dp::dpdk_packet_record_matches_storage(records[index], storage->operations_)) {
			std::terminate();
		}
		native[index] = static_cast<rte_mbuf *>(records[index]->storage.native_handle);
	}
	// Claim the complete validated burst before publishing any mbuf back to the
	// native pool. A duplicate record fails on its second claim, closing the
	// release/reacquire ABA window in linear time without packet-path storage.
	for (uint16_t index = 0; index < count; ++index) {
		if (records[index]->storage.native_handle != native[index]) {
			std::terminate();
		}
		records[index]->storage.native_handle = nullptr;
	}
	rte_pktmbuf_free_bulk(native.data(), count);
}

kinetum_provider_status dpdk_packet_storage::observe_statistics_(void *state,
								 kinetum_provider_storage_observation *observation,
								 kinetum_provider_diagnostic *diagnostic) noexcept
{
	auto *storage = static_cast<dpdk_packet_storage *>(state);
	if (storage == nullptr || storage->state_ == nullptr || storage->state_->pool == nullptr ||
	    observation == nullptr ||
	    (diagnostic != nullptr && diagnostic->data == nullptr && diagnostic->capacity != 0u)) {
		return KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT;
	}
	*observation = {};
	observation->runtime_generation = storage->operations_.generation;
	observation->storage_domain_index = storage->operations_.domain_index;
	const uint32_t in_use = storage->state_->api.in_use_count(storage->state_->api.state, storage->state_->pool);
	if (in_use > storage->state_->buffer_count) {
		observation->state = KINETUM_PROVIDER_OBSERVATION_READ_FAILED;
	} else {
		observation->state = KINETUM_PROVIDER_OBSERVATION_AVAILABLE_APPROXIMATE;
		observation->in_use = in_use;
		observation->available = storage->state_->buffer_count - in_use;
	}
	if (diagnostic != nullptr) {
		diagnostic->size = 0u;
	}
	return KINETUM_PROVIDER_STATUS_OK;
}

dpdk_io_driver::dpdk_io_driver(std::unique_ptr<implementation> state) noexcept
	: state_(std::move(state))
{
	operations_.state = this;
	operations_.activate_packet_io = activate_packet_io_callback_;
	operations_.deactivate_packet_io = deactivate_packet_io_callback_;
	operations_.rx_queues = state_->rx_operations.get();
	operations_.tx_queues = state_->tx_operations.get();
	operations_.observe_statistics = observe_statistics_callback_;
	if (state_->rx_queue_count != 0 && state_->api.read_registers != nullptr) {
		operations_.bind_receive_query = bind_receive_query_;
	}
	operations_.rx_queue_count = state_->rx_queue_count;
	operations_.tx_queue_count = state_->tx_queue_count;
}

dpdk_io_driver::~dpdk_io_driver() noexcept
{
	if (state_->active) {
		std::terminate();
	}
	for (uint32_t index = 0; index < state_->port_count; ++index) {
		const auto &port = state_->ports[index];
		if (port.started) {
			std::terminate();
		}
	}
	bool complete = true;
	for (uint32_t remaining = state_->port_count; remaining > 0; --remaining) {
		auto &port = state_->ports[remaining - 1u];
		if (port.configured) {
			const int result = state_->api.close(state_->api.state, port.physical_port);
			if (result != 0) {
				std::fprintf(stderr, "DPDK port %u close failed (result=%d)\n",
					     static_cast<unsigned int>(port.physical_port), result);
				complete = false;
				continue;
			}
			port.configured = false;
		}
	}
	if (!complete) {
		std::terminate();
	}
}

uint8_t dpdk_io_driver::bind_receive_query_(void *state, uint32_t port_index,
					    kinetum_provider_receive_query *result) noexcept
{
	auto *driver = static_cast<dpdk_io_driver *>(state);
	if (driver == nullptr || result == nullptr || driver->state_->active) {
		return 0;
	}
	for (uint32_t i = 0; i < driver->state_->port_count; ++i) {
		auto &port = driver->state_->ports[i];
		if (port.port_index == port_index && prepare_tuple_index(port)) {
			// A selected driver can restart. Reserve one image before its first
			// hardware start, independent of the number of ports or consumers.
			auto &registers = driver->state_->registers;
			if (!registers) {
				registers.reset(new (std::nothrow) register_image);
				if (!registers) {
					return 0;
				}
			}
			*result = {&port, receive_queue};
			return 1;
		}
	}
	return 0;
}

kinetum_provider_status dpdk_io_driver::activate_packet_io_(kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (state_->active) {
		return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
			    "DPDK driver is already packet-active");
	}
	uint32_t activated_count = 0;
	auto rollback = [&]() noexcept {
		for (uint32_t remaining = activated_count; remaining > 0; --remaining) {
			if (deactivate_dpdk_port(state_->api, state_->ports[remaining - 1u], nullptr) !=
			    KINETUM_PROVIDER_STATUS_OK) {
				std::terminate();
			}
		}
	};
	for (uint32_t port_index = 0; port_index < state_->port_count; ++port_index) {
		auto &port = state_->ports[port_index];
		if (!port.configured || port.started) {
			rollback();
			return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
				    "DPDK activation found a port outside the exact cold state");
		}
		const int started = state_->api.start(state_->api.state, port.physical_port);
		if (started != 0) {
			// A failed PMD start may have effects without setting ethdev's
			// dev_started flag. Stop can then return without entering the PMD;
			// neither rollback nor a cold-on-return claim is justified.
			fail_stop_native_start(state_->logging, port.physical_port, started);
		}
		port.started = true;
		++activated_count;
		if (port.reta_size != 0 && state_->api.update_reta(state_->api.state, port.physical_port,
								   port.reta.data(), port.reta_size) != 0) {
			rollback();
			return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic, port.physical_port,
					 "RSS RETA update failed");
		}
		const auto readback_status =
			verify_rss_readback(state_->api, port, state_->registers.get(), diagnostic);
		if (readback_status != KINETUM_PROVIDER_STATUS_OK) {
			rollback();
			return readback_status;
		}
	}
	state_->active = true;
	component_support::write_diagnostic(diagnostic, std::string_view{});
	return KINETUM_PROVIDER_STATUS_OK;
}

kinetum_provider_status dpdk_io_driver::deactivate_packet_io_(kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (!state_->active) {
		return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
			    "DPDK driver is not packet-active");
	}
	for (uint32_t remaining = state_->port_count; remaining > 0; --remaining) {
		const auto status = deactivate_dpdk_port(state_->api, state_->ports[remaining - 1u], diagnostic);
		if (status != KINETUM_PROVIDER_STATUS_OK) {
			return status;
		}
	}
	state_->active = false;
	component_support::write_diagnostic(diagnostic, std::string_view{});
	return KINETUM_PROVIDER_STATUS_OK;
}

kinetum_provider_status dpdk_io_driver::activate_packet_io_callback_(void *state,
								     kinetum_provider_diagnostic *diagnostic) noexcept
{
	auto *driver = static_cast<dpdk_io_driver *>(state);
	if (driver == nullptr) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK activation received a null driver");
	}
	return driver->activate_packet_io_(diagnostic);
}

kinetum_provider_status dpdk_io_driver::deactivate_packet_io_callback_(void *state,
								       kinetum_provider_diagnostic *diagnostic) noexcept
{
	auto *driver = static_cast<dpdk_io_driver *>(state);
	if (driver == nullptr) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK deactivation received a null driver");
	}
	return driver->deactivate_packet_io_(diagnostic);
}

kinetum_provider_status
dpdk_io_driver::observe_statistics_callback_(void *state, kinetum_provider_io_observation_batch *observations,
					     kinetum_provider_diagnostic *diagnostic) noexcept
{
	auto *driver = static_cast<dpdk_io_driver *>(state);
	if (driver == nullptr || driver->state_ == nullptr || observations == nullptr ||
	    observations->port_count != driver->state_->port_count ||
	    (observations->port_count != 0u && observations->ports == nullptr) || observations->port_padding != 0u ||
	    !std::all_of(std::begin(observations->padding), std::end(observations->padding),
			 [](uint8_t byte) { return byte == 0u; })) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK statistics received a malformed caller-owned observation batch");
	}

	for (uint32_t position = 0u; position < driver->state_->port_count; ++position) {
		rte_eth_stats native{};
		const auto &source = driver->state_->ports[position];
		auto &target = observations->ports[position];
		target = {};
		target.port_index = source.port_index;
		if (driver->state_->api.statistics(driver->state_->api.state, source.physical_port, &native) != 0) {
			target.state = KINETUM_PROVIDER_OBSERVATION_READ_FAILED;
			continue;
		}
		target.state = KINETUM_PROVIDER_OBSERVATION_AVAILABLE_EXACT;
		target.rx_packets = native.ipackets;
		target.tx_packets = native.opackets;
		target.rx_bytes = native.ibytes;
		target.tx_bytes = native.obytes;
		target.rx_missed = native.imissed;
		target.rx_errors = native.ierrors;
		target.tx_errors = native.oerrors;
		target.rx_no_buffer = native.rx_nombuf;
	}

	component_support::write_diagnostic(diagnostic, std::string_view{});
	return KINETUM_PROVIDER_STATUS_OK;
}

kinetum_provider_status dpdk_io_driver::create(const kinetum_provider_factory_request &request,
					       const dpdk_ethdev_api &api, std::unique_ptr<dpdk_io_driver> &output,
					       kinetum_provider_diagnostic *diagnostic) noexcept
{
	if (output != nullptr || !ethdev_api_is_complete(api) ||
	    kinetum_provider_factory_request_is_valid(&request) == 0 ||
	    request.role != KINETUM_PROVIDER_ROLE_IO_DRIVER ||
	    !component_support::text_equals(request.type_url, DPDK_DRIVER_TYPE_URL) ||
	    request.runtime_generation > UINT32_MAX || request.dependency_count < 2) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK driver received a malformed exact request");
	}
	const auto *facility = facility_dependency(request);
	const auto &facts = *request.compiled_facts.io_driver;
	if (facility == nullptr || !facility->active() ||
	    facility->operations().generation != request.runtime_generation || facts.attachment_count == 0 ||
	    facts.port_count == 0 || facts.stream_count == 0) {
		return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
			    "DPDK driver facts or facility dependency are incomplete");
	}
	for (uint32_t dependency_index = 0; dependency_index < request.dependency_count; ++dependency_index) {
		const auto &dependency = request.dependencies[dependency_index];
		if (dependency_index == 0) {
			if (dependency.role != KINETUM_PROVIDER_ROLE_PROCESS_FACILITY ||
			    dependency.instance != facility) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK facility is not the first exact dependency");
			}
			continue;
		}
		if (dependency.role != KINETUM_PROVIDER_ROLE_PACKET_STORAGE ||
		    !component_support::text_equals(dependency.type_url, DPDK_STORAGE_TYPE_URL)) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK driver received a non-DPDK storage dependency");
		}
		const auto *storage = static_cast<const dpdk_packet_storage *>(dependency.instance);
		if (storage == nullptr || dependency.operations != &storage->operations() ||
		    storage->operations().generation != request.runtime_generation) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK storage dependency identity is inconsistent");
		}
		bool used = false;
		for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
			used = used || kinetum_provider_io_stream_uses_storage(&facts.streams[stream_index],
									       storage->operations().domain_index) != 0;
		}
		if (!used) {
			return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
				    "DPDK driver received an unused storage dependency");
		}
	}

	try {
		auto state = std::make_unique<implementation>();
		state->api = api;
		state->logging = request.logging;
		state->facility = facility;
		state->port_count = facts.port_count;
		state->ports = std::make_unique<dpdk_port_state[]>(facts.port_count);
		for (uint32_t index = 0; index < facts.stream_count; ++index) {
			if (facts.streams[index].direction == KINETUM_PROVIDER_IO_DIRECTION_RX) {
				++state->rx_queue_count;
			} else if (facts.streams[index].direction == KINETUM_PROVIDER_IO_DIRECTION_TX) {
				++state->tx_queue_count;
			} else {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK stream direction is not exact RX or TX");
			}
		}
		if (state->rx_queue_count != 0) {
			state->rx_queues = std::make_unique<implementation::rx_queue[]>(state->rx_queue_count);
			state->rx_operations =
				std::make_unique<kinetum_packet_rx_burst_operations[]>(state->rx_queue_count);
		}
		if (state->tx_queue_count != 0) {
			state->tx_queues = std::make_unique<implementation::tx_queue[]>(state->tx_queue_count);
			state->tx_operations =
				std::make_unique<kinetum_packet_tx_burst_operations[]>(state->tx_queue_count);
		}

		for (uint32_t port_position = 0; port_position < facts.port_count; ++port_position) {
			const auto &port = facts.ports[port_position];
			if (port.driver_port_index >= facts.attachment_count ||
			    port.logical_port_id >= KINETUM_INVALID_PORT || port.mtu == 0 || port.mtu > UINT16_MAX) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK port facts are not representable");
			}
			for (uint32_t earlier = 0; earlier < port_position; ++earlier) {
				if (facts.ports[earlier].port_index == port.port_index ||
				    facts.ports[earlier].driver_port_index == port.driver_port_index ||
				    facts.ports[earlier].logical_port_id == port.logical_port_id) {
					return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						    "DPDK port ownership is duplicated");
				}
			}
			const auto &attachment = facts.attachments[port.driver_port_index];
			if (attachment.io_driver_index != facts.io_driver_index ||
			    (attachment.kind != KINETUM_PROVIDER_ATTACHMENT_PCI &&
			     attachment.kind != KINETUM_PROVIDER_ATTACHMENT_TAP)) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK port references a foreign native attachment");
			}
			auto &native_port = state->ports[port_position];
			if (!facility->resolve_physical_port(attachment, native_port.physical_port)) {
				return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
					    "DPDK facility cannot resolve an exact driver attachment");
			}
			for (uint32_t earlier = 0; earlier < port_position; ++earlier) {
				if (state->ports[earlier].physical_port == native_port.physical_port) {
					return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						    "DPDK driver claims one ethdev through multiple ports");
				}
			}
			native_port.port_index = port.port_index;
			native_port.mtu = static_cast<uint16_t>(port.mtu);
			for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
				const auto &stream = facts.streams[stream_index];
				if (stream.port_index != port.port_index) {
					continue;
				}
				if (!direction_matches(port.direction, stream.direction) ||
				    stream.driver_queue_id > UINT16_MAX || stream.descriptor_count == 0 ||
				    stream.descriptor_count > UINT16_MAX) {
					return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						    "DPDK stream is not representable by its exact port");
				}
				if (stream.direction == KINETUM_PROVIDER_IO_DIRECTION_RX) {
					++native_port.rx_queue_count;
				} else {
					++native_port.tx_queue_count;
				}
			}
			if ((native_port.rx_queue_count == 0u && native_port.tx_queue_count == 0u) ||
			    (port.direction == KINETUM_PROVIDER_IO_DIRECTION_BIDIRECTIONAL &&
			     native_port.rx_queue_count != native_port.tx_queue_count)) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK queue population disagrees with the compiled port direction");
			}
			const bool paired_queues = attachment.kind == KINETUM_PROVIDER_ATTACHMENT_TAP;
			const uint32_t paired_count = std::max(native_port.rx_queue_count, native_port.tx_queue_count);
			const uint32_t native_rx_count = paired_queues ? paired_count : native_port.rx_queue_count;
			const uint32_t native_tx_count = paired_queues ? paired_count : native_port.tx_queue_count;
			rte_eth_dev_info device_info{};
			if (api.device_info(api.state, native_port.physical_port, &device_info) != 0 ||
			    native_rx_count > device_info.max_rx_queues ||
			    native_tx_count > device_info.max_tx_queues) {
				return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						 native_port.physical_port,
						 "device info cannot satisfy the exact queue population");
			}
			if (attachment.kind == KINETUM_PROVIDER_ATTACHMENT_PCI &&
			    (device_info.driver_name == nullptr ||
			     std::strcmp(device_info.driver_name, "net_i40e") != 0)) {
				return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						 native_port.physical_port,
						 "PCI attachment did not resolve to the admitted net_i40e driver");
			}
			for (uint32_t queue = 0; queue < native_port.rx_queue_count; ++queue) {
				uint32_t matches = 0;
				for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
					const auto &stream = facts.streams[stream_index];
					matches += stream_matches(stream, port.port_index,
								  KINETUM_PROVIDER_IO_DIRECTION_RX) &&
								   stream.driver_queue_id == queue ?
							   1u :
							   0u;
				}
				if (matches != 1) {
					return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						    "DPDK RX queue IDs are not one dense exact range");
				}
			}
			for (uint32_t queue = 0; queue < native_port.tx_queue_count; ++queue) {
				uint32_t matches = 0;
				for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
					const auto &stream = facts.streams[stream_index];
					matches += stream_matches(stream, port.port_index,
								  KINETUM_PROVIDER_IO_DIRECTION_TX) &&
								   stream.driver_queue_id == queue ?
							   1u :
							   0u;
				}
				if (matches != 1) {
					return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						    "DPDK TX queue IDs are not one dense exact range");
				}
			}

			native_port.native_rx_queues.resize(native_rx_count);
			native_port.native_tx_queues.resize(native_tx_count);
			for (uint32_t stream_index = 0; stream_index < facts.stream_count; ++stream_index) {
				const auto &stream = facts.streams[stream_index];
				if (stream.port_index != port.port_index) {
					continue;
				}
				const auto &limits = stream.direction == KINETUM_PROVIDER_IO_DIRECTION_RX ?
							     device_info.rx_desc_lim :
							     device_info.tx_desc_lim;
				if (!descriptor_count_is_exact(static_cast<uint16_t>(stream.descriptor_count),
							       limits)) {
					return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						    "DPDK PMD rejected an exact descriptor count");
				}
				const uint32_t opposite_count = stream.direction == KINETUM_PROVIDER_IO_DIRECTION_RX ?
									native_port.tx_queue_count :
									native_port.rx_queue_count;
				if (paired_queues && stream.driver_queue_id >= opposite_count) {
					const auto &opposite_limits = stream.direction ==
										      KINETUM_PROVIDER_IO_DIRECTION_RX ?
									      device_info.tx_desc_lim :
									      device_info.rx_desc_lim;
					if (!descriptor_count_is_exact(static_cast<uint16_t>(stream.descriptor_count),
								       opposite_limits)) {
						return fail(
							KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
							"DPDK TAP paired queue rejected the authored descriptor count");
					}
				}
			}
			const int device_socket = api.device_socket(api.state, native_port.physical_port);
			if (port.has_host_numa_node != 0 &&
			    (device_socket < 0 || device_socket != port.host_numa_node)) {
				return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						 native_port.physical_port,
						 "ethdev NUMA identity disagrees with plan truth");
			}
			if (port.has_resolved_mac_address != 0) {
				rte_ether_addr address{};
				if (api.mac_address(api.state, native_port.physical_port, &address) != 0 ||
				    !mac_matches(port.resolved_mac_address, address)) {
					return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
							 native_port.physical_port,
							 "ethdev MAC disagrees with resolved plan truth");
				}
			}
			native_port.configuration.rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
			native_port.configuration.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
			native_port.ipv4_transport_rss = attachment.kind == KINETUM_PROVIDER_ATTACHMENT_PCI;
			native_port.rx_configuration = device_info.default_rxconf;
			native_port.tx_configuration = device_info.default_txconf;
			const auto rss_status = prepare_rss(facts, port, device_info, native_port, diagnostic);
			if (rss_status != KINETUM_PROVIDER_STATUS_OK) {
				return rss_status;
			}
		}

		uint32_t rx_position = 0;
		uint32_t tx_position = 0;
		for (uint32_t stream_position = 0; stream_position < facts.stream_count; ++stream_position) {
			const auto &stream = facts.streams[stream_position];
			const auto *port = find_port_fact(facts, stream.port_index);
			if (port == nullptr) {
				return fail(KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
					    "DPDK stream has no exact port dependency");
			}
			dpdk_port_state *native_port = nullptr;
			for (uint32_t index = 0; index < state->port_count; ++index) {
				if (state->ports[index].port_index == stream.port_index) {
					native_port = &state->ports[index];
					break;
				}
			}
			if (native_port == nullptr) {
				return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
					    "DPDK compiled port lookup lost an admitted stream");
			}
			int32_t storage_numa_node = -1;
			for (uint32_t domain_index = 0; domain_index < stream.storage_domain_count; ++domain_index) {
				const auto *storage =
					storage_dependency(request, stream.storage_domain_indices[domain_index]);
				if (storage == nullptr || storage->host_numa_node() < 0 ||
				    storage->native_pool() == nullptr || storage->facility() != facility ||
				    (domain_index != 0 && storage->host_numa_node() != storage_numa_node) ||
				    (port->has_host_numa_node != 0 &&
				     storage->host_numa_node() != port->host_numa_node) ||
				    storage->operations().maximum_packet_length < port->mtu) {
					return fail(
						KINETUM_PROVIDER_STATUS_INVALID_ARGUMENT, diagnostic,
						"DPDK stream storage disagrees with its native facility, NUMA, or MTU");
				}
				storage_numa_node = storage->host_numa_node();
			}

			if (stream.direction == KINETUM_PROVIDER_IO_DIRECTION_RX) {
				auto &queue = state->rx_queues[rx_position];
				queue.physical_port = native_port->physical_port;
				queue.queue_id = static_cast<uint16_t>(stream.driver_queue_id);
				queue.logical_port = static_cast<uint16_t>(port->logical_port_id);
				queue.descriptors = static_cast<uint16_t>(stream.descriptor_count);
				queue.storage = storage_dependency(request, stream.storage_domain_indices[0]);
				native_port->native_rx_queues[queue.queue_id] = {queue.descriptors, queue.storage};
				state->rx_operations[rx_position] = kinetum_packet_rx_burst_operations{
					.state = &queue,
					.receive_burst = receive_burst_,
					.maximum_burst = MAX_RX_BURST,
					.logical_port = queue.logical_port,
					.request_multiple = RX_REQUEST_MULTIPLE,
					.padding = {0},
					.receive_native = receive_native_,
					.native_storage = &queue.storage->native_operations(),
					.tail_padding = {0},
				};
				++rx_position;
			} else {
				auto &queue = state->tx_queues[tx_position];
				queue.host_numa_node = storage_numa_node;
				queue.physical_port = native_port->physical_port;
				queue.queue_id = static_cast<uint16_t>(stream.driver_queue_id);
				queue.logical_port = static_cast<uint16_t>(port->logical_port_id);
				queue.descriptors = static_cast<uint16_t>(stream.descriptor_count);
				if (stream.storage_domain_count > 1u && ((native_port->configuration.txmode.offloads |
									  native_port->tx_configuration.offloads) &
									 RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) != 0) {
					return fail(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						    "DPDK TX fast-free mode cannot admit multiple storage domains");
				}
				queue.storage_by_domain.resize(
					static_cast<std::size_t>(
						stream.storage_domain_indices[stream.storage_domain_count - 1u]) +
						1u,
					nullptr);
				for (uint32_t domain_index = 0; domain_index < stream.storage_domain_count;
				     ++domain_index) {
					const uint32_t domain = stream.storage_domain_indices[domain_index];
					queue.storage_by_domain[domain] = storage_dependency(request, domain);
				}
				const auto *first_storage = queue.storage_by_domain[stream.storage_domain_indices[0]];
				queue.sole_storage = stream.storage_domain_count == 1u ? first_storage : nullptr;
				native_port->native_tx_queues[queue.queue_id] = {queue.descriptors, first_storage};
				state->tx_operations[tx_position] = kinetum_packet_tx_burst_operations{
					.state = &queue,
					.transmit_burst = transmit_burst_,
					.flush = flush_,
					.maybe_flush = maybe_flush_,
					.maximum_burst = MAX_BURST,
					.logical_port = queue.logical_port,
					.padding = {0},
					.transmit_native = queue.sole_storage != nullptr ? transmit_native_ : nullptr,
					.native_storage = queue.sole_storage != nullptr ?
								  &queue.sole_storage->native_operations() :
								  nullptr,
					.tail_padding = {0},
				};
				++tx_position;
			}
		}
		if (rx_position != state->rx_queue_count || tx_position != state->tx_queue_count) {
			return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
				    "DPDK queue operation publication is incomplete");
		}
		for (uint32_t index = 0; index < state->port_count; ++index) {
			auto &port = state->ports[index];
			// TAP shares one native file descriptor between each RX/TX pair.
			// Only authored directions publish packet operations. A missing native
			// counterpart uses the declared side's queue ID and descriptor bound.
			// TAP releases accepted TX buffers synchronously, so its unused RX
			// counterpart fits the TX descriptor reserve already charged to every
			// accepted domain; the first canonical domain supplies that pool.
			for (std::size_t queue = port.rx_queue_count; queue < port.native_rx_queues.size(); ++queue) {
				port.native_rx_queues[queue] = port.native_tx_queues[queue];
			}
			for (std::size_t queue = port.tx_queue_count; queue < port.native_tx_queues.size(); ++queue) {
				port.native_tx_queues[queue] = port.native_rx_queues[queue];
			}
		}

		// Complete every allocation and capability check before this owner crosses
		// the first foreign call that establishes configured ethdev ownership.
		auto candidate = std::unique_ptr<dpdk_io_driver>(new dpdk_io_driver(std::move(state)));
		candidate->operations_.io_driver_index = facts.io_driver_index;
		for (uint32_t port_index = 0; port_index < candidate->state_->port_count; ++port_index) {
			auto &port = candidate->state_->ports[port_index];
			if (api.configure(
				    api.state, port.physical_port, static_cast<uint16_t>(port.native_rx_queues.size()),
				    static_cast<uint16_t>(port.native_tx_queues.size()), &port.configuration) != 0) {
				return fail_port(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
						 port.physical_port, "ethdev configuration failed");
			}
			// Claim immediately: every later error must close this port before any
			// dependent storage domain can retire.
			port.configured = true;
			if (api.set_mtu(api.state, port.physical_port, port.mtu) != 0) {
				return fail_port(KINETUM_PROVIDER_STATUS_FAILED_PRECONDITION, diagnostic,
						 port.physical_port, "MTU setup failed");
			}
			// Native queue order fixes TAP's kernel file-descriptor queue indices.
			for (std::size_t index = 0; index < port.native_rx_queues.size(); ++index) {
				const auto &queue = port.native_rx_queues[index];
				if (api.setup_rx_queue(api.state, port.physical_port, static_cast<uint16_t>(index),
						       queue.descriptors,
						       static_cast<unsigned int>(queue.storage->host_numa_node()),
						       &port.rx_configuration, queue.storage->native_pool()) != 0) {
					return fail_port(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
							 port.physical_port, "RX queue setup failed");
				}
			}
			for (std::size_t index = 0; index < port.native_tx_queues.size(); ++index) {
				const auto &queue = port.native_tx_queues[index];
				if (api.setup_tx_queue(api.state, port.physical_port, static_cast<uint16_t>(index),
						       queue.descriptors,
						       static_cast<unsigned int>(queue.storage->host_numa_node()),
						       &port.tx_configuration) != 0) {
					return fail_port(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
							 port.physical_port, "TX queue setup failed");
				}
			}
		}
		if (!kinetum_provider_io_driver_operations_are_valid(&candidate->operations_)) {
			return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
				    "DPDK driver produced an invalid operation record");
		}
		output = std::move(candidate);
		component_support::write_diagnostic(diagnostic, std::string_view{});
		return KINETUM_PROVIDER_STATUS_OK;
	} catch (const std::bad_alloc &) {
		return fail(KINETUM_PROVIDER_STATUS_RESOURCE_EXHAUSTED, diagnostic,
			    "DPDK driver host-state allocation failed");
	} catch (...) {
		return fail(KINETUM_PROVIDER_STATUS_IMPLEMENTATION_ERROR, diagnostic,
			    "DPDK driver construction raised an unexpected failure");
	}
}

const kinetum_provider_io_driver_operations &dpdk_io_driver::operations() const noexcept
{
	return operations_;
}

kinetum_packet_rx_burst_result dpdk_io_driver::receive_burst_(void *state, kinetum_packet_record **records,
							      uint16_t capacity) noexcept
{
	const auto *queue = static_cast<const implementation::rx_queue *>(state);
	if (queue == nullptr || queue->storage == nullptr || records == nullptr) {
		return {};
	}
	std::array<rte_mbuf *, MAX_RX_BURST> native;
	const uint16_t received = queue->receive(native.data(), capacity);
	uint16_t published = 0;
	for (uint16_t index = 0; index < received; ++index) {
		auto *mbuf = native[index];
		if (mbuf == nullptr) {
			std::terminate();
		}
		if (!dp::dpdk_packet_is_contiguous(*mbuf) || rte_pktmbuf_pkt_len(mbuf) == 0 ||
		    rte_pktmbuf_pkt_len(mbuf) > queue->storage->operations().maximum_packet_length) {
			rte_pktmbuf_free(mbuf);
			continue;
		}
		auto *record = dp::initialize_dpdk_packet_record(mbuf, queue->storage->operations());
		if (record == nullptr) {
			std::terminate();
		}
		record->metadata.ingress_port = queue->logical_port;
		records[published++] = record;
	}
	return {.transferred_count = published, .rejected_count = static_cast<uint16_t>(received - published)};
}

namespace
{
/** @param mbuf Live native header. @param maximum Admitted domain length ceiling.
 * @return Whether one complete nonempty range fits its actual backing room.
 */
bool valid_native_range(const rte_mbuf &mbuf, uint32_t maximum) noexcept
{
	return dp::dpdk_packet_is_contiguous(mbuf) && dp::dpdk_packet_range_is_valid(mbuf) && mbuf.data_len != 0u &&
	       mbuf.data_len <= maximum;
}
/** @param storage Admitted original owner. @param view Saved handle and range. @return The exact live mbuf or null. */
rte_mbuf *native_buffer(const dpdk_packet_storage &storage, const kinetum_packet_native_view &view) noexcept
{
	auto *mbuf = static_cast<rte_mbuf *>(view.handle);
	if (mbuf == nullptr || view.data_start == nullptr || view.length == 0u || view.reserved != 0u ||
	    mbuf->pool != storage.native_pool() ||
	    !valid_native_range(*mbuf, storage.operations().maximum_packet_length) ||
	    rte_pktmbuf_pkt_len(mbuf) != view.length || rte_pktmbuf_mtod(mbuf, const void *) != view.data_start) {
		return nullptr;
	}
	return mbuf;
}
}  // namespace

kinetum_packet_rx_burst_result dpdk_io_driver::receive_native_(void *state, kinetum_packet_native_view *views,
							       uint16_t capacity) noexcept
{
	const auto *queue = static_cast<const implementation::rx_queue *>(state);
	if (queue == nullptr || queue->storage == nullptr || views == nullptr) {
		std::terminate();
	}
	std::array<rte_mbuf *, MAX_RX_BURST> native;
	const auto count = queue->receive(native.data(), capacity);
	uint16_t transferred = 0u;
	for (uint16_t index = 0u; index < count; ++index) {
		auto *mbuf = native[index];
		if (mbuf == nullptr || mbuf->pool != queue->storage->native_pool()) {
			std::terminate();
		}
		const auto length = rte_pktmbuf_pkt_len(mbuf);
		if (!valid_native_range(*mbuf, queue->storage->operations().maximum_packet_length)) {
			rte_pktmbuf_free(mbuf);
			continue;
		}
		views[transferred++] = {mbuf, rte_pktmbuf_mtod(mbuf, const void *), length, 0u};
	}
	return {transferred, static_cast<uint16_t>(count - transferred)};
}

uint8_t dpdk_packet_storage::map_writable_(void *state, const kinetum_packet_native_view *views, uint16_t count,
					   uint8_t **bytes) noexcept
{
	const auto *storage = static_cast<const dpdk_packet_storage *>(state);
	if (storage == nullptr || views == nullptr || bytes == nullptr || count == 0 || count > MAX_BURST) {
		return 0u;
	}
	for (uint16_t index = 0; index < count; ++index) {
		auto *buffer = native_buffer(*storage, views[index]);
		if (buffer == nullptr) {
			return 0u;
		}
		bytes[index] = rte_pktmbuf_mtod(buffer, uint8_t *);
	}
	return 1u;
}

uint8_t dpdk_packet_storage::verify_native_(void *state, const kinetum_packet_native_view *views,
					    uint16_t count) noexcept
{
	const auto *storage = static_cast<const dpdk_packet_storage *>(state);
	if (storage == nullptr || views == nullptr || count > MAX_BURST) {
		return 0u;
	}
	std::array<rte_mbuf *, MAX_BURST> buffers;
	for (uint16_t index = 0u; index < count; ++index) {
		buffers[index] = native_buffer(*storage, views[index]);
		if (buffers[index] == nullptr) {
			return 0u;
		}
	}
	const auto end = buffers.begin() + count;
	std::sort(buffers.begin(), end, std::less<rte_mbuf *>{});
	return std::adjacent_find(buffers.begin(), end) == end ? 1u : 0u;
}

void dpdk_packet_storage::release_native_(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
{
	const auto *storage = static_cast<const dpdk_packet_storage *>(state);
	if (storage == nullptr || views == nullptr || count > MAX_BURST) {
		std::terminate();
	}
	std::array<rte_mbuf *, MAX_BURST> buffers;
	for (uint16_t index = 0u; index < count; ++index) {
		// The synchronous owner has verified this exact suffix before any reclamation.
		buffers[index] = static_cast<rte_mbuf *>(views[index].handle);
	}
	rte_pktmbuf_free_bulk(buffers.data(), count);
}

uint16_t dpdk_io_driver::transmit_native_(void *state, const kinetum_packet_native_view *views, uint16_t count) noexcept
{
	const auto *queue = static_cast<const implementation::tx_queue *>(state);
	if (queue == nullptr || queue->sole_storage == nullptr || views == nullptr || count > MAX_BURST) {
		std::terminate();
	}
	std::array<rte_mbuf *, MAX_BURST> buffers;
	uint16_t valid = 0u;
	while (valid < count) {
		buffers[valid] = native_buffer(*queue->sole_storage, views[valid]);
		if (buffers[valid] == nullptr) {
			break;
		}
		++valid;
	}
	return queue->submit(buffers.data(), valid);
}

uint16_t dpdk_io_driver::transmit_burst_(void *state, kinetum_packet_record *const *records, uint16_t count) noexcept
{
	auto *queue = static_cast<implementation::tx_queue *>(state);
	if (count == 0) {
		return 0;
	}
	if (queue == nullptr || queue->storage_by_domain.empty() || records == nullptr || count > MAX_BURST) {
		std::terminate();
	}
	const uint16_t attempted = count;
	std::array<rte_mbuf *, common::runtime_sizing::PACKET_MAX_BURST_SIZE> native;
	uint16_t valid_prefix = 0;
	const auto collect = [&]<bool single_domain>() noexcept {
		constexpr uint16_t LOOKAHEAD = 4u;
		for (; valid_prefix < attempted; ++valid_prefix) {
			if constexpr (single_domain) {
				if (valid_prefix + LOOKAHEAD < attempted) {
					const auto *ahead = records[valid_prefix + LOOKAHEAD];
					if (ahead != nullptr &&
					    ahead->storage.operations == &queue->sole_storage->operations()) {
						auto *mbuf = static_cast<rte_mbuf *>(ahead->storage.native_handle);
						if (mbuf != nullptr && dp::dpdk_packet_record(mbuf) == ahead) {
							KINETUM_PREFETCH_L1(mbuf);
							KINETUM_PREFETCH_L1(static_cast<const void *>(&mbuf->next));
						}
					}
				}
			}
			const auto *record = records[valid_prefix];
			if (record == nullptr) {
				break;
			}
			const auto *storage = queue->sole_storage;
			if constexpr (!single_domain) {
				if (record->storage.domain_index >= queue->storage_by_domain.size()) {
					break;
				}
				storage = queue->storage_by_domain[record->storage.domain_index];
			}
			auto *mbuf = storage != nullptr ? record_buffer(record, *storage) : nullptr;
			if (mbuf == nullptr) {
				break;
			}
			native[valid_prefix] = mbuf;
		}
	};
	if (queue->sole_storage != nullptr) {
		collect.template operator()<true>();
	} else {
		collect.template operator()<false>();
	}
	return queue->submit(native.data(), valid_prefix);
}

void dpdk_io_driver::flush_(void *state) noexcept
{
	if (state == nullptr) {
		std::terminate();
	}
}

uint8_t dpdk_io_driver::maybe_flush_(void *state) noexcept
{
	if (state == nullptr) {
		std::terminate();
	}
	return 0;
}

}  // namespace kinetum::provider::dpdk_component
