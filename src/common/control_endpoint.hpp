// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file control_endpoint.hpp
 * @brief Cold-path control endpoint and credential selection.
 * @author Fleming Patel
 */

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include "src/common/tls.hpp"

namespace kinetum::common
{
inline constexpr char CP_SOCKET_ENDPOINT[] = "unix:/run/kinetum/cp/operator.sock";  ///< Operator socket.
inline constexpr char DP_SOCKET_ENDPOINT[] = "unix:/run/kinetum/dp/service.sock";   ///< Private DP socket.

/** @brief Control service whose transport and permissions apply. */
enum class control_role : uint8_t {
	CP,  ///< Local operator or authenticated remote administration.
	DP,  ///< Private service-owner control.
};

/** @brief TCP address and local credential paths for mutual TLS. */
struct network_control_endpoint {
	std::string address;	      ///< Numeric bind address or client DNS name/IP, with port.
	tls_identity_paths identity;  ///< Local identity and trusted peer issuers.
	/**
	 * @param listener Require a numeric bind address and permit explicit wildcards.
	 * @return Admission result for the address and all credential paths.
	 */
	[[nodiscard]] status validate(bool listener) const;
};

/** @brief Immutable choices passed to CP on each supervised launch. */
struct control_listeners {
	std::string local{CP_SOCKET_ENDPOINT};		  ///< Always-present operator socket.
	std::optional<network_control_endpoint> network;  ///< Additional mTLS listener.
};

/** @brief One exact client destination. A local path carries no TLS material. */
using control_target = std::variant<std::filesystem::path, network_control_endpoint>;

/**
 * @param endpoint Exact Unix endpoint supplied by the caller.
 * @return Absolute validated socket pathname, with the gRPC prefix removed.
 */
[[nodiscard]] status_or<std::filesystem::path> control_socket_path(std::string_view endpoint);
/**
 * @param listeners Final addresses and credentials selected for CP.
 * @param dp_endpoint Private DP socket in a distinct role directory.
 * @return Admission status for complete local and optional network server settings.
 */
[[nodiscard]] status validate_control_listeners(const control_listeners &listeners, std::string_view dp_endpoint);
/**
 * @param endpoint Local pathname URI or an explicit TCP destination.
 * @param role Service selected by the command.
 * @param identity Optional mutual-TLS paths for network access.
 * @return One typed client destination, or the rejected endpoint/credential relation.
 */
[[nodiscard]] status_or<control_target> select_control_target(std::string_view endpoint, control_role role,
							      tls_identity_paths identity);

/** @brief Parse the shared CP access options in either the supervisor or the server. */
class control_access_arguments final {
    public:
	/**
	 * @param index Current argument, advanced over an accepted value.
	 * @param argc Argument count.
	 * @param argv Process argument vector.
	 * @param listen_option Listener spelling for this binary.
	 * @param dp_option DP endpoint spelling for this binary.
	 * @return Whether this option was consumed, or a duplicate/value error.
	 */
	[[nodiscard]] status_or<bool> consume(int &index, int argc, char **argv, std::string_view listen_option,
					      std::string_view dp_option);
	/** @return Validated listener addresses and credential paths for CP. */
	[[nodiscard]] status_or<control_listeners> listeners() const;
	/** @return Admitted DP socket or its compiled default. */
	[[nodiscard]] std::string dp_endpoint() const
	{
		return dp_.value_or(DP_SOCKET_ENDPOINT);
	}

    private:
	std::optional<std::string> local_;    ///< Explicit Unix occurrence.
	std::optional<std::string> network_;  ///< Explicit TCP occurrence.
	std::optional<std::string> dp_;	      ///< Explicit backchannel occurrence.
	tls_identity_paths identity_;	      ///< Paths for the TCP occurrence only.
};
}  // namespace kinetum::common
