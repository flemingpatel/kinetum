// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file control_endpoint.cpp
 * @brief Validate control listener and client endpoint choices.
 * @author Fleming Patel
 */

#include "src/common/control_endpoint.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>

#include <arpa/inet.h>
#include <sys/un.h>

namespace kinetum::common
{
namespace
{
/**
 * @brief Check DNS label lengths and ASCII hostname syntax.
 * @param host Unbracketed client hostname.
 * @return True for a DNS name.
 */
bool dns_host(std::string_view host)
{
	if (host.empty() || host.size() > 253) {
		return false;
	}
	bool alphabetic = false;
	while (!host.empty()) {
		const auto end = host.find('.');
		const auto label = host.substr(0, end);
		if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') {
			return false;
		}
		for (const char c : label) {
			if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
				alphabetic = true;
			} else if ((c < '0' || c > '9') && c != '-') {
				return false;
			}
		}
		if (end == std::string_view::npos) {
			break;
		}
		host.remove_prefix(end + 1);
	}
	return alphabetic;
}

/**
 * @brief Validate a literal bind address or a hostname-verified client target.
 * @param endpoint Host and port as supplied.
 * @param listener Require a numeric bind address and allow explicit wildcard addresses.
 * @return Admission status.
 */
status network_address(std::string_view endpoint, bool listener)
{
	const auto colon = endpoint.rfind(':');
	if (colon == std::string_view::npos || endpoint.find('\0') != std::string_view::npos) {
		return status::invalid_argument("network control endpoint requires an address and port");
	}
	const auto port = endpoint.substr(colon + 1);
	uint16_t number = 0;
	const auto parsed = std::from_chars(port.data(), port.data() + port.size(), number);
	if (parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() || number == 0) {
		return status::invalid_argument("control port must be in 1..65535");
	}
	const auto host = endpoint.substr(0, colon);
	if (host.starts_with('[') && host.ends_with(']')) {
		in6_addr ip{};
		if (::inet_pton(AF_INET6, std::string(host.substr(1, host.size() - 2)).c_str(), &ip) == 1 &&
		    (listener || !IN6_IS_ADDR_UNSPECIFIED(&ip))) {
			return status::ok();
		}
	} else {
		const std::string name(host);
		in_addr ip{};
		if (::inet_pton(AF_INET, name.c_str(), &ip) == 1) {
			if (listener || ip.s_addr != INADDR_ANY) {
				return status::ok();
			}
		} else if (!listener && dns_host(host) && ::inet_aton(name.c_str(), &ip) == 0) {
			return status::ok();
		}
	}
	return status::invalid_argument("invalid network control address");
}
}  // namespace

status_or<std::filesystem::path> control_socket_path(std::string_view endpoint)
{
	if (!endpoint.starts_with("unix:/")) {
		return status::invalid_argument("control socket requires unix:/absolute/path");
	}
	const auto path = endpoint.substr(5);
	std::filesystem::path exact(path);
	if (path.size() >= sizeof(sockaddr_un::sun_path) || path.find("//") != std::string_view::npos ||
	    path.find_first_of("%?#") != std::string_view::npos ||
	    std::any_of(path.begin(), path.end(), [](unsigned char c) { return c < 0x20 || c == 0x7f; }) ||
	    exact.lexically_normal().native() != path || exact.filename().empty() || exact.parent_path() == "/") {
		return status::invalid_argument("invalid control socket pathname");
	}
	return exact;
}

status network_control_endpoint::validate(bool listener) const
{
	auto valid = network_address(address, listener);
	if (!valid.is_ok()) {
		return valid;
	}
	return identity.validate();
}

status validate_control_listeners(const control_listeners &listeners, std::string_view dp_endpoint)
{
	auto local = control_socket_path(listeners.local);
	if (!local.is_ok()) {
		return local.error();
	}
	auto dp = control_socket_path(dp_endpoint);
	if (!dp.is_ok()) {
		return dp.error();
	}
	if (local->parent_path() == dp->parent_path()) {
		return status::invalid_argument("CP and DP require distinct role directories");
	}
	if (!listeners.network) {
		return status::ok();
	}
	return listeners.network->validate(true);
}

status_or<control_target> select_control_target(std::string_view endpoint, control_role role,
						tls_identity_paths identity)
{
	if (role == control_role::DP || endpoint.starts_with("unix:/")) {
		auto path = control_socket_path(endpoint);
		if (!path.is_ok()) {
			return path.error();
		}
		if (identity.requested()) {
			return status::invalid_argument("local control sockets take no TLS arguments");
		}
		return control_target(std::move(*path));
	}
	network_control_endpoint network{std::string(endpoint), std::move(identity)};
	const auto valid = network.validate(false);
	if (!valid.is_ok()) {
		return valid;
	}
	return control_target(std::move(network));
}

status_or<bool> control_access_arguments::consume(int &index, int argc, char **argv, std::string_view listen_option,
						  std::string_view dp_option)
{
	const std::string_view arg(argv[index]);
	if (arg != listen_option && arg != dp_option) {
		return identity_.consume(index, argc, argv);
	}
	if (index + 1 >= argc) {
		return status::invalid_argument("missing control endpoint");
	}
	const std::string_view address(argv[++index]);
	const bool local = arg == dp_option || address.starts_with("unix:");
	auto &slot = arg == dp_option ? dp_ : (local ? local_ : network_);
	if (slot) {
		return status::invalid_argument("duplicate control endpoint");
	}
	if (local) {
		auto path = control_socket_path(address);
		if (!path.is_ok()) {
			return path.error();
		}
	} else {
		auto valid = network_address(address, true);
		if (!valid.is_ok()) {
			return valid;
		}
	}
	slot = address;
	return true;
}

status_or<control_listeners> control_access_arguments::listeners() const
{
	control_listeners result{local_.value_or(CP_SOCKET_ENDPOINT), std::nullopt};
	if (network_) {
		result.network = network_control_endpoint{*network_, identity_};
	} else if (identity_.requested()) {
		return status::invalid_argument("TLS paths require a network CP listener");
	}
	const auto valid = validate_control_listeners(result, dp_endpoint());
	if (!valid.is_ok()) {
		return valid;
	}
	return result;
}
}  // namespace kinetum::common
