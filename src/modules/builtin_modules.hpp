// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file builtin_modules.hpp
 * @brief Immutable declarations shared by built-in images and cold deployment tools.
 * @author Fleming Patel
 */

#include <array>
#include <cstdint>
#include <string_view>

namespace kinetum::modules
{

/** @brief Facts available without opening a module image or interpreting its policy. */
struct builtin_module {
	const char *id;	       ///< Exact registered descriptor identity.
	const char *filename;  ///< Installed image basename.
	uint64_t weight;       ///< Relative planning cost absent an authored override.
	bool requires_ipv4;    ///< All packet predecessors require a parsed IPv4 view.
};

/** ACL module declaration. */
inline constexpr builtin_module ACL{"kinetum.acl", "libkinetum_acl.so", 3, true};
/** NAT44 module declaration. */
inline constexpr builtin_module NAT44{"kinetum.nat44", "libkinetum_nat44.so", 4, true};
/** QoS module declaration. */
inline constexpr builtin_module QOS{"kinetum.qos", "libkinetum_qos.so", 3, true};

/**
 * @brief Look up module-provided deployment facts.
 * @param id Exact logical module ID.
 * @return Static declaration, or null for an unregistered identity.
 */
[[nodiscard]] inline constexpr const builtin_module *find_builtin(std::string_view id) noexcept
{
	for (const auto *module : std::array{&ACL, &NAT44, &QOS}) {
		if (id == module->id) {
			return module;
		}
	}
	return nullptr;
}

}  // namespace kinetum::modules
