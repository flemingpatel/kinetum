// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file receive_affinity_binding.hpp
 * @brief Bind provider queue queries to exact stage owners before worker publication.
 * @author Fleming Patel
 */

#include <cstdint>
#include <exception>
#include <span>
#include <vector>

#include <kinetum/kinetum_sdk.h>
#include "src/common/status.hpp"
#include "src/provider/compiled_provider_topology.hpp"
#include "src/provider/provider_component_abi.h"

namespace kinetum::dp
{

/** @brief One non-relocatable generation of immutable receive views. */
class receive_affinity_binding final {
    public:
	/** @brief Create one unbound view at its permanent address. */
	receive_affinity_binding() = default;
	/** @brief Published views identify this exact binding. */
	receive_affinity_binding(const receive_affinity_binding &) = delete;
	/** @brief Live views cannot be replaced. */
	receive_affinity_binding &operator=(const receive_affinity_binding &) = delete;

	/**
	 * @brief Prepare this stage's view without publishing it to any context.
	 * @param request Complete compact queue and context map.
	 * @param queries Generation's resolved operations, indexed by compiled port.
	 * @return OK after all inputs have exact provider operations.
	 */
	[[nodiscard]] common::status bind(const provider::compiled_receive_affinity &request,
					  std::span<const kinetum_provider_receive_query> queries)
	{
		if (!inputs_.empty()) {
			return common::status::failed_precondition("receive view is already bound");
		}
		if (request.reference_input >= request.inputs.size() || request.inputs.size() > UINT32_MAX ||
		    request.contexts.empty()) {
			return common::status::invalid_argument("invalid receive reference or context population");
		}
		std::vector<input_binding> prepared;
		prepared.reserve(request.inputs.size());
		for (const auto &source : request.inputs) {
			if (source.port_index >= queries.size() || source.locations.size() != request.contexts.size()) {
				return common::status::invalid_argument("incomplete receive input");
			}
			const auto &query = queries[source.port_index];
			if (query.queue == nullptr || query.state == nullptr) {
				return common::status::failed_precondition("incomplete receive query");
			}
			prepared.push_back({query, source.locations});
		}
		inputs_.swap(prepared);
		view_ = {this, locate_, static_cast<uint32_t>(inputs_.size()), request.reference_input};
		return common::status::ok();
	}

	/** @return Immutable stage view borrowed by the admitted contexts. */
	[[nodiscard]] const kinetum_receive_affinity &view() const noexcept
	{
		return view_;
	}

    private:
	/** @brief Pre-resolved driver operation and its exhaustive queue projection. */
	struct input_binding {
		kinetum_provider_receive_query query;				 ///< Borrowed driver state.
		std::span<const provider::compiled_receive_location> locations;	 ///< Compact queue order.
	};

	/**
	 * @brief Resolve one immutable hypothetical arrival without a registry lookup.
	 * @param state Generation-owned binding.
	 * @param input Compact input within this stage.
	 * @param tuple Borrowed host-order transport fields.
	 * @return Selected context and locality, or an explicit unknown result.
	 */
	static kinetum_receive_location locate_(const void *state, uint32_t input,
						const kinetum_flow_tuple4 *tuple) noexcept
	{
		constexpr kinetum_receive_location UNKNOWN{UINT32_MAX, 0u};
		if (state == nullptr) {
			std::terminate();
		}
		const auto &self = *static_cast<const receive_affinity_binding *>(state);
		if (tuple == nullptr || input >= self.inputs_.size()) {
			return UNKNOWN;
		}
		const auto &route = self.inputs_[input];
		const auto queue = route.query.queue(route.query.state, tuple->src_ip, tuple->dst_ip, tuple->src_port,
						     tuple->dst_port, tuple->protocol);
		if (queue == UINT32_MAX) {
			return UNKNOWN;
		}
		if (queue >= route.locations.size()) {
			std::terminate();
		}
		const auto &location = route.locations[queue];
		return {location.context, static_cast<uint32_t>(location.on_receiver)};
	}

	std::vector<input_binding> inputs_;  ///< Frozen before view publication.
	kinetum_receive_affinity view_{};    ///< Shared by every lane of the selected stage.
};

}  // namespace kinetum::dp
