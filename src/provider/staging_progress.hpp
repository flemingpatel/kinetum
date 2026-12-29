// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file staging_progress.hpp
 * @brief Compile bounded admission reserves across storage copies and shared DATA queues.
 * @author Fleming Patel
 *
 * A position records where execution can resume. Its resource identifies
 * the slots it holds. Several positions can hold the same resource. Each
 * directed FIFO shares one position across all admissible head domains.
 * Both traversals are iterative, with linear work and space in the expanded
 * graph. No compiler object is retained by a running worker.
 */

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include "src/common/runtime_sizing.hpp"
#include "src/common/status.hpp"

namespace kinetum::provider
{

/** @brief Cold, single-use dependency graph for one compiled deployment. */
class staging_progress final {
    public:
	/** @return Resource index for one worker's domain staging or one shared FIFO. */
	[[nodiscard]] std::size_t add_resource()
	{
		resources_.emplace_back();
		return resources_.size() - 1;
	}

	/**
	 * @brief Add one executable continuation in its actual resource.
	 * @param resource Index returned by add_resource().
	 * @return Dense continuation index.
	 */
	[[nodiscard]] std::size_t add_position(std::size_t resource)
	{
		positions_.push_back(position{resource, {}, 0, 0});
		return positions_.size() - 1;
	}

	/**
	 * @brief Record one possible continuation, preserving all FIFO head alternatives.
	 * @param from Source position retaining its slot.
	 * @param to Destination position.
	 * @param acquire Charge a new slot. A FIFO charges on entry only.
	 */
	void link(std::size_t from, std::size_t to, bool acquire)
	{
		auto &src = positions_[from];
		auto &dst = positions_[to];
		++src.remaining;
		dst.prior.push_back({from, acquire});
		resources_[src.resource].next.push_back(dst.resource);
		resources_[dst.resource].prior.push_back(src.resource);
	}

	/** @return OK when each position has a finite maximum internal acquisition count. */
	[[nodiscard]] common::status compile()
	{
		label_components_();
		std::vector<std::size_t> ready;
		for (std::size_t i = 0; i < positions_.size(); ++i) {
			if (positions_[i].remaining == 0) {
				ready.push_back(i);
			}
		}
		for (std::size_t i = 0; i < ready.size(); ++i) {
			const auto &next = positions_[ready[i]];
			auto &resource = resources_[next.resource];
			resource.height = std::max(resource.height, next.rank);
			for (const auto &[index, acquire] : next.prior) {
				auto &src = positions_[index];
				if (resources_[src.resource].component == resource.component) {
					if (acquire && next.rank == UINT32_MAX) {
						return common::status::invalid_argument(
							"staging rank exceeds capacity domain");
					}
					src.rank = std::max(src.rank, next.rank + static_cast<uint32_t>(acquire));
				}
				if (--src.remaining == 0) {
					ready.push_back(index);
				}
			}
		}
		if (ready.size() != positions_.size()) {
			return common::status::invalid_argument("cyclic staging continuation");
		}
		return common::status::ok();
	}

	/** @brief A staging admission and the binding it populates after the rank pass. */
	struct admission {
		std::size_t index;  ///< Compiled position.
		uint32_t capacity;  ///< Capacity of each role.
		uint32_t &slots;    ///< Protected count in the immutable deployment artifact.
	};

	/**
	 * @brief Convert a completed rank to a protected slot count.
	 * @param request Binding for the selected position and its staging capacity.
	 * @return False if the role cannot admit at least one highest-rank packet.
	 */
	[[nodiscard]] bool reserve(admission request) const noexcept
	{
		const auto &p = positions_[request.index];
		const auto capacity = request.capacity;
		const uint32_t height = resources_[p.resource].height;
		if (capacity <= height) {
			return false;
		}
		const auto unit = height == 0u ? 0u :
						 std::min<uint32_t>(common::runtime_sizing::PACKET_MAX_BURST_SIZE,
								    (capacity - 1u) / height);
		request.slots = unit * p.rank;
		return true;
	}

    private:
	/** @brief A continuation and its incremental acquisition cost. */
	struct predecessor {
		std::size_t index;  ///< Predecessor position.
		bool acquire;	    ///< True when the predecessor must reserve another slot.
	};
	/** @brief Intrinsic state of one execution position. */
	struct position {
		std::size_t resource;		 ///< Worker-local staging or shared FIFO.
		std::vector<predecessor> prior;	 ///< Executable predecessors.
		std::size_t remaining;		 ///< Successors awaiting resolution.
		uint32_t rank;			 ///< Outstanding internal acquisitions on the longest path.
	};
	/** @brief Physical wait vertex distinct from its executable positions. */
	struct resource_node {
		std::vector<std::size_t> next;	  ///< Resources this vertex can wait for.
		std::vector<std::size_t> prior;	  ///< Resources that can wait here.
		std::size_t component{SIZE_MAX};  ///< Strongly connected resource set.
		uint32_t height{0};		  ///< Largest rank using this resource.
	};

	/** @brief Label mutually reachable resources by two explicit depth-first walks. */
	void label_components_()
	{
		/** @brief Suspended depth-first traversal of one resource. */
		struct cursor {
			std::size_t node;  ///< Resource currently being visited.
			std::size_t edge;  ///< Next outgoing edge to explore.
		};
		std::vector<uint8_t> seen(resources_.size());
		std::vector<std::size_t> order;
		std::vector<cursor> walk;
		for (std::size_t i = 0; i < resources_.size(); ++i) {
			if (seen[i]) {
				continue;
			}
			seen[i] = 1;
			walk.push_back({i, 0});
			while (!walk.empty()) {
				auto &step = walk.back();
				const auto &edges = resources_[step.node].next;
				if (step.edge == edges.size()) {
					order.push_back(step.node);
					walk.pop_back();
					continue;
				}
				const auto target = edges[step.edge++];
				if (!seen[target]) {
					seen[target] = 1;
					walk.push_back({target, 0});
				}
			}
		}
		std::vector<std::size_t> stack;
		for (auto it = order.rbegin(); it != order.rend(); ++it) {
			if (resources_[*it].component != SIZE_MAX) {
				continue;
			}
			resources_[*it].component = *it;
			stack.push_back(*it);
			while (!stack.empty()) {
				const auto node = stack.back();
				stack.pop_back();
				for (const auto parent : resources_[node].prior) {
					if (resources_[parent].component == SIZE_MAX) {
						resources_[parent].component = *it;
						stack.push_back(parent);
					}
				}
			}
		}
	}

	std::vector<resource_node> resources_;	///< Staging per worker and storage domain, plus shared queues.
	std::vector<position> positions_;	///< Executable states after index normalization.
};

}  // namespace kinetum::provider
