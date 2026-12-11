// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file unique_fd.hpp
 * @brief Sole ownership of a POSIX descriptor.
 * @author Fleming Patel
 */

#include <utility>

#include <unistd.h>

namespace kinetum::common
{
/** @brief Close the descriptor unless ownership is explicitly transferred. */
class unique_fd {
    public:
	/**
	 * @brief Adopt a descriptor, or construct an empty owner.
	 * @param descriptor Descriptor transferred to this object, or -1.
	 */
	explicit unique_fd(int descriptor = -1) noexcept
		: descriptor_(descriptor)
	{
	}
	/** @brief Close the owned descriptor. */
	~unique_fd()
	{
		if (descriptor_ >= 0) {
			(void)::close(descriptor_);
		}
	}
	/** @brief Prevent copying descriptor ownership. */
	unique_fd(const unique_fd &) = delete;
	/** @brief Prevent assignment from a borrowed owner. */
	unique_fd &operator=(const unique_fd &) = delete;
	/**
	 * @brief Move the descriptor out of the source.
	 * @param other Previous sole owner.
	 */
	unique_fd(unique_fd &&other) noexcept
		: descriptor_(other.release())
	{
	}
	/**
	 * @brief Adopt the source and close the old descriptor. Self-move retains ownership.
	 * @param other Previous sole owner.
	 * @return The updated owner.
	 */
	unique_fd &operator=(unique_fd &&other) noexcept
	{
		unique_fd incoming(std::move(other));
		std::swap(descriptor_, incoming.descriptor_);
		return *this;
	}
	/** @return Borrowed descriptor, or -1. */
	[[nodiscard]] int get() const noexcept
	{
		return descriptor_;
	}
	/** @return Descriptor transferred to the caller. */
	[[nodiscard]] int release() noexcept
	{
		return std::exchange(descriptor_, -1);
	}

    private:
	int descriptor_;  ///< Owned descriptor.
};
}  // namespace kinetum::common
