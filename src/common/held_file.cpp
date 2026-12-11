// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file held_file.cpp
 * @brief Symlink-free held-descriptor artifact admission implementation.
 * @author Fleming Patel
 */

#include "src/common/held_file.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <new>
#include <string>
#include <string_view>
#include <utility>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "src/common/sha256.hpp"

namespace kinetum::common
{
namespace
{

/** @brief Fixed descriptor-read chunk size. */
constexpr std::size_t HELD_FILE_IO_CHUNK_BYTES = std::size_t{64} * 1024u;

/**
 * @brief Map one errno value to the platform status taxonomy.
 *
 * @param error Captured errno.
 * @param action Stable failed operation.
 * @param path Exact artifact path.
 * @return Detailed non-OK status.
 */
status descriptor_error(int error, std::string action, const std::filesystem::path &path)
{
	status_code code = status_code::INTERNAL_ERROR;
	if (error == ENOENT) {
		code = status_code::NOT_FOUND;
	} else if (error == EACCES || error == EPERM) {
		code = status_code::PERMISSION_DENIED;
	} else if (error == ENOTDIR || error == ELOOP) {
		code = status_code::FAILED_PRECONDITION;
	}
	return status(code, std::move(action), path.string() + ": " + std::strerror(error));
}

/**
 * @brief Compare metadata that must remain stable while hashing.
 *
 * @param before Metadata sampled before hashing.
 * @param after Metadata sampled after hashing.
 * @return true only when identity, size, mode, ownership, and timestamps agree.
 */
bool stable_file_metadata(const struct stat &before, const struct stat &after) noexcept
{
	return before.st_dev == after.st_dev && before.st_ino == after.st_ino && before.st_mode == after.st_mode &&
	       before.st_uid == after.st_uid && before.st_gid == after.st_gid && before.st_nlink == after.st_nlink &&
	       before.st_size == after.st_size && before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
	       before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
	       before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
}

/**
 * @brief Hash one descriptor without mutating its shared file offset.
 *
 * @param descriptor Open regular-file descriptor.
 * @param maximum Optional caller-supplied upper bound, enforced throughout the read.
 * @return Exact digest and bytes read, or an explicit pread/provider failure.
 */
status_or<held_file_identity> hash_descriptor(int descriptor, std::optional<uint64_t> maximum)
{
	sha256_hasher hasher;
	std::array<uint8_t, HELD_FILE_IO_CHUNK_BYTES> buffer{};
	uint64_t offset = 0;
	for (;;) {
		if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
			return status::resource_exhausted("artifact exceeds representable pread offset");
		}
		const ssize_t count = ::pread(descriptor, buffer.data(), buffer.size(), static_cast<off_t>(offset));
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return status(status_code::INTERNAL_ERROR, "failed to read held artifact",
				      std::strerror(errno));
		}
		if (count == 0) {
			break;
		}
		const auto chunk_size = static_cast<uint64_t>(count);
		if (offset > std::numeric_limits<uint64_t>::max() - chunk_size ||
		    (maximum && offset + chunk_size > *maximum)) {
			return status::resource_exhausted("artifact exceeds its admitted size bound");
		}
		hasher.update(buffer.data(), static_cast<std::size_t>(count));
		offset += chunk_size;
	}

	auto digest_or = hasher.finalize_raw();
	if (!digest_or.is_ok()) {
		return digest_or.error();
	}
	return held_file_identity{std::move(digest_or).value(), offset};
}

// =============================================================================
// Directory traversal and ownership
// =============================================================================

/**
 * @brief Return whether one normalized absolute path is at or below another.
 *
 * @param path Candidate descendant.
 * @param root Candidate ancestor.
 * @return true only when every root component is an exact path prefix.
 */
bool is_at_or_beneath(const std::filesystem::path &path, const std::filesystem::path &root) noexcept
{
	std::string_view path_view(path.native());
	std::string_view root_view(root.native());
	while (root_view.size() > 1u && root_view.back() == '/') {
		root_view.remove_suffix(1u);
	}
	if (root_view == "/") {
		return !path_view.empty() && path_view.front() == '/';
	}
	return path_view.starts_with(root_view) &&
	       (path_view.size() == root_view.size() ||
		(path_view.size() > root_view.size() && path_view[root_view.size()] == '/'));
}

/**
 * @brief Validate one already-open directory against its subtree authority.
 *
 * @param descriptor Exact directory descriptor.
 * @param policy Required owner and forbidden mode bits.
 * @return OK only for an exact trusted directory.
 */
status validate_directory_authority(int descriptor, const held_directory_policy &policy)
{
	struct stat metadata{};
	if (::fstat(descriptor, &metadata) != 0) {
		return status(status_code::INTERNAL_ERROR, "failed to inspect held artifact directory",
			      std::strerror(errno));
	}
	if (!S_ISDIR(metadata.st_mode)) {
		return status::failed_precondition("held artifact path component is not a directory");
	}
	if (static_cast<uint64_t>(metadata.st_uid) != static_cast<uint64_t>(policy.required_owner_uid)) {
		return status::permission_denied(
			"held artifact directory owner does not match the required installation authority");
	}
	if ((static_cast<uint32_t>(metadata.st_mode) & policy.forbidden_mode_bits) != 0u) {
		return status::permission_denied("held artifact directory has forbidden writable permission bits");
	}
	return status::ok();
}

/**
 * @brief Check who can replace entries beneath an already opened directory.
 * @param descriptor Held directory, including the root of the traversal.
 * @param path Path used for diagnostics.
 * @return Ownership decision for a process credential or control socket.
 */
status validate_process_directory(int descriptor, const std::filesystem::path &path)
{
	struct stat metadata{};
	if (::fstat(descriptor, &metadata) != 0) {
		return descriptor_error(errno, "inspect directory", path);
	}
	const bool sticky_root = metadata.st_uid == 0 && (metadata.st_mode & S_ISVTX) != 0;
	if ((metadata.st_uid != 0 && metadata.st_uid != ::geteuid()) ||
	    ((metadata.st_mode & (S_IWGRP | S_IWOTH)) != 0 && !sticky_root)) {
		return status::permission_denied("untrusted control path directory: " + path.string());
	}
	return status::ok();
}

/**
 * @brief Walk a directory by descriptor and apply the requested ownership policy at each component.
 * @param path Exact absolute directory path.
 * @param subtree Optional artifact admission policy for a specific subtree.
 * @param process_owned Require trusted owners and deny untrusted entry replacement.
 * @param final_access Open mode needed on the returned directory descriptor.
 * @return Descriptor for the directory, or the first validation or system error.
 */
status_or<unique_fd> open_directory(const std::filesystem::path &path,
				    const std::optional<held_directory_policy> &subtree, bool process_owned,
				    int final_access)
{
	if (!path.is_absolute() || path.native() != path.lexically_normal().native() ||
	    path.native().find("//") != std::string::npos || path.native().find('\0') != std::string::npos) {
		return status::invalid_argument("directory path must be exact and absolute");
	}
	const int ancestor_access = process_owned ? O_PATH : O_RDONLY;
	unique_fd current(::open("/", O_DIRECTORY | O_CLOEXEC | (path == "/" ? final_access : ancestor_access)));
	if (current.get() < 0) {
		return descriptor_error(errno, "open filesystem root", path);
	}
	std::filesystem::path traversed = "/";
	if (process_owned) {
		auto valid = validate_process_directory(current.get(), traversed);
		if (!valid.is_ok()) {
			return valid;
		}
	}
	for (const auto &component : path.relative_path()) {
		if (component.empty() || component == "." || component == "..") {
			return status::invalid_argument("directory contains a noncanonical component");
		}
		traversed /= component;
		unique_fd next(::openat(current.get(), component.c_str(),
					(traversed == path ? final_access : ancestor_access) | O_DIRECTORY |
						O_NOFOLLOW | O_CLOEXEC));
		if (next.get() < 0) {
			return descriptor_error(errno, "failed symlink-free directory traversal", traversed);
		}
		if (process_owned) {
			auto valid = validate_process_directory(next.get(), traversed);
			if (!valid.is_ok()) {
				return valid;
			}
		}
		if (subtree && is_at_or_beneath(traversed, subtree->root)) {
			const auto admitted = validate_directory_authority(next.get(), *subtree);
			if (!admitted.is_ok()) {
				return admitted;
			}
		}
		current = std::move(next);
	}
	return current;
}
}  // namespace

status_or<unique_fd> open_trusted_directory(const std::filesystem::path &path)
{
	return open_directory(path, std::nullopt, true, O_RDONLY);
}

// =============================================================================
// Held regular files and content verification
// =============================================================================

held_file::held_file(unique_fd descriptor, std::filesystem::path path, held_file_identity identity) noexcept
	: descriptor_(std::move(descriptor))
	, path_(std::move(path))
	, identity_(identity)
{
}

held_file &held_file::operator=(held_file &&other) noexcept
{
	if (this != &other) {
		descriptor_ = std::move(other.descriptor_);
		path_ = std::move(other.path_);
		identity_ = other.identity_;
	}
	return *this;
}

bool held_file::valid() const noexcept
{
	return descriptor_.get() >= 0;
}

int held_file::descriptor() const noexcept
{
	return descriptor_.get();
}

const std::filesystem::path &held_file::path() const noexcept
{
	return path_;
}

const held_file_identity &held_file::identity() const noexcept
{
	return identity_;
}

std::string held_file::proc_descriptor_path() const
{
	if (!valid()) {
		return {};
	}
	return "/proc/self/fd/" + std::to_string(descriptor_.get());
}

status_or<held_file> open_held_regular_file(const std::filesystem::path &path, const held_file_policy &policy)
{
	if (path.native().find('\0') != std::filesystem::path::string_type::npos || path.empty() ||
	    !path.is_absolute() || path != path.lexically_normal()) {
		return status::invalid_argument("held artifact path must be exact, absolute, and lexically normalized");
	}
	if (policy.directories.has_value()) {
		const auto &root = policy.directories->root;
		if (root.native().find('\0') != std::filesystem::path::string_type::npos || root.empty() ||
		    !root.is_absolute() || root != root.lexically_normal() ||
		    !is_at_or_beneath(path.parent_path(), root)) {
			return status::invalid_argument(
				"held artifact directory authority must be one exact ancestor of the file");
		}
	}

	if (path.filename().empty() || path.filename() == "." || path.filename() == "..") {
		return status::invalid_argument("held artifact must name a regular file");
	}
	auto parent = open_directory(path.parent_path(), policy.directories, policy.require_process_ownership,
				     policy.require_process_ownership ? O_PATH : O_RDONLY);
	if (!parent.is_ok()) {
		return parent.error();
	}
	unique_fd artifact(
		::openat(parent->get(), path.filename().c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
	if (artifact.get() < 0) {
		return descriptor_error(errno, "failed symlink-free artifact admission", path);
	}

	struct stat before{};
	if (::fstat(artifact.get(), &before) != 0) {
		return descriptor_error(errno, "failed to inspect held artifact", path);
	}
	if (!S_ISREG(before.st_mode)) {
		return status::failed_precondition("held artifact is not a regular file");
	}
	if (policy.require_process_ownership && before.st_uid != 0 && before.st_uid != ::geteuid()) {
		return status::permission_denied("untrusted control credential owner");
	}
	if (policy.required_owner_uid.has_value() &&
	    static_cast<uint64_t>(before.st_uid) != static_cast<uint64_t>(*policy.required_owner_uid)) {
		return status::permission_denied(
			"held artifact owner does not match the required installation authority");
	}
	if ((static_cast<uint32_t>(before.st_mode) & policy.forbidden_mode_bits) != 0u) {
		return status::permission_denied("held artifact has forbidden writable permission bits");
	}
	if ((static_cast<uint32_t>(before.st_mode) & policy.required_mode_bits) != policy.required_mode_bits) {
		return status::permission_denied("held artifact lacks required permissions");
	}
	if (policy.require_single_link && before.st_nlink != 1) {
		return status::failed_precondition("held artifact must have exactly one filesystem link");
	}
	if (before.st_size < 0) {
		return status::failed_precondition("held artifact reports a negative size");
	}
	if (policy.maximum_size_bytes.has_value() &&
	    static_cast<uint64_t>(before.st_size) > *policy.maximum_size_bytes) {
		return status::resource_exhausted("held artifact exceeds the admission size bound");
	}

	auto identity_or = hash_descriptor(artifact.get(), policy.maximum_size_bytes);
	if (!identity_or.is_ok()) {
		return identity_or.error();
	}

	struct stat after{};
	if (::fstat(artifact.get(), &after) != 0) {
		return descriptor_error(errno, "failed to re-inspect held artifact", path);
	}
	if (!stable_file_metadata(before, after) || static_cast<uint64_t>(after.st_size) != identity_or->size_bytes) {
		return status::failed_precondition("held artifact changed while its identity was computed");
	}

	return held_file(std::move(artifact), path, std::move(identity_or).value());
}

status verify_held_file_identity(const held_file &file, const sha256_digest &expected_sha256,
				 uint64_t expected_size_bytes)
{
	if (!file.valid()) {
		return status::failed_precondition("cannot verify an empty held artifact");
	}
	if (file.identity().size_bytes != expected_size_bytes) {
		return status::data_loss("held artifact size does not match its authenticated inventory claim");
	}
	if (file.identity().sha256 != expected_sha256) {
		return status::data_loss("held artifact SHA-256 does not match its authenticated inventory claim");
	}
	return status::ok();
}

status_or<std::string> read_held_file(const held_file &file, uint64_t maximum_size_bytes)
{
	if (!file.valid()) {
		return status::failed_precondition("cannot read an empty held artifact");
	}
	if (file.identity().size_bytes > maximum_size_bytes ||
	    file.identity().size_bytes > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
		return status::resource_exhausted("held artifact exceeds the caller's read bound");
	}

	try {
		std::string bytes(static_cast<std::size_t>(file.identity().size_bytes), '\0');
		sha256_hasher hasher;
		uint64_t offset = 0;
		while (offset < file.identity().size_bytes) {
			if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
				return status::resource_exhausted("held artifact exceeds representable pread offset");
			}
			const uint64_t remaining = file.identity().size_bytes - offset;
			const std::size_t chunk_size = static_cast<std::size_t>(
				std::min<uint64_t>(remaining, static_cast<uint64_t>(HELD_FILE_IO_CHUNK_BYTES)));
			const ssize_t count = ::pread(file.descriptor(),
						      bytes.data() + static_cast<std::size_t>(offset), chunk_size,
						      static_cast<off_t>(offset));
			if (count < 0) {
				if (errno == EINTR) {
					continue;
				}
				return status(status_code::INTERNAL_ERROR, "failed to read held artifact",
					      std::strerror(errno));
			}
			if (count == 0) {
				return status::data_loss("held artifact became shorter after identity admission");
			}
			hasher.update(bytes.data() + static_cast<std::size_t>(offset), static_cast<std::size_t>(count));
			offset += static_cast<uint64_t>(count);
		}

		struct stat after{};
		if (::fstat(file.descriptor(), &after) != 0) {
			return status(status_code::INTERNAL_ERROR, "failed to re-inspect held artifact",
				      std::strerror(errno));
		}
		if (after.st_size < 0 || static_cast<uint64_t>(after.st_size) != file.identity().size_bytes) {
			return status::data_loss("held artifact size changed after identity admission");
		}

		auto digest_or = hasher.finalize_raw();
		if (!digest_or.is_ok()) {
			return digest_or.error();
		}
		if (digest_or.value() != file.identity().sha256) {
			return status::data_loss("held artifact bytes changed after identity admission");
		}
		return bytes;
	} catch (const std::bad_alloc &) {
		return status::resource_exhausted("held artifact read exhausted memory");
	}
}

}  // namespace kinetum::common
