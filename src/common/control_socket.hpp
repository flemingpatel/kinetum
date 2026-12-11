// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file control_socket.hpp
 * @brief Linux control listener ownership and descriptor-bound local channels.
 * @author Fleming Patel
 */

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <utility>

#include <sys/types.h>
#include <grpcpp/grpcpp.h>

#include "src/common/control_endpoint.hpp"
#include "src/common/unique_fd.hpp"

namespace kinetum::common
{
class control_server;

/** @brief Keep the directory locked until gRPC retires and remove only the published socket inode. */
class control_socket final {
    public:
	/** @brief Retire the published name before closing its directory. */
	~control_socket();
	/** @brief Keep the directory lock under a single owner. */
	control_socket(const control_socket &) = delete;
	/** @brief Prevent assignment from a borrowed lock. */
	control_socket &operator=(const control_socket &) = delete;
	/** @brief Transfer the locked directory and any published inode. */
	control_socket(control_socket &&) noexcept = default;
	/** @brief An existing listener must retire before another can own the directory. */
	control_socket &operator=(control_socket &&) = delete;
	/**
	 * @param endpoint Public Unix endpoint.
	 * @param role Required receiver permission contract.
	 * @return Locked listener authority, after stale-entry and role-directory admission.
	 */
	[[nodiscard]] static status_or<control_socket> acquire(std::string_view endpoint, control_role role);
	/**
	 * @brief Bind every requested listener, then publish the verified Unix socket.
	 * @param service Borrowed RPC service. Its owner must outlive the returned server and every admitted call.
	 * @param network Optional CP network listener and required mutual-TLS identity.
	 * @return Running server that takes ownership of the directory lock and socket.
	 */
	[[nodiscard]] status_or<control_server>
	start(grpc::Service &service, const std::optional<network_control_endpoint> &network = std::nullopt) &&;

    private:
	/** @return The configured role directory after verifying its identity and original permission grant. */
	[[nodiscard]] status_or<unique_fd> configured_directory_() const;

	/**
	 * @brief Set and verify the bound inode's permissions and publish its name without replacement.
	 * @param bind_reference Directory descriptor in gRPC's bind pathname. On publication it pins the socket inode.
	 * @return Success once the configured path identifies the verified listener.
	 */
	[[nodiscard]] status publish_(unique_fd &bind_reference);

	/**
	 * @brief Adopt an admitted and locked role directory.
	 * @param directory Exclusive directory descriptor.
	 * @param path Configured absolute socket pathname.
	 * @param group Optional CP operator group.
	 * @param role Admitted service role.
	 */
	control_socket(unique_fd directory, const std::filesystem::path &path, std::optional<gid_t> group,
		       control_role role);
	unique_fd directory_;		     ///< Sole exclusive role-directory lock.
	std::filesystem::path parent_path_;  ///< Configured role directory verified at publication.
	std::string name_;		     ///< Public socket basename.
	std::string binding_;		     ///< gRPC-owned name until publication.
	std::optional<gid_t> group_;	     ///< Delegated CP GID, absent for private sockets.
	control_role role_;		     ///< The DP lease permits only a local listener.
	unique_fd published_;		     ///< Inode identity retained until public-name retirement.
};

/** @brief Drain one gRPC server before retiring its socket and releasing its directory lock. */
class control_server final {
    public:
	/** @brief Transfer the running server and its locked socket together. */
	control_server(control_server &&) noexcept = default;
	/** @return The running gRPC server for ordered shutdown. */
	[[nodiscard]] grpc::Server *operator->() const noexcept
	{
		return server_.get();
	}

    private:
	friend class control_socket;
	/** @brief Cancel pending transport work and drain already-dispatched handlers. */
	struct drain {
		/** @param server Running gRPC server owned by this deleter. */
		void operator()(grpc::Server *server) const noexcept;
	};
	/** @brief Sole owner of gRPC's running service. */
	using server_owner = std::unique_ptr<grpc::Server, drain>;
	/**
	 * @brief Adopt the verified listener after all requested ports are bound.
	 * @param socket Exclusive lock and published socket identity.
	 * @param server Running gRPC server borrowing the registered service.
	 */
	control_server(control_socket socket, server_owner server) noexcept
		: socket_(std::move(socket))
		, server_(std::move(server))
	{
	}

	// gRPC finishes pathname cleanup while the directory is still locked.
	control_socket socket_;	 ///< Locked directory and published socket.
	server_owner server_;	 ///< Registered service borrow.
};

/**
 * @param path Exact public socket pathname.
 * @param role Expected directory and socket roles.
 * @param peer_pid Expected supervised PID when observing a child.
 * @return A connected, ownership-checked local descriptor, including the optional peer PID check.
 */
[[nodiscard]] status_or<unique_fd> connect_control_descriptor(const std::filesystem::path &path, control_role role,
							      std::optional<pid_t> peer_pid = std::nullopt);

/**
 * @brief Connect to the admitted socket inode and transfer the same descriptor to gRPC.
 * @param path Exact absolute pathname.
 * @param role Required directory and socket permission contract.
 * @param peer_pid Optional exact supervised child identity.
 * @return Connected channel or a typed admission/availability failure.
 */
[[nodiscard]] status_or<std::shared_ptr<grpc::Channel>>
connect_control_socket(const std::filesystem::path &path, control_role role,
		       std::optional<pid_t> peer_pid = std::nullopt);
/**
 * @param path DP socket pathname.
 * @param role Required local role.
 * @param deadline Overall monotonic startup deadline.
 * @return Admitted local client, retrying only transient absence within the monotonic startup deadline.
 */
[[nodiscard]] status_or<std::shared_ptr<grpc::Channel>>
wait_for_control_socket(const std::filesystem::path &path, control_role role,
			std::chrono::steady_clock::time_point deadline);

/**
 * @param target Admitted address and its transport credentials.
 * @param role Expected service.
 * @return A channel on the verified local descriptor, or a network channel configured for mutual TLS.
 */
[[nodiscard]] status_or<std::shared_ptr<grpc::Channel>> connect_control_target(const control_target &target,
									       control_role role);
}  // namespace kinetum::common
