// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file control_socket_fixture.hpp
 * @brief Isolated role directory and real production socket transport for control RPC fixtures.
 * @author Fleming Patel
 */

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <sys/stat.h>

#include "src/common/control_socket.hpp"

namespace kinetum::test
{
/** @brief Own a mode-0700 directory, listener lease and gRPC server in teardown order. */
class control_socket_fixture final {
    public:
	/**
	 * @brief Create a private role directory with explicit permissions.
	 * @param role Production role selected for clients and the listener.
	 */
	explicit control_socket_fixture(common::control_role role = common::control_role::CP)
		: role_(role)
	{
		std::string name =
			(std::filesystem::canonical(std::filesystem::temp_directory_path()) / "kinetum_rpc.XXXXXX")
				.string();
		if (!::mkdtemp(name.data())) {
			throw std::system_error(errno, std::generic_category(), "mkdtemp");
		}
		if (::chmod(name.c_str(), 0700) != 0) {
			const int error = errno;
			(void)::rmdir(name.c_str());
			throw std::system_error(error, std::generic_category(), "set fixture directory mode");
		}
		directory_ = name;
	}
	control_socket_fixture(const control_socket_fixture &) = delete;
	control_socket_fixture &operator=(const control_socket_fixture &) = delete;
	/** @brief Drain all calls, retire the socket and remove the fixture directory. */
	~control_socket_fixture()
	{
		stop();
		std::error_code ec;
		std::filesystem::remove(directory_, ec);
		EXPECT_FALSE(ec) << "retire control fixture directory: " << ec.message();
	}
	/** @return Public Unix endpoint for this fixture. */
	[[nodiscard]] std::string endpoint() const
	{
		return "unix:" + path().string();
	}
	/** @return Path used by the server and all clients. */
	[[nodiscard]] std::filesystem::path path() const
	{
		return directory_ / "service.sock";
	}
	/**
	 * @brief Bind the supplied service using the production receiver.
	 * @param service Fixture service that outlives the server.
	 * @return Result of both directory and listener admission.
	 */
	[[nodiscard]] common::status start(grpc::Service &service)
	{
		auto socket = common::control_socket::acquire(endpoint(), role_);
		if (!socket.is_ok()) {
			return socket.error();
		}
		auto server = std::move(*socket).start(service);
		if (!server.is_ok()) {
			return server.error();
		}
		server_.emplace(std::move(*server));
		return common::status::ok();
	}
	/** @return A connected client channel after production admission. */
	[[nodiscard]] std::shared_ptr<grpc::Channel> channel() const
	{
		auto result = common::connect_control_socket(path(), role_);
		if (!result.is_ok()) {
			throw std::runtime_error(std::string(result.error().message()));
		}
		return std::move(*result);
	}
	/** @brief Drain RPCs before retiring their endpoint authority. */
	void stop()
	{
		server_.reset();
	}

    private:
	common::control_role role_;			///< Access contract for both sides.
	std::filesystem::path directory_;		///< Sole fixture directory.
	std::optional<common::control_server> server_;	///< Bound server and its directory lock.
};
}  // namespace kinetum::test
