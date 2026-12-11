// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_control_access.cpp
 * @brief Control listener ownership, transport selection and publication contracts.
 * @author Fleming Patel
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <fcntl.h>
#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <unistd.h>

#include "src/cp/cp_grpc.hpp"
#include "tests/control_socket_fixture.hpp"

namespace kinetum::test
{
namespace
{
/**
 * @brief Parse the same access options accepted by Photon and direct CP launches.
 * @param input Individual argument strings.
 * @return Complete listener specification or a validation error.
 */
common::status_or<common::control_listeners> listeners(std::vector<std::string> input)
{
	std::vector<char *> args;
	args.reserve(input.size());
	for (auto &word : input) {
		args.push_back(word.data());
	}
	common::control_access_arguments access;
	for (int i = 0; i < static_cast<int>(args.size()); ++i) {
		auto used =
			access.consume(i, static_cast<int>(args.size()), args.data(), "--cp-listen", "--dp-endpoint");
		if (!used.is_ok()) {
			return used.error();
		}
		if (!*used) {
			return common::status::invalid_argument("unexpected argument");
		}
	}
	return access.listeners();
}

/** @brief Bind one local service for both launches and reject ambiguous or partial options. */
TEST(control_access, selects_a_required_local_endpoint_and_complete_optional_network_identity)
{
	const std::string local = "unix:/tmp/operator/operator.sock";
	auto defaults = listeners({});
	ASSERT_TRUE(defaults.is_ok());
	EXPECT_EQ(defaults->local, common::CP_SOCKET_ENDPOINT);
	EXPECT_FALSE(defaults->network);
	EXPECT_FALSE(listeners({"--dp-endpoint", "example.org:5050"}).is_ok());
	EXPECT_FALSE(listeners({"--cp-listen", local, "--cp-listen", local}).is_ok());
	EXPECT_FALSE(listeners({"--cp-listen", "192.0.2.1:5000"}).is_ok());
	EXPECT_FALSE(listeners({"--tls-cert", "/keys/cert.pem"}).is_ok());
	auto remote_only = listeners(
		{"--cp-listen", "127.0.0.1:7443", "--tls-cert", "/cert", "--tls-key", "/key", "--tls-ca", "/ca"});
	if constexpr (KINETUM_TEST_INFO_ENABLE_TLS != 0) {
		ASSERT_TRUE(remote_only.is_ok()) << remote_only.error().message();
		EXPECT_EQ(remote_only->local, common::CP_SOCKET_ENDPOINT);
		EXPECT_TRUE(remote_only->network.has_value());
	} else {
		EXPECT_FALSE(remote_only.is_ok());
	}
	EXPECT_FALSE(listeners({"--cp-listen", local, "--dp-endpoint", local}).is_ok());
	for (const bool local_first : {false, true}) {
		std::vector<std::string> args{"--cp-listen", "[::1]:5000",    "--tls-cert", "/keys/cert.pem",
					      "--tls-key",   "/keys/key.pem", "--tls-ca",   "/keys/ca.pem"};
		args.insert(local_first ? args.begin() : args.end(), {"--cp-listen", local});
		auto result = listeners(args);
		if constexpr (KINETUM_TEST_INFO_ENABLE_TLS != 0) {
			ASSERT_TRUE(result.is_ok()) << result.error().message();
			EXPECT_EQ(result->local, local);
			const auto &network = result->network;
			if (network) {
				EXPECT_EQ(network->address, "[::1]:5000");
			} else {
				ADD_FAILURE() << "missing configured network listener";
			}
		} else {
			EXPECT_FALSE(result.is_ok());
		}
		args.insert(args.end(), {"--tls-key", "/another/key"});
		EXPECT_FALSE(listeners(std::move(args)).is_ok());
	}
}

/** @brief Both the CLI and service parser reject noncanonical names and unsupported transports. */
TEST(control_access, rejects_indirect_socket_names_and_unauthenticated_network_targets)
{
	for (const auto *name : {"unix:relative", "unix:///tmp/cp/s", "unix:/tmp/../cp/s", "unix:/tmp/cp/%73",
				 "unix:/tmp/cp/x?service", "unix-abstract:socket", "dns:///cp.example:5050"}) {
		EXPECT_FALSE(common::control_socket_path(name).is_ok()) << name;
		EXPECT_FALSE(common::select_control_target(name, common::control_role::DP, {}).is_ok());
	}
	common::tls_identity_paths identity{"/cert", "/key", "/ca"};
	EXPECT_FALSE(
		common::select_control_target(common::CP_SOCKET_ENDPOINT, common::control_role::CP, identity).is_ok());
	EXPECT_FALSE(common::select_control_target("cp.example:5050", common::control_role::CP, {}).is_ok());
	EXPECT_FALSE(common::select_control_target("127.0.0.1:5050", common::control_role::DP, identity).is_ok());
	EXPECT_FALSE(common::select_control_target("cp.example:0", common::control_role::CP, identity).is_ok());
	EXPECT_FALSE(common::select_control_target("0x7f000001:443", common::control_role::CP, identity).is_ok());
	if constexpr (KINETUM_TEST_INFO_ENABLE_TLS != 0) {
		for (const auto *host : {"dns:443", "unix:443", "ipv4:443"}) {
			EXPECT_TRUE(common::select_control_target(host, common::control_role::CP, identity).is_ok());
		}
	}
}

/** @brief Lock and exact mode admission precede materialization and preserve foreign entries. */
TEST(control_access, refuses_wrong_role_modes_concurrent_owners_and_indirect_entries)
{
	control_socket_fixture fixture(common::control_role::DP);
	const auto path = fixture.path();
	ASSERT_EQ(::chmod(path.parent_path().c_str(), 0750), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::CP).is_ok());
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::DP).is_ok());
	ASSERT_EQ(::chmod(path.parent_path().c_str(), 0700), 0);
	{
		auto first = common::control_socket::acquire(fixture.endpoint(), common::control_role::DP);
		ASSERT_TRUE(first.is_ok()) << first.error().message();
		EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::DP).is_ok());
	}
	ASSERT_EQ(::symlink("/dev/null", path.c_str()), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::DP).is_ok());
	EXPECT_TRUE(std::filesystem::is_symlink(path));
	ASSERT_EQ(::unlink(path.c_str()), 0);
}

/** @brief Group access requires root-owned CP storage and is always refused for DP. */
TEST(control_access, enforces_delegated_mode_by_role_and_owner)
{
	control_socket_fixture fixture;
	const auto directory = fixture.path().parent_path();
	ASSERT_EQ(::chmod(directory.c_str(), 02750), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::DP).is_ok());
	{
		auto owner = common::control_socket::acquire(fixture.endpoint(), common::control_role::CP);
		if (::geteuid() == 0) {
			ASSERT_TRUE(owner.is_ok()) << owner.error().message();
			cp::control_service_impl service;
			auto server = std::move(*owner).start(service);
			ASSERT_TRUE(server.is_ok()) << server.error().message();
			struct stat parent{}, socket{};
			ASSERT_EQ(::stat(directory.c_str(), &parent), 0);
			ASSERT_EQ(::lstat(fixture.path().c_str(), &socket), 0);
			EXPECT_EQ(socket.st_gid, parent.st_gid);
			EXPECT_EQ(socket.st_mode & 07777U, 0660U);
			const gid_t other_group = parent.st_gid == 0 ? 1 : 0;
			ASSERT_EQ(::chown(fixture.path().c_str(), socket.st_uid, other_group), 0);
			auto wrong_group = common::connect_control_descriptor(fixture.path(), common::control_role::CP);
			ASSERT_FALSE(wrong_group.is_ok());
			EXPECT_EQ(wrong_group.error().code(), common::status_code::PERMISSION_DENIED);
			ASSERT_EQ(::chown(fixture.path().c_str(), socket.st_uid, parent.st_gid), 0);
		} else {
			ASSERT_FALSE(owner.is_ok());
			EXPECT_EQ(owner.error().code(), common::status_code::PERMISSION_DENIED);
		}
	}
	ASSERT_EQ(::chmod(directory.c_str(), 0700), 0);
}

/** @brief Reject default and named ACLs even when the directory mode is private. */
TEST(control_access, refuses_default_and_named_directory_acls_before_binding)
{
	control_socket_fixture fixture;
	const auto directory = fixture.path().parent_path();
	struct acl_record {
		posix_acl_xattr_header header;
		std::array<posix_acl_xattr_entry, 3> entries;
	} acl{{POSIX_ACL_XATTR_VERSION}, {{{ACL_USER_OBJ, 7, ~0U}, {ACL_GROUP_OBJ, 0, ~0U}, {ACL_OTHER, 0, ~0U}}}};
	if (::setxattr(directory.c_str(), "system.posix_acl_default", &acl, sizeof(acl), 0) != 0) {
		ASSERT_EQ(errno, EOPNOTSUPP);
		GTEST_SKIP() << "fixture filesystem has no POSIX ACL support";
	}
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::CP).is_ok());
	EXPECT_FALSE(std::filesystem::exists(fixture.path()));
	ASSERT_EQ(::removexattr(directory.c_str(), "system.posix_acl_default"), 0);
	struct named_acl {
		posix_acl_xattr_header header;
		std::array<posix_acl_xattr_entry, 5> entries;
	} named{{POSIX_ACL_XATTR_VERSION},
		{{{ACL_USER_OBJ, 7, ~0U},
		  {ACL_USER, 4, 65534},
		  {ACL_GROUP_OBJ, 0, ~0U},
		  {ACL_MASK, 0, ~0U},
		  {ACL_OTHER, 0, ~0U}}}};
	ASSERT_EQ(::setxattr(directory.c_str(), "system.posix_acl_access", &named, sizeof(named), 0), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::CP).is_ok());
	EXPECT_FALSE(std::filesystem::exists(fixture.path()));
	ASSERT_EQ(::removexattr(directory.c_str(), "system.posix_acl_access"), 0);
}

/** @brief A definite connection refusal distinguishes a stale socket from an active incumbent. */
TEST(control_access, refuses_a_live_name_and_reclaims_it_only_after_the_owner_exits)
{
	control_socket_fixture fixture;
	auto pathname = fixture.path().string();
	sockaddr_un address{};
	ASSERT_LT(pathname.size(), sizeof(address.sun_path));
	address.sun_family = AF_UNIX;
	std::copy(pathname.begin(), pathname.end(), address.sun_path);
	common::unique_fd peer(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
	ASSERT_GE(peer.get(), 0);
	ASSERT_EQ(::bind(peer.get(), reinterpret_cast<const sockaddr *>(&address), sizeof(address)), 0);
	ASSERT_EQ(::chmod(pathname.c_str(), 0600), 0);
	ASSERT_EQ(::listen(peer.get(), 1), 0);
	struct stat before{}, after{};
	ASSERT_EQ(::lstat(pathname.c_str(), &before), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::CP).is_ok());
	ASSERT_EQ(::lstat(pathname.c_str(), &after), 0);
	EXPECT_EQ(before.st_ino, after.st_ino);
	peer = common::unique_fd{};
	ASSERT_EQ(::chmod(pathname.c_str(), 0644), 0);
	EXPECT_FALSE(common::control_socket::acquire(fixture.endpoint(), common::control_role::CP).is_ok());
	EXPECT_TRUE(std::filesystem::is_socket(pathname));
	ASSERT_EQ(::chmod(pathname.c_str(), 0600), 0);
	auto lease = common::control_socket::acquire(fixture.endpoint(), common::control_role::CP);
	ASSERT_TRUE(lease.is_ok()) << lease.error().message();
	EXPECT_FALSE(std::filesystem::exists(pathname));
}

/** @brief A replaced role directory refuses publication and leaves the incumbent service reachable. */
TEST(control_access, startup_verifies_the_configured_directory_before_publication)
{
	cp::control_service_impl first_service, second_service;
	control_socket_fixture first, second;
	auto lease = common::control_socket::acquire(first.endpoint(), common::control_role::CP);
	ASSERT_TRUE(lease.is_ok());
	ASSERT_TRUE(second.start(second_service).is_ok());
	const auto first_dir = first.path().parent_path();
	const auto second_dir = second.path().parent_path();
	ASSERT_EQ(::renameat2(AT_FDCWD, first_dir.c_str(), AT_FDCWD, second_dir.c_str(), RENAME_EXCHANGE), 0);
	auto bound = std::move(*lease).start(first_service);
	EXPECT_FALSE(bound.is_ok());
	EXPECT_TRUE(std::filesystem::is_empty(second_dir));
	EXPECT_TRUE(common::connect_control_descriptor(first.path(), common::control_role::CP).is_ok());
	second.stop();
	EXPECT_TRUE(std::filesystem::is_empty(first_dir));
}

/** @brief Retiring a server preserves later occupants of both its former names. */
TEST(control_access, shutdown_retires_only_its_own_socket)
{
	cp::control_service_impl service, other_service;
	control_socket_fixture local, other;
	ASSERT_TRUE(local.start(service).is_ok());
	ASSERT_TRUE(other.start(other_service).is_ok());
	const auto stage = local.path().parent_path() / ".bind";
	ASSERT_EQ(::rename(other.path().c_str(), stage.c_str()), 0);
	ASSERT_EQ(::unlink(local.path().c_str()), 0);
	ASSERT_TRUE(std::ofstream(local.path()).good());
	local.stop();
	EXPECT_TRUE(std::filesystem::is_regular_file(local.path()));
	EXPECT_TRUE(common::connect_control_descriptor(stage, common::control_role::CP).is_ok());
	ASSERT_EQ(::rename(stage.c_str(), other.path().c_str()), 0);
	ASSERT_EQ(::unlink(local.path().c_str()), 0);
}

/** @brief Authenticate the actual listener process on the descriptor used for the unary RPC. */
TEST(control_access, pins_the_peer_pid_and_retires_only_the_published_socket)
{
	cp::control_service_impl service;
	control_socket_fixture fixture;
	ASSERT_TRUE(fixture.start(service).is_ok());
	const auto sibling = "unix:" + (fixture.path().parent_path() / "second.sock").string();
	EXPECT_FALSE(common::control_socket::acquire(sibling, common::control_role::CP).is_ok());
	struct stat st{};
	ASSERT_EQ(::lstat(fixture.path().c_str(), &st), 0);
	EXPECT_TRUE(S_ISSOCK(st.st_mode));
	EXPECT_EQ(st.st_mode & 07777U, 0600U);
	auto wrong = common::connect_control_socket(fixture.path(), common::control_role::CP, ::getpid() + 1);
	ASSERT_FALSE(wrong.is_ok());
	EXPECT_EQ(wrong.error().code(), common::status_code::PERMISSION_DENIED);
	auto pinned = common::connect_control_socket(fixture.path(), common::control_role::CP, ::getpid());
	ASSERT_TRUE(pinned.is_ok()) << pinned.error().message();
	auto stub = control::v1::ControlService::NewStub(*pinned);
	grpc::ClientContext context;
	context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
	control::v1::HealthCheckRequest req;
	control::v1::HealthCheckResponse response;
	EXPECT_EQ(stub->HealthCheck(&context, req, &response).error_code(), grpc::StatusCode::UNAVAILABLE);
	fixture.stop();
	EXPECT_FALSE(std::filesystem::exists(fixture.path()));
	EXPECT_TRUE(common::control_socket::acquire(sibling, common::control_role::CP).is_ok());
}

/** @brief Every handler refuses before touching even its request or reply. */
TEST(control_access, all_nine_control_rpcs_require_publication)
{
	cp::control_service_impl service;
	const auto unavailable = grpc::StatusCode::UNAVAILABLE;
	EXPECT_EQ(service.SetConfigSnapshot(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.ConfirmConfig(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.Rollback(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.ListSnapshots(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.GetActiveSnapshot(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.ConfigureGuardrails(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.GetGuardrails(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.GetStats(nullptr, nullptr, nullptr).error_code(), unavailable);
	EXPECT_EQ(service.HealthCheck(nullptr, nullptr, nullptr).error_code(), unavailable);
}
}  // namespace
}  // namespace kinetum::test
