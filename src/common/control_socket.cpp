// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file control_socket.cpp
 * @brief Bind and connect through held Linux filesystem objects.
 * @author Fleming Patel
 */

#include "src/common/control_socket.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <utility>
#include <thread>

#include <fcntl.h>
#include <linux/fs.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <grpcpp/create_channel_posix.h>

#include "src/common/held_file.hpp"

namespace kinetum::common
{
namespace
{
/**
 * @brief Map local transport errors while preserving definite absence for readiness retries.
 * @param operation Failed operation.
 * @param error Captured errno.
 * @return Typed error and kernel detail.
 */
status socket_error(const char *operation, int error)
{
	status_code code = status_code::FAILED_PRECONDITION;
	if (error == ENOENT || error == ECONNREFUSED || error == EAGAIN || error == EINTR) {
		code = status_code::UNAVAILABLE;
	} else if (error == EACCES || error == EPERM) {
		code = status_code::PERMISSION_DENIED;
	}
	return status(code, operation, std::strerror(error));
}

/**
 * @param fd Borrowed descriptor.
 * @return The Linux procfs pathname for this descriptor number.
 */
std::string fd_path(int fd)
{
	return "/proc/self/fd/" + std::to_string(fd);
}

// =============================================================================
// Role directory ownership and permissions
// =============================================================================

/**
 * @brief Admit ordinary owner/group access, including the effective group bits of a mask-only ACL.
 * @param fd Open directory descriptor.
 * @param directory Metadata sampled on the same descriptor.
 * @return Permission admission result.
 */
status check_directory_acl(int fd, const struct stat &directory)
{
	const auto defaults = ::fgetxattr(fd, "system.posix_acl_default", nullptr, 0);
	if (defaults >= 0) {
		return status::permission_denied("control role directory has a default ACL");
	}
	if (errno != ENODATA && errno != EOPNOTSUPP) {
		return socket_error("inspect default directory ACL", errno);
	}
	// Supported Linux targets are little-endian. A mode-only ACL has at most four entries.
	struct acl_value {
		posix_acl_xattr_header header;
		std::array<posix_acl_xattr_entry, 4> entries;
	} acl{};
	const auto size = ::fgetxattr(fd, "system.posix_acl_access", &acl, sizeof(acl));
	if (size < 0) {
		if (errno == ENODATA || errno == EOPNOTSUPP) {
			return status::ok();
		}
		if (errno == ERANGE) {
			return status::permission_denied("named control directory ACL");
		}
		return socket_error("inspect access directory ACL", errno);
	}
	const auto bytes = static_cast<std::size_t>(size);
	if (bytes < sizeof(acl.header) || acl.header.a_version != POSIX_ACL_XATTR_VERSION ||
	    (bytes - sizeof(acl.header)) % sizeof(acl.entries[0]) != 0) {
		return status::permission_denied("invalid control directory ACL");
	}
	unsigned int group = 0, mask = 7;
	for (std::size_t i = 0; i < (bytes - sizeof(acl.header)) / sizeof(acl.entries[0]); ++i) {
		const auto &entry = acl.entries[i];
		switch (entry.e_tag) {
		case ACL_GROUP_OBJ:
			group = entry.e_perm;
			break;
		case ACL_MASK:
			mask = entry.e_perm;
			break;
		case ACL_USER_OBJ:
		case ACL_OTHER:
			break;
		default:
			return status::permission_denied("named control directory ACL");
		}
	}
	if ((group & mask) != ((directory.st_mode >> 3U) & 7U)) {
		return status::permission_denied("ambiguous control directory group access");
	}
	return status::ok();
}

/**
 * @brief Create only a missing product default and set its exact mode on its held inode.
 * @param parent Trusted parent descriptor.
 * @param name Directory component.
 * @param mode Required default directory mode.
 * @param delegated Allow the preprovisioned setgid CP directory.
 * @return Verified directory or an error.
 */
status_or<unique_fd> default_directory(int parent, const char *name, mode_t mode, bool delegated)
{
	bool created = false;
	if (::mkdirat(parent, name, mode) == 0) {
		created = true;
	} else if (errno != EEXIST) {
		return socket_error("create control directory", errno);
	}
	unique_fd dir(::openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (dir.get() < 0) {
		return socket_error("open control directory", errno);
	}
	if (created && ::fchmod(dir.get(), mode) != 0) {
		return socket_error("set control directory mode", errno);
	}
	struct stat st{};
	if (::fstat(dir.get(), &st) != 0) {
		return socket_error("inspect default control directory", errno);
	}
	const mode_t actual = st.st_mode & 07777U;
	if (st.st_uid != 0 || (actual != mode && !(delegated && actual == 02750))) {
		return status::permission_denied("incorrect default control directory owner or mode");
	}
	return dir;
}

/**
 * @brief Open or provision only the two default server directories.
 * @param path Public socket pathname.
 * @param role Service being started.
 * @return Admitted role directory.
 */
status_or<unique_fd> server_directory(const std::filesystem::path &path, control_role role)
{
	if ((role == control_role::CP && path == std::string_view(CP_SOCKET_ENDPOINT).substr(5)) ||
	    (role == control_role::DP && path == std::string_view(DP_SOCKET_ENDPOINT).substr(5))) {
		if (::geteuid() != 0) {
			return status::permission_denied(
				"default control directories require the installed service owner");
		}
		auto run = open_trusted_directory("/run");
		if (!run.is_ok()) {
			return run.error();
		}
		auto base = default_directory(run->get(), "kinetum", 0755, false);
		if (!base.is_ok()) {
			return base.error();
		}
		return default_directory(base->get(), role == control_role::CP ? "cp" : "dp", 0700,
					 role == control_role::CP);
	}
	return open_trusted_directory(path.parent_path());
}

/**
 * @param fd Opened role directory.
 * @param role CP or DP role.
 * @param receiver Require the service's effective UID when binding.
 * @return Directory metadata after exact role and caller/owner admission.
 */
status_or<struct stat> admit_role(int fd, control_role role, bool receiver)
{
	struct stat st{};
	if (::fstat(fd, &st) != 0) {
		return socket_error("inspect control role directory", errno);
	}
	const mode_t mode = st.st_mode & 07777U;
	if ((st.st_uid != ::geteuid() && (receiver || st.st_uid != 0)) ||
	    (mode != 0700 && !(role == control_role::CP && mode == 02750 && st.st_uid == 0))) {
		return status::permission_denied("incorrect control role directory owner or mode");
	}
	auto acl = check_directory_acl(fd, st);
	if (!acl.is_ok()) {
		return acl;
	}
	return st;
}

// =============================================================================
// Socket identity and stale-name reclamation
// =============================================================================

/**
 * @param inode Metadata read from the socket descriptor.
 * @param owner Required service UID.
 * @return Whether the service owns this single-linked Unix socket.
 */
bool owned_socket(const struct stat &inode, uid_t owner) noexcept
{
	return S_ISSOCK(inode.st_mode) && inode.st_uid == owner && inode.st_nlink == 1;
}

/**
 * @brief Open a socket inode itself without following a symlink.
 * @param dir Admitted role directory.
 * @param name Socket basename.
 * @param owner Required socket UID.
 * @return Pinned socket inode or an error.
 */
status_or<unique_fd> hold_socket(int dir, const std::string &name, uid_t owner)
{
	unique_fd inode(::openat(dir, name.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC));
	if (inode.get() < 0) {
		return errno == ENOENT ? status::not_found("control socket is absent") :
					 socket_error("open control socket", errno);
	}
	struct stat st{};
	if (::fstat(inode.get(), &st) != 0) {
		return socket_error("inspect control socket", errno);
	}
	if (!owned_socket(st, owner)) {
		return status::permission_denied("foreign control socket entry");
	}
	return inode;
}

/**
 * @param stream Unconnected local stream.
 * @param inode Pinned destination inode.
 * @return Zero on connection, otherwise errno.
 */
int connect_inode(const unique_fd &stream, int inode)
{
	sockaddr_un address{};
	address.sun_family = AF_UNIX;
	const std::string path = fd_path(inode);
	std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
	const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
	return ::connect(stream.get(), reinterpret_cast<const sockaddr *>(&address), length) == 0 ? 0 : errno;
}

/**
 * @param first Metadata of the held filesystem object.
 * @param second Metadata observed through the configured name.
 * @return Whether both identify the same inode on the same device.
 */
bool same_inode(const struct stat &first, const struct stat &second) noexcept
{
	return first.st_dev == second.st_dev && first.st_ino == second.st_ino;
}

/**
 * @brief Unlink only the still-named held socket under its exclusive directory authority.
 * @param dir Locked role directory.
 * @param name Reserved socket basename.
 * @param inode Pinned socket being retired.
 * @return Retirement result.
 */
status remove_named_inode(int dir, const std::string &name, int inode)
{
	struct stat held{}, named{};
	if (::fstat(inode, &held) != 0) {
		return socket_error("inspect held socket", errno);
	}
	if (::fstatat(dir, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
		return errno == ENOENT ? status::ok() : socket_error("inspect socket entry", errno);
	}
	if (!same_inode(held, named)) {
		return status::already_exists(static_status_text("another inode now occupies the control socket name"));
	}
	if (::unlinkat(dir, name.c_str(), 0) != 0) {
		return socket_error("retire control socket", errno);
	}
	return status::ok();
}

/**
 * @brief Retire this owner's socket, leaving any subsequent occupant in place.
 * @param dir Locked role directory.
 * @param name Last published or staged basename.
 * @param inode Pinned socket owned by the retiring listener.
 */
void retire_socket(int dir, const std::string &name, int inode) noexcept
{
	const auto removed = remove_named_inode(dir, name, inode);
	if (!removed.is_ok() && removed.code() != status_code::ALREADY_EXISTS) {
		std::terminate();
	}
}

/**
 * @brief Recover the delegated group from an admitted role directory.
 * @param directory Mode and identity validated by admit_role().
 * @return CP operator group, or no group for a private socket.
 */
std::optional<gid_t> delegated_group(const struct stat &directory)
{
	if ((directory.st_mode & S_ISGID) != 0) {
		return directory.st_gid;
	}
	return std::nullopt;
}

/**
 * @param group Optional operator group from the role directory.
 * @return Exact permissions required on the socket.
 */
mode_t socket_mode(std::optional<gid_t> group)
{
	return group ? 0660 : 0600;
}

/**
 * @brief Verify the service owner and exact published permissions on the pinned inode.
 * @param inode Pinned socket descriptor.
 * @param owner Required service UID.
 * @param group Optional group granted operator access.
 * @return Permission admission result.
 */
status check_socket_mode(const unique_fd &inode, uid_t owner, std::optional<gid_t> group)
{
	struct stat st{};
	if (::fstat(inode.get(), &st) != 0) {
		return socket_error("inspect socket mode", errno);
	}
	if (!owned_socket(st, owner) || (st.st_mode & 07777U) != socket_mode(group) || (group && st.st_gid != *group)) {
		return status::permission_denied("incorrect control socket identity or permissions");
	}
	return status::ok();
}

/**
 * @brief Reclaim a verified, definitely inactive listener in the locked role directory.
 * @param dir Locked role directory.
 * @param name Reserved basename to admit.
 * @param published_directory Permission authority for a previously published socket, or null for the bind name.
 * @return Success for an absent or retired stale socket.
 */
status admit_vacant(int dir, const std::string &name, const struct stat *published_directory)
{
	auto inode = hold_socket(dir, name, ::geteuid());
	if (!inode.is_ok()) {
		return inode.error().code() == status_code::NOT_FOUND ? status::ok() : inode.error();
	}
	if (published_directory != nullptr) {
		auto mode = check_socket_mode(*inode, ::geteuid(), delegated_group(*published_directory));
		if (!mode.is_ok()) {
			return mode;
		}
	}
	unique_fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	if (fd.get() < 0) {
		return socket_error("open local stream", errno);
	}
	if (connect_inode(fd, inode->get()) != ECONNREFUSED) {
		return status::failed_precondition("control socket is live or its ownership is uncertain");
	}
	return remove_named_inode(dir, name, inode->get());
}

}  // namespace

// =============================================================================
// Listener ownership, publication and retirement
// =============================================================================

control_socket::control_socket(unique_fd directory, const std::filesystem::path &path, std::optional<gid_t> group,
			       control_role role)
	: directory_(std::move(directory))
	, parent_path_(path.parent_path())
	, name_(path.filename().string())
	, binding_(name_ == ".bind" ? ".bind-alt" : ".bind")
	, group_(group)
	, role_(role)
{
}

status_or<control_socket> control_socket::acquire(std::string_view endpoint, control_role role)
{
	auto path = control_socket_path(endpoint);
	if (!path.is_ok()) {
		return path.error();
	}
	auto dir = server_directory(*path, role);
	if (!dir.is_ok()) {
		return dir.error();
	}
	auto metadata = admit_role(dir->get(), role, true);
	if (!metadata.is_ok()) {
		return metadata.error();
	}
	if (::flock(dir->get(), LOCK_EX | LOCK_NB) != 0) {
		return errno == EWOULDBLOCK ? status::failed_precondition("control directory is already owned") :
					      socket_error("lock control directory", errno);
	}
	control_socket socket(std::move(*dir), *path, delegated_group(*metadata), role);
	auto vacant = admit_vacant(socket.directory_.get(), socket.name_, &*metadata);
	if (!vacant.is_ok()) {
		return vacant;
	}
	vacant = admit_vacant(socket.directory_.get(), socket.binding_, nullptr);
	if (!vacant.is_ok()) {
		return vacant;
	}
	return socket;
}

control_socket::~control_socket()
{
	if (published_.get() >= 0) {
		retire_socket(directory_.get(), name_, published_.get());
	}
}

status_or<unique_fd> control_socket::configured_directory_() const
{
	auto current = open_trusted_directory(parent_path_);
	if (!current.is_ok()) {
		return std::move(current).error();
	}
	auto metadata = admit_role(current->get(), role_, true);
	if (!metadata.is_ok()) {
		return std::move(metadata).error();
	}
	struct stat locked{};
	if (::fstat(directory_.get(), &locked) != 0) {
		return socket_error("inspect locked control directory", errno);
	}
	if (!same_inode(locked, *metadata) || delegated_group(*metadata) != group_) {
		return status::failed_precondition("configured control directory or its group changed during startup");
	}
	return current;
}

status control_socket::publish_(unique_fd &bind_reference)
{
	auto inode = hold_socket(directory_.get(), binding_, ::geteuid());
	if (!inode.is_ok()) {
		return inode.error();
	}
	if (::chmod(fd_path(inode->get()).c_str(), socket_mode(group_)) != 0) {
		return socket_error("set socket mode", errno);
	}
	auto valid = check_socket_mode(*inode, ::geteuid(), group_);
	if (!valid.is_ok()) {
		return valid;
	}
	// gRPC looks up its original bind name again at shutdown. Retarget the directory
	// descriptor in that name to the socket inode before a later occupant can claim it.
	if (::dup3(inode->get(), bind_reference.get(), O_CLOEXEC) < 0) {
		return socket_error("retain control socket identity", errno);
	}
	if (::renameat2(directory_.get(), binding_.c_str(), directory_.get(), name_.c_str(), RENAME_NOREPLACE) != 0) {
		const int error = errno;
		retire_socket(directory_.get(), binding_, inode->get());
		return socket_error("publish control socket", error);
	}
	published_ = std::move(bind_reference);
	auto parent = configured_directory_();
	if (!parent.is_ok()) {
		return std::move(parent).error();
	}
	struct stat held{}, named{};
	if (::fstat(published_.get(), &held) != 0 ||
	    ::fstatat(parent->get(), name_.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
		return socket_error("verify configured control socket", errno);
	}
	if (!same_inode(held, named)) {
		return status::failed_precondition("configured path no longer identifies the bound control socket");
	}
	return check_socket_mode(published_, ::geteuid(), group_);
}

void control_server::drain::operator()(grpc::Server *server) const noexcept
{
	// Startup rollback cancels pending calls before the directory lock is released.
	server->Shutdown(std::chrono::system_clock::now());
	server->Wait();
	delete server;
}

status_or<control_server> control_socket::start(grpc::Service &service,
						const std::optional<network_control_endpoint> &network) &&
{
	control_socket lease(std::move(*this));
	if (lease.directory_.get() < 0) {
		return status::failed_precondition("control socket lock is already transferred");
	}
	if (network && lease.role_ != control_role::CP) {
		return status::invalid_argument("DP requires a private local listener");
	}
	std::shared_ptr<grpc::ServerCredentials> remote_credentials;
	if (network) {
		const auto valid = network->validate(true);
		if (!valid.is_ok()) {
			return valid;
		}
		auto creds = make_server_credentials(network->identity);
		if (!creds.is_ok()) {
			return std::move(creds).error();
		}
		remote_credentials = std::move(*creds);
	}
	// Check the configured path after credential or runtime admission and before gRPC can touch a name.
	auto bind_reference = lease.configured_directory_();
	if (!bind_reference.is_ok()) {
		return std::move(bind_reference).error();
	}
	struct stat incumbent{};
	if (::fstatat(lease.directory_.get(), lease.binding_.c_str(), &incumbent, AT_SYMLINK_NOFOLLOW) == 0) {
		return status::failed_precondition("private bind name is occupied");
	}
	if (errno != ENOENT) {
		return socket_error("inspect private bind name", errno);
	}
	grpc::ServerBuilder builder;
	builder.RegisterService(&service);
	builder.AddListeningPort("unix:" + fd_path(bind_reference->get()) + "/" + lease.binding_,
				 grpc::InsecureServerCredentials());
	if (network) {
		builder.AddChannelArgument(GRPC_ARG_ALLOW_REUSEPORT, 0);
		builder.AddListeningPort(network->address, std::move(remote_credentials));
	}
	control_server::server_owner result(builder.BuildAndStart().release());
	if (!result) {
		return status::unavailable("failed to bind the requested control listeners");
	}
	auto published = lease.publish_(*bind_reference);
	if (!published.is_ok()) {
		return published;
	}
	return control_server(std::move(lease), std::move(result));
}

// =============================================================================
// Client connections and peer verification
// =============================================================================

status_or<unique_fd> connect_control_descriptor(const std::filesystem::path &path, control_role role,
						std::optional<pid_t> peer_pid)
{
	auto dir = open_trusted_directory(path.parent_path());
	if (!dir.is_ok()) {
		return dir.error().code() == status_code::NOT_FOUND ?
			       status::unavailable("control socket directory unavailable") :
			       dir.error();
	}
	auto metadata = admit_role(dir->get(), role, false);
	if (!metadata.is_ok()) {
		return metadata.error();
	}
	auto inode = hold_socket(dir->get(), path.filename().string(), metadata->st_uid);
	if (!inode.is_ok()) {
		return inode.error().code() == status_code::NOT_FOUND ?
			       status::unavailable("control socket is absent") :
			       inode.error();
	}
	const auto valid = check_socket_mode(*inode, metadata->st_uid, delegated_group(*metadata));
	if (!valid.is_ok()) {
		return valid;
	}
	unique_fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	if (fd.get() < 0) {
		return socket_error("open local stream", errno);
	}
	const int connected = connect_inode(fd, inode->get());
	if (connected != 0) {
		return socket_error("connect local control stream", connected);
	}
	ucred peer{};
	socklen_t size = sizeof(peer);
	if (::getsockopt(fd.get(), SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0) {
		return socket_error("inspect local peer", errno);
	}
	if (size != sizeof(peer) || peer.uid != metadata->st_uid || (peer_pid && peer.pid != *peer_pid)) {
		return status::permission_denied("unexpected local control peer");
	}
	return fd;
}

status_or<std::shared_ptr<grpc::Channel>> connect_control_socket(const std::filesystem::path &path, control_role role,
								 std::optional<pid_t> peer_pid)
{
	auto fd = connect_control_descriptor(path, role, peer_pid);
	if (!fd.is_ok()) {
		return fd.error();
	}
	const std::string authority("localhost");
	return grpc::CreateInsecureChannelFromFd(authority, fd->release());
}

status_or<std::shared_ptr<grpc::Channel>> wait_for_control_socket(const std::filesystem::path &path, control_role role,
								  std::chrono::steady_clock::time_point deadline)
{
	for (;;) {
		if (std::chrono::steady_clock::now() >= deadline) {
			return status::deadline_exceeded("control socket startup deadline exceeded");
		}
		auto channel = connect_control_socket(path, role);
		if (channel.is_ok() || channel.error().code() != status_code::UNAVAILABLE) {
			return channel;
		}
		std::this_thread::sleep_until(
			std::min(deadline, std::chrono::steady_clock::now() + std::chrono::milliseconds(25)));
	}
}

status_or<std::shared_ptr<grpc::Channel>> connect_control_target(const control_target &target, control_role role)
{
	if (const auto *path = std::get_if<std::filesystem::path>(&target)) {
		return connect_control_socket(*path, role);
	}
	const auto &network = std::get<network_control_endpoint>(target);
	if (role != control_role::CP) {
		return status::invalid_argument("DP requires a local control socket");
	}
	const auto valid = network.validate(false);
	if (!valid.is_ok()) {
		return valid;
	}
	auto creds = make_channel_credentials(network.identity);
	if (!creds.is_ok()) {
		return creds.error();
	}
	// A hostname such as "dns" is still a network peer, even when gRPC recognizes it as a URI scheme.
	return grpc::CreateChannel("dns:///" + network.address, *creds);
}
}  // namespace kinetum::common
