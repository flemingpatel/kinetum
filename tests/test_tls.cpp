// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file test_tls.cpp
 * @brief Mutual-TLS material, listener rollback and control publication tests.
 * @author Fleming Patel
 */

#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "gen/kinetum/control/v1/control.grpc.pb.h"
#include "src/common/tls.hpp"
#include "src/cp/cp_grpc.hpp"
#include "tests/control_socket_fixture.hpp"

namespace kinetum::common
{
namespace
{
/**
 * @brief Generate a private P-256 key in memory for one test identity.
 * @return Sole owner of the generated key.
 */
auto identity_key()
{
	std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr),
									EVP_PKEY_CTX_free);
	EVP_PKEY *out = nullptr;
	if (!ctx || EVP_PKEY_keygen_init(ctx.get()) != 1 ||
	    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), NID_X9_62_prime256v1) != 1 ||
	    EVP_PKEY_keygen(ctx.get(), &out) != 1) {
		throw std::runtime_error("generate test identity");
	}
	return std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>(out, EVP_PKEY_free);
}

/**
 * @brief Issue one short-lived certificate with an explicit CA or leaf role.
 * @param key Subject key.
 * @param name Subject common name.
 * @param serial Unique test serial.
 * @param issuer Issuer or null for the test trust root.
 * @param signer Issuer signing key.
 * @param purpose Optional TLS usage restriction on either a leaf or issuer.
 * @return Signed test certificate.
 */
auto issue(EVP_PKEY *key, const char *name, long serial, X509 *issuer, EVP_PKEY *signer, int purpose = X509_PURPOSE_ANY)
{
	std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
	if (!cert || X509_set_version(cert.get(), 2) != 1 ||
	    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), serial) != 1 ||
	    !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) ||
	    !X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600) || X509_set_pubkey(cert.get(), key) != 1) {
		throw std::runtime_error("prepare test certificate");
	}
	auto *subject = X509_get_subject_name(cert.get());
	if (X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(name), -1,
				       -1, 0) != 1 ||
	    X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : subject) != 1) {
		throw std::runtime_error("set test certificate issuer");
	}
	const auto extension = [&](int nid, const char *value) {
		std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
			X509V3_EXT_conf_nid(nullptr, nullptr, nid, value), X509_EXTENSION_free);
		if (!ext || X509_add_ext(cert.get(), ext.get(), -1) != 1) {
			throw std::runtime_error("set test certificate extension");
		}
	};
	extension(NID_basic_constraints, issuer ? "critical,CA:FALSE" : "critical,CA:TRUE");
	if (purpose != X509_PURPOSE_ANY) {
		extension(NID_ext_key_usage, purpose == X509_PURPOSE_SSL_SERVER ? "serverAuth" : "clientAuth");
		if (issuer && purpose == X509_PURPOSE_SSL_SERVER) {
			extension(NID_subject_alt_name, "IP:127.0.0.1");
		}
	}
	if (X509_sign(cert.get(), signer, EVP_sha256()) <= 0) {
		throw std::runtime_error("sign test certificate");
	}
	return cert;
}

/**
 * @brief Write generated credentials only into the owned test directory.
 * @param path Destination in the owned fixture directory.
 * @param cert Certificate if writing a public file.
 * @param key Private key when writing an identity key.
 */
void save_identity(const std::filesystem::path &path, X509 *cert, EVP_PKEY *key = nullptr)
{
	std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new_file(path.c_str(), "wb"), BIO_free);
	if (!out || ::chmod(path.c_str(), 0600) != 0 ||
	    (key ? PEM_write_bio_PrivateKey(out.get(), key, nullptr, nullptr, 0, nullptr, nullptr) :
		   PEM_write_bio_X509(out.get(), cert)) != 1) {
		throw std::runtime_error("write private test identity");
	}
}

/** @brief Own the credential files for one independent admission test. */
class TlsMaterialTest : public ::testing::Test {
    protected:
	/** @brief Create an isolated material directory with empty CA, certificate, and key inputs. */
	void SetUp() override
	{
		std::string pattern = (std::filesystem::temp_directory_path() / "kinetum_tls_material.XXXXXX").string();
		char *created = ::mkdtemp(pattern.data());
		ASSERT_NE(created, nullptr);
		root_ = created;
		ASSERT_EQ(::chmod(root_.c_str(), 0700), 0);
		for (const char *name : {"ca.pem", "cert.pem", "key.pem"}) {
			std::ofstream file(root_ / name, std::ios::binary | std::ios::trunc);
			ASSERT_TRUE(file.good());
			ASSERT_EQ(::chmod((root_ / name).c_str(), 0600), 0);
		}
	}

	/** @brief Remove only this fixture's owned material directory. */
	void TearDown() override
	{
		if (!root_.empty()) {
			std::error_code error;
			std::filesystem::remove_all(root_, error);
		}
	}

	std::filesystem::path root_;  ///< Isolated test material root.

	/**
	 * @brief Issue one leaf and its dedicated CA, retaining the other peer's trust path.
	 * @param name Identity basename in this fixture.
	 * @param purpose Server or operator certificate usage.
	 * @param peer_ca Issuers this identity trusts for the remote peer.
	 * @return Credential paths for this identity.
	 */
	tls_identity_paths identity(const char *name, int purpose, const std::filesystem::path &peer_ca) const
	{
		const auto prefix = (root_ / name).string();
		const auto issuer_name = std::string(name) + " CA";
		auto ca_key = identity_key();
		auto ca = issue(ca_key.get(), issuer_name.c_str(), 1, nullptr, ca_key.get(), purpose);
		auto key = identity_key();
		auto leaf = issue(key.get(), name, 2, ca.get(), ca_key.get(), purpose);
		save_identity(prefix + "-ca.pem", ca.get());
		save_identity(prefix + ".pem", leaf.get());
		save_identity(prefix + ".key", nullptr, key.get());
		return {prefix + ".pem", prefix + ".key", peer_ca.string()};
	}

	/** @return Server and operator credentials with independent issuers. */
	std::pair<tls_identity_paths, tls_identity_paths> identities() const
	{
		return {identity("server", X509_PURPOSE_SSL_SERVER, root_ / "operator-ca.pem"),
			identity("operator", X509_PURPOSE_SSL_CLIENT, root_ / "server-ca.pem")};
	}
};

/** @brief Reject every configured empty PEM before creating TLS credentials. */
TEST_F(TlsMaterialTest, configured_empty_material_is_rejected)
{
	tls_identity_paths inputs{(root_ / "cert.pem").string(), (root_ / "key.pem").string(),
				  (root_ / "ca.pem").string()};
	EXPECT_FALSE(make_server_credentials(inputs).is_ok());
	EXPECT_FALSE(make_channel_credentials(inputs).is_ok());
	inputs.key_pem_path.clear();
	EXPECT_FALSE(make_channel_credentials(inputs).is_ok());
}

/** @brief Check local key ownership, complete input and certificate roles before bind. */
TEST_F(TlsMaterialTest, validates_the_complete_identity_and_issuer_bundle)
{
	auto [server, client] = identities();
	if constexpr (KINETUM_TEST_INFO_ENABLE_TLS == 0) {
		EXPECT_FALSE(make_server_credentials(server).is_ok());
		EXPECT_FALSE(make_channel_credentials(client).is_ok());
		return;
	}
	ASSERT_TRUE(make_server_credentials(server).is_ok());
	ASSERT_TRUE(make_channel_credentials(client).is_ok());
	EXPECT_FALSE(make_server_credentials(client).is_ok());
	auto wrong_purpose = server;
	wrong_purpose.ca_pem_path = client.ca_pem_path;
	EXPECT_FALSE(make_server_credentials(wrong_purpose).is_ok());
	wrong_purpose = client;
	wrong_purpose.ca_pem_path = server.ca_pem_path;
	EXPECT_FALSE(make_channel_credentials(wrong_purpose).is_ok());
	ASSERT_EQ(::chmod(root_.c_str(), 0111), 0);
	EXPECT_TRUE(make_server_credentials(server).is_ok());
	ASSERT_EQ(::chmod(root_.c_str(), 0700), 0);
	auto mismatch = server;
	mismatch.key_pem_path = client.key_pem_path;
	EXPECT_FALSE(make_server_credentials(mismatch).is_ok());
	auto leaf_trust = server;
	leaf_trust.ca_pem_path = client.cert_pem_path;
	EXPECT_FALSE(make_server_credentials(leaf_trust).is_ok());
	ASSERT_EQ(::chmod(server.key_pem_path.c_str(), 0644), 0);
	EXPECT_FALSE(make_server_credentials(server).is_ok());
	ASSERT_EQ(::chmod(server.key_pem_path.c_str(), 0600), 0);
	std::ofstream(server.ca_pem_path, std::ios::app) << "trailing non-certificate";
	std::ofstream(client.ca_pem_path, std::ios::app) << "trailing non-certificate";
	EXPECT_FALSE(make_server_credentials(server).is_ok());
	EXPECT_FALSE(make_channel_credentials(client).is_ok());
}

/** @brief An expired issuer later in the bundle and an indirect key path both reject. */
TEST_F(TlsMaterialTest, checks_every_issuer_and_uses_an_exact_key_path)
{
	auto [server, client] = identities();
	if constexpr (KINETUM_TEST_INFO_ENABLE_TLS == 0) {
		EXPECT_FALSE(make_channel_credentials(client).is_ok());
		return;
	}
	auto indirect = server;
	indirect.key_pem_path = (root_ / "indirect.key").string();
	ASSERT_EQ(::symlink(server.key_pem_path.c_str(), indirect.key_pem_path.c_str()), 0);
	EXPECT_FALSE(make_server_credentials(indirect).is_ok());
	auto key = identity_key();
	auto expired = issue(key.get(), "retired issuer", 7, nullptr, key.get());
	ASSERT_NE(X509_gmtime_adj(X509_getm_notBefore(expired.get()), -7200), nullptr);
	ASSERT_NE(X509_gmtime_adj(X509_getm_notAfter(expired.get()), -3600), nullptr);
	ASSERT_GT(X509_sign(expired.get(), key.get(), EVP_sha256()), 0);
	save_identity(root_ / "expired.pem", expired.get());
	for (const auto &issuer_file : {server.ca_pem_path, client.ca_pem_path}) {
		std::ifstream source(root_ / "expired.pem", std::ios::binary);
		ASSERT_TRUE(source.good());
		std::ofstream bundle(issuer_file, std::ios::binary | std::ios::app);
		bundle << source.rdbuf();
		ASSERT_TRUE(bundle.good());
	}
	EXPECT_FALSE(make_server_credentials(server).is_ok());
	EXPECT_FALSE(make_channel_credentials(client).is_ok());
}

/** @brief A correctly delimited certificate envelope must contain exactly one DER certificate. */
TEST_F(TlsMaterialTest, rejects_trailing_encoded_bytes_in_a_pem_block)
{
	auto [server, client] = identities();
	auto key = identity_key();
	auto ca = issue(key.get(), "additional issuer", 9, nullptr, key.get());
	// Reject unconsumed text inside an otherwise valid envelope as well as extra decoded bytes.
	std::ifstream input(server.cert_pem_path, std::ios::binary);
	ASSERT_TRUE(input.good());
	const std::string original{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
	const auto footer = original.find("-----END CERTIFICATE-----");
	ASSERT_NE(footer, std::string::npos);
	auto malformed = original;
	malformed.insert(footer, "-\n");
	std::ofstream(server.cert_pem_path, std::ios::binary) << malformed;
	EXPECT_FALSE(make_server_credentials(server).is_ok());
	std::ofstream(server.cert_pem_path, std::ios::binary) << original;
	const int size = i2d_X509(ca.get(), nullptr);
	ASSERT_GT(size, 0);
	std::vector<unsigned char> bytes(static_cast<std::size_t>(size) + 1, 0);
	auto *cursor = bytes.data();
	ASSERT_EQ(i2d_X509(ca.get(), &cursor), size);
	for (const auto &issuer_file : {server.ca_pem_path, client.ca_pem_path}) {
		std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new_file(issuer_file.c_str(), "ab"), BIO_free);
		ASSERT_TRUE(out);
		ASSERT_GT(PEM_write_bio(out.get(), "CERTIFICATE", "", bytes.data(), static_cast<long>(bytes.size())),
			  0);
	}
	EXPECT_FALSE(make_server_credentials(server).is_ok());
	EXPECT_FALSE(make_channel_credentials(client).is_ok());
}

/**
 * @brief Verify one generated RPC receives a pre-publication transport refusal.
 * @tparam request_type Generated request for the selected RPC.
 * @tparam reply_type Its corresponding reply.
 * @param stub Connected client using one of the admitted transports.
 * @param method Exact RPC to exercise.
 */
template <class request_type, class reply_type>
void expect_starting(control::v1::ControlService::Stub &stub,
		     grpc::Status (control::v1::ControlService::Stub::*method)(grpc::ClientContext *,
									       const request_type &, reply_type *))
{
	grpc::ClientContext context;
	context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
	request_type request;
	reply_type reply;
	const auto observed = (stub.*method)(&context, request, &reply);
	EXPECT_EQ(observed.error_code(), grpc::StatusCode::UNAVAILABLE);
	EXPECT_EQ(observed.error_message(), "starting");
}

/** @brief A partially bound launch retires its listener before the same local name can be retried. */
TEST_F(TlsMaterialTest, binds_both_transports_or_neither)
{
	auto [server_identity, client_identity] = identities();
	if constexpr (KINETUM_TEST_INFO_ENABLE_TLS == 0) {
		EXPECT_FALSE(select_control_target("127.0.0.1:7443", control_role::CP, client_identity).is_ok());
		return;
	}
	kinetum::test::control_socket_fixture fixture;
	std::unique_ptr<cp::config_store> store;
	std::optional<cp::control_loop> loop;
	cp::control_service_impl service;
	unique_fd occupied(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	ASSERT_GE(occupied.get(), 0);
	sockaddr_in addr{};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_EQ(::bind(occupied.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof(addr)), 0);
	ASSERT_EQ(::listen(occupied.get(), 1), 0);
	socklen_t length = sizeof(addr);
	ASSERT_EQ(::getsockname(occupied.get(), reinterpret_cast<sockaddr *>(&addr), &length), 0);
	const auto address = "127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
	network_control_endpoint remote{address, server_identity};
	{
		auto lease = control_socket::acquire(fixture.endpoint(), control_role::CP);
		ASSERT_TRUE(lease.is_ok()) << lease.error().message();
		auto failed = std::move(*lease).start(service, remote);
		EXPECT_FALSE(failed.is_ok());
		EXPECT_TRUE(std::filesystem::is_empty(fixture.path().parent_path()));
	}
	occupied = unique_fd{};
	auto lease = control_socket::acquire(fixture.endpoint(), control_role::CP);
	ASSERT_TRUE(lease.is_ok()) << lease.error().message();
	auto server = std::move(*lease).start(service, remote);
	ASSERT_TRUE(server.is_ok()) << server.error().message();
	using stub_type = control::v1::ControlService::Stub;
	std::vector<std::unique_ptr<stub_type>> clients;
	clients.reserve(3);
	for (const auto &target :
	     {control_target(fixture.path()), control_target(network_control_endpoint{address, client_identity})}) {
		auto channel = connect_control_target(target, control_role::CP);
		ASSERT_TRUE(channel.is_ok()) << channel.error().message();
		auto stub = control::v1::ControlService::NewStub(*channel);
		expect_starting(*stub, &stub_type::SetConfigSnapshot);
		expect_starting(*stub, &stub_type::ConfirmConfig);
		expect_starting(*stub, &stub_type::Rollback);
		expect_starting(*stub, &stub_type::ListSnapshots);
		expect_starting(*stub, &stub_type::GetActiveSnapshot);
		expect_starting(*stub, &stub_type::ConfigureGuardrails);
		expect_starting(*stub, &stub_type::GetGuardrails);
		expect_starting(*stub, &stub_type::GetStats);
		expect_starting(*stub, &stub_type::HealthCheck);
		clients.push_back(std::move(stub));
	}
	const auto store_path = root_ / "store";
	ASSERT_TRUE(std::filesystem::create_directory(store_path));
	ASSERT_EQ(::chmod(store_path.c_str(), 0700), 0);
	auto opened = cp::config_store::open(store_path);
	ASSERT_TRUE(opened.is_ok()) << opened.error().message();
	store = std::move(*opened);
	loop.emplace(store.get(), nullptr);
	ASSERT_TRUE(loop->initialization_status().is_ok());
	service.publish(*store, nullptr, *loop, nullptr);
	const auto new_client = identity("other-operator", X509_PURPOSE_SSL_CLIENT, client_identity.ca_pem_path);
	auto denied_channel = connect_control_target(network_control_endpoint{address, new_client}, control_role::CP);
	ASSERT_TRUE(denied_channel.is_ok()) << denied_channel.error().message();
	auto denied_stub = control::v1::ControlService::NewStub(*denied_channel);
	grpc::ClientContext denied_context;
	denied_context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
	control::v1::HealthCheckRequest denied_request;
	control::v1::HealthCheckResponse denied_reply;
	EXPECT_FALSE(denied_stub->HealthCheck(&denied_context, denied_request, &denied_reply).ok());
	auto fresh = connect_control_target(network_control_endpoint{address, client_identity}, control_role::CP);
	ASSERT_TRUE(fresh.is_ok()) << fresh.error().message();
	clients.push_back(control::v1::ControlService::NewStub(*fresh));
	for (const auto &stub : clients) {
		grpc::ClientContext context;
		context.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));
		control::v1::HealthCheckRequest request;
		control::v1::HealthCheckResponse reply;
		ASSERT_TRUE(stub->HealthCheck(&context, request, &reply).ok());
		EXPECT_EQ(reply.status(), control::v1::HealthCheckResponse::STATUS_SERVING);
	}
}
}  // namespace
}  // namespace kinetum::common
