// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/**
 * @file tls.cpp
 * @brief Admit server and operator credentials for mutual TLS.
 * @author Fleming Patel
 */

#include "src/common/tls.hpp"

#include <filesystem>
#include <limits>
#include <utility>

#include <sys/stat.h>

#include "src/common/file_io.hpp"
#include "src/common/held_file.hpp"

#if KINETUM_TLS_HELPERS_ENABLED
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#endif

namespace kinetum::common
{

namespace
{

#if KINETUM_TLS_HELPERS_ENABLED

// =============================================================================
// Certificate purpose, validity and key strength
// =============================================================================

/** @brief Sole owner of a decoded X.509 certificate. */
using certificate = std::unique_ptr<X509, decltype(&X509_free)>;
/** @brief Memory BIO borrowing an admitted PEM buffer. */
using memory_bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
/** @brief Sole owner of a decoded private key. */
using private_key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

/**
 * @brief Check a certificate's issuer name and signature against its own public key.
 *
 * @param cert Certificate to inspect.
 * @return True for a self-signed certificate.
 */
bool is_self_signed(X509 *cert)
{
	X509_NAME *subject = X509_get_subject_name(cert);
	X509_NAME *issuer = X509_get_issuer_name(cert);
	EVP_PKEY *public_key = X509_get0_pubkey(cert);
	return subject != nullptr && issuer != nullptr && public_key != nullptr &&
	       X509_NAME_cmp(subject, issuer) == 0 && X509_verify(cert, public_key) == 1;
}

/**
 * @brief Admit the certificate's complete validity interval against the system wall clock.
 * @param cert Certificate being loaded.
 * @return Time admission result.
 */
status check_certificate_time(X509 *cert)
{
	const auto *begin = X509_get0_notBefore(cert);
	const auto *end = X509_get0_notAfter(cert);
	if (!begin || !end) {
		return status::invalid_argument("certificate validity interval is absent");
	}
	const int starts = X509_cmp_current_time(begin);
	const int expires = X509_cmp_current_time(end);
	if (starts == 0 || expires == 0) {
		return status::invalid_argument("malformed certificate validity interval");
	}
	if (starts > 0) {
		return status::invalid_argument("certificate is not yet valid");
	}
	if (expires < 0) {
		return status::invalid_argument("certificate has expired");
	}
	return status::ok();
}

/** Minimum admitted RSA public-key width. */
constexpr int MIN_RSA_KEY_BITS = 2048;

/** Minimum admitted elliptic-curve public-key width. */
constexpr int MIN_EC_KEY_BITS = 256;

/**
 * @brief Validate one decoded certificate for its actual leaf or issuer role.
 * @param cert Decoded certificate.
 * @param issuer Require CA usage.
 * @param purpose TLS purpose for the identity chain or peer issuers.
 * @return Certificate admission result.
 */
status validate_certificate(X509 *cert, bool issuer, int purpose)
{
	auto validity = check_certificate_time(cert);
	if (!validity.is_ok()) {
		return validity;
	}
	if (issuer != (X509_check_ca(cert) > 0) || X509_check_purpose(cert, purpose, issuer ? 1 : 0) <= 0 ||
	    (!issuer && is_self_signed(cert))) {
		return status::invalid_argument("certificate is unsuitable for its control identity role");
	}
	const EVP_PKEY *key = X509_get0_pubkey(cert);
	if (!key) {
		return status::invalid_argument("certificate has no public key");
	}
	const int type = EVP_PKEY_base_id(key);
	const int bits = EVP_PKEY_bits(key);
	if (bits <= 0 || (type == EVP_PKEY_RSA && bits < MIN_RSA_KEY_BITS) ||
	    (type == EVP_PKEY_EC && bits < MIN_EC_KEY_BITS) ||
	    (type != EVP_PKEY_RSA && type != EVP_PKEY_EC && type != EVP_PKEY_ED25519 && type != EVP_PKEY_ED448)) {
		return status::invalid_argument("unacceptable control certificate public key");
	}
	return status::ok();
}

// =============================================================================
// PEM files, certificate chains and private keys
// =============================================================================

/**
 * @brief Skip blank lines between complete PEM objects.
 * @param input Unconsumed PEM bytes.
 */
void trim_pem_space(std::string_view &input)
{
	while (!input.empty()) {
		const auto newline = input.find('\n');
		const auto line = input.substr(0, newline);
		if (line.find_first_not_of(" \t\r") != std::string_view::npos) {
			return;
		}
		input.remove_prefix(newline == std::string_view::npos ? input.size() : newline + 1);
	}
}

/**
 * @brief Take exactly one PEM block of the expected kind, leaving subsequent bytes for admission.
 * @param input Unconsumed buffer, advanced over the returned object.
 * @param label Expected PEM object type.
 * @return Borrowed complete block or a syntax error.
 */
status_or<std::string_view> take_pem(std::string_view &input, std::string_view label)
{
	trim_pem_space(input);
	const std::string begin = "-----BEGIN " + std::string(label) + "-----";
	const std::string end = "-----END " + std::string(label) + "-----";
	if (!input.starts_with(begin) ||
	    !(input.substr(begin.size()).starts_with("\n") || input.substr(begin.size()).starts_with("\r\n"))) {
		return status::invalid_argument("unexpected PEM block or trailing material");
	}
	const auto last = input.find(end, begin.size());
	if (last == std::string_view::npos || input[last - 1] != '\n') {
		return status::invalid_argument("incomplete PEM block");
	}
	// OpenSSL's PEM reader permits a soft end marker inside base64. Every byte in our
	// envelope must belong to the encoded object or its line formatting.
	constexpr std::string_view PAYLOAD_BYTES =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \t\r\n";
	if (input.substr(begin.size(), last - begin.size()).find_first_not_of(PAYLOAD_BYTES) !=
	    std::string_view::npos) {
		return status::invalid_argument("invalid character in PEM data");
	}
	const auto block = input.substr(0, last + end.size());
	input.remove_prefix(block.size());
	if (!input.empty()) {
		const auto newline = input.find('\n');
		if (input.substr(0, newline).find_first_not_of(" \r\t") != std::string_view::npos) {
			return status::invalid_argument("PEM delimiter must end its line");
		}
	}
	trim_pem_space(input);
	return block;
}

/**
 * @brief Read bounded regular-file bytes through the same descriptor used to admit their owner and mode.
 * @param path Exact PEM filename.
 * @param secret Enforce private key permissions.
 * @return Admitted bytes or a path/reading error.
 */
status_or<std::string> read_material(const std::string &path, bool secret)
{
	held_file_policy policy;
	policy.required_owner_uid.reset();
	policy.require_process_ownership = true;
	policy.maximum_size_bytes = DEFAULT_MAX_FILE_SIZE;
	policy.forbidden_mode_bits = secret ? 0077U : 0022U;
	policy.required_mode_bits = secret ? S_IRUSR : 0U;
	auto held = open_held_regular_file(path, policy);
	if (!held.is_ok()) {
		return std::move(held).error();
	}
	auto bytes = read_held_file(*held, DEFAULT_MAX_FILE_SIZE);
	if (!bytes.is_ok()) {
		return bytes;
	}
	if (bytes->empty() || bytes->find('\0') != std::string::npos ||
	    bytes->size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
		return status::invalid_argument("empty or invalid TLS material: " + path);
	}
	return bytes;
}

/** @brief Own a single decoded DER buffer for the lifetime of its decoder. */
struct pem_bytes {
	unsigned char *data{};	///< OpenSSL allocation transferred by PEM_bytes_read_bio.
	long size{};		///< Exact DER extent.
	/** @brief Prepare empty output for the PEM decoder. */
	pem_bytes() = default;
	pem_bytes(const pem_bytes &) = delete;
	pem_bytes &operator=(const pem_bytes &) = delete;
	/** @brief Cleanse and retire the decoded bytes. */
	~pem_bytes()
	{
		OPENSSL_clear_free(data, size > 0 ? static_cast<std::size_t>(size) : 0U);
	}
};

/** @brief Refuse interactive decryption. @return Zero password bytes. */
int no_password(char *, int, int, void *) noexcept
{
	return 0;
}

/**
 * @brief Decode one unencrypted PEM envelope without discarding a subsequent object.
 * @param input Remaining input, advanced on a complete envelope.
 * @param label Exact object label.
 * @param der Empty owner receiving the OpenSSL allocation.
 * @return Decode result.
 */
status decode_pem(std::string_view &input, const char *label, pem_bytes &der)
{
	auto block = take_pem(input, label);
	if (!block.is_ok()) {
		return std::move(block).error();
	}
	memory_bio bio(BIO_new_mem_buf(block->data(), static_cast<int>(block->size())), BIO_free);
	if (!bio || PEM_bytes_read_bio(&der.data, &der.size, nullptr, label, bio.get(), no_password, nullptr) != 1 ||
	    der.size <= 0) {
		return status::invalid_argument("invalid PEM object");
	}
	return status::ok();
}

/**
 * @brief Validate every certificate in a trust bundle or leaf-first identity chain.
 * @param input Exact chain or trust bundle bytes.
 * @param trust Validate every certificate as an issuer in a trust bundle.
 * @param purpose Expected TLS usage for this chain or trust bundle.
 * @return First decoded certificate, or an error from any block.
 */
status_or<certificate> read_certificates(std::string_view input, bool trust, int purpose)
{
	certificate first(nullptr, X509_free);
	certificate intermediate(nullptr, X509_free);
	X509 *previous = nullptr;
	do {
		pem_bytes der;
		const auto decoded = decode_pem(input, "CERTIFICATE", der);
		if (!decoded.is_ok()) {
			return decoded;
		}
		const unsigned char *cursor = der.data;
		certificate cert(d2i_X509(nullptr, &cursor, der.size), X509_free);
		if (!cert || cursor != der.data + der.size) {
			return status::invalid_argument("invalid or trailing certificate data");
		}
		const auto valid = validate_certificate(cert.get(), trust || first != nullptr, purpose);
		if (!valid.is_ok()) {
			return valid;
		}
		if (!trust && previous != nullptr &&
		    (X509_check_issued(cert.get(), previous) != X509_V_OK ||
		     X509_verify(previous, X509_get0_pubkey(cert.get())) != 1)) {
			return status::invalid_argument(
				"certificate chain is out of order or has an invalid signature");
		}
		previous = cert.get();
		if (!first) {
			first = std::move(cert);
		} else {
			intermediate = std::move(cert);
		}
	} while (!input.empty());
	return first;
}

/**
 * @brief Decode an unencrypted private key and compare it to the leaf public key.
 * @param input Exact PEM key bytes.
 * @param leaf Validated leaf certificate.
 * @return Key admission result.
 */
status validate_key(std::string_view input, X509 *leaf)
{
	trim_pem_space(input);
	for (const auto label : {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}) {
		if (!input.starts_with("-----BEGIN " + std::string(label) + "-----")) {
			continue;
		}
		pem_bytes der;
		const auto decoded = decode_pem(input, label, der);
		if (!decoded.is_ok() || !input.empty()) {
			return status::invalid_argument("expected one unencrypted private key");
		}
		const unsigned char *cursor = der.data;
		private_key key(nullptr, EVP_PKEY_free);
		if (std::string_view(label) == "PRIVATE KEY") {
			std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
				d2i_PKCS8_PRIV_KEY_INFO(nullptr, &cursor, der.size), PKCS8_PRIV_KEY_INFO_free);
			if (info) {
				key.reset(EVP_PKCS82PKEY(info.get()));
			}
		} else {
			const int type = std::string_view(label) == "RSA PRIVATE KEY" ? EVP_PKEY_RSA : EVP_PKEY_EC;
			key.reset(d2i_PrivateKey(type, nullptr, &cursor, der.size));
		}
		if (key && cursor == der.data + der.size && X509_check_private_key(leaf, key.get()) == 1) {
			return status::ok();
		}
		break;
	}
	return status::invalid_argument("invalid private key or certificate/key mismatch");
}

/** @brief Exact bytes used by gRPC after complete local admission. */
struct tls_material {
	std::string cert;  ///< Identity chain.
	std::string key;   ///< Private key.
	std::string ca;	   ///< Trusted peer issuers.
};

/**
 * @brief Load and validate each credential path for a single start.
 * @param paths Identity and peer trust paths.
 * @param purpose Server or client leaf usage.
 * @return Checked bytes ready for gRPC.
 */
status_or<tls_material> load_material(const tls_identity_paths &paths, int purpose)
{
	const auto shape = paths.validate();
	if (!shape.is_ok()) {
		return shape;
	}
	auto cert = read_material(paths.cert_pem_path, false);
	if (!cert.is_ok()) {
		return std::move(cert).error();
	}
	auto key = read_material(paths.key_pem_path, true);
	if (!key.is_ok()) {
		return std::move(key).error();
	}
	auto ca = read_material(paths.ca_pem_path, false);
	if (!ca.is_ok()) {
		return std::move(ca).error();
	}
	auto leaf = read_certificates(*cert, false, purpose);
	if (!leaf.is_ok()) {
		return std::move(leaf).error();
	}
	const int peer_purpose = purpose == X509_PURPOSE_SSL_SERVER ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER;
	auto roots = read_certificates(*ca, true, peer_purpose);
	if (!roots.is_ok()) {
		return std::move(roots).error();
	}
	const auto match = validate_key(*key, leaf->get());
	if (!match.is_ok()) {
		return match;
	}
	return tls_material{std::move(*cert), std::move(*key), std::move(*ca)};
}
#endif
}  // namespace

// =============================================================================
// TLS arguments and gRPC credentials
// =============================================================================

bool tls_identity_paths::requested() const noexcept
{
	return !cert_pem_path.empty() || !key_pem_path.empty() || !ca_pem_path.empty();
}

status tls_identity_paths::validate() const
{
#if KINETUM_TLS_HELPERS_ENABLED
	for (const std::string *value : {&cert_pem_path, &key_pem_path, &ca_pem_path}) {
		const std::filesystem::path path(*value);
		if (!path.is_absolute() || path.filename().empty() || path.lexically_normal().native() != *value ||
		    value->find("//") != std::string::npos || value->find('\0') != std::string::npos) {
			return status::invalid_argument(
				"mutual TLS requires exact absolute certificate, key and CA paths");
		}
	}
	return status::ok();
#else
	return status::failed_precondition("network control access requires TLS support");
#endif
}

status_or<bool> tls_identity_paths::consume(int &index, int argc, char **argv)
{
	const std::string_view arg(argv[index]);
	std::string *field = nullptr;
	if (arg == "--tls-cert") {
		field = &cert_pem_path;
	} else if (arg == "--tls-key") {
		field = &key_pem_path;
	} else if (arg == "--tls-ca") {
		field = &ca_pem_path;
	} else {
		return false;
	}
	if (!field->empty() || index + 1 >= argc || argv[index + 1][0] != '/') {
		return status::invalid_argument("duplicate or missing absolute path for " + std::string(arg));
	}
	*field = argv[++index];
	return true;
}

status_or<std::shared_ptr<grpc::ServerCredentials>> make_server_credentials(const tls_identity_paths &paths)
{
#if KINETUM_TLS_HELPERS_ENABLED
	auto pem = load_material(paths, X509_PURPOSE_SSL_SERVER);
	if (!pem.is_ok()) {
		return std::move(pem).error();
	}
	grpc::SslServerCredentialsOptions options;
	options.pem_root_certs = std::move(pem->ca);
	options.pem_key_cert_pairs.push_back({std::move(pem->key), std::move(pem->cert)});
	options.client_certificate_request = GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY;
	auto creds = grpc::SslServerCredentials(options);
	if (!creds) {
		return status::failed_precondition("gRPC rejected server credentials");
	}
	return creds;
#else
	return paths.validate();
#endif
}

status_or<std::shared_ptr<grpc::ChannelCredentials>> make_channel_credentials(const tls_identity_paths &paths)
{
#if KINETUM_TLS_HELPERS_ENABLED
	auto pem = load_material(paths, X509_PURPOSE_SSL_CLIENT);
	if (!pem.is_ok()) {
		return std::move(pem).error();
	}
	grpc::SslCredentialsOptions options;
	options.pem_root_certs = std::move(pem->ca);
	options.pem_private_key = std::move(pem->key);
	options.pem_cert_chain = std::move(pem->cert);
	auto creds = grpc::SslCredentials(options);
	if (!creds) {
		return status::failed_precondition("gRPC rejected client credentials");
	}
	return creds;
#else
	return paths.validate();
#endif
}

}  // namespace kinetum::common
