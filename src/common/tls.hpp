// Copyright (c) 2026 Fleming Patel. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

/**
 * @file tls.hpp
 * @brief Mutual-TLS credentials for network control connections.
 * @author Fleming Patel
 *
 * Each peer supplies its own certificate chain and key, and a separate CA bundle
 * for the other peer. The credential factories pass gRPC the same bytes they validated.
 */

#include <memory>
#include <string>
#include <string_view>

#include "src/common/status_or.hpp"

#include <grpcpp/security/credentials.h>
#include <grpcpp/security/server_credentials.h>

namespace kinetum::common
{

/** @brief File paths for one identity and the CA bundle that authenticates its peer. */
struct tls_identity_paths {
	std::string cert_pem_path;  ///< Leaf certificate followed by its intermediates.
	std::string key_pem_path;   ///< Owner-private matching key.
	std::string ca_pem_path;    ///< Explicit trusted peer issuers.

	/** @return Whether any TLS path was requested. */
	[[nodiscard]] bool requested() const noexcept;
	/** @return Success when TLS is enabled and all three paths are exact and absolute. */
	[[nodiscard]] status validate() const;

	/**
	 * @brief Consume one TLS path option and reject duplicate, blank or missing values.
	 * @param index Current argument, advanced past the accepted value.
	 * @param argc Argument count.
	 * @param argv Process argument vector.
	 * @return Whether the option belonged to the identity, or an admission error.
	 */
	[[nodiscard]] status_or<bool> consume(int &index, int argc, char **argv);
};

/**
 * @param paths CP identity and dedicated operator issuers.
 * @return Server credentials requiring verified operator identities, or a local admission error.
 */
[[nodiscard]] status_or<std::shared_ptr<grpc::ServerCredentials>>
make_server_credentials(const tls_identity_paths &paths);
/**
 * @param paths Operator identity and trusted CP issuers.
 * @return Client credentials using explicit CP issuer trust, or a local admission error.
 */
[[nodiscard]] status_or<std::shared_ptr<grpc::ChannelCredentials>>
make_channel_credentials(const tls_identity_paths &paths);

}  // namespace kinetum::common
