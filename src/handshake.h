#ifndef VSDBG_PROXY_HANDSHAKE_H_
#define VSDBG_PROXY_HANDSHAKE_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace vsdbg_proxy {

struct HandshakeRequest {
  std::uint64_t seq = 0;
  std::string value;
};

// Returns the parsed handshake reverse request when `body` is a DAP request
// with `type == "request"`, `command == "handshake"`, and `arguments.value`.
std::optional<HandshakeRequest> ParseHandshakeRequest(std::string_view body);

// Computes the 3-digit prefix + Base64(SHA-256(value + license + license +
// salt)) signature expected by vsdbg's handshake validator.
std::string SignHandshake(std::string_view value);

// Builds the complete JSON body of a successful DAP handshake response.
std::string BuildHandshakeResponse(std::uint64_t seq, std::string_view value);

}  // namespace vsdbg_proxy

#endif  // VSDBG_PROXY_HANDSHAKE_H_
