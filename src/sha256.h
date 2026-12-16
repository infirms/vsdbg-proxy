#ifndef VSDBG_PROXY_SHA256_H_
#define VSDBG_PROXY_SHA256_H_

#include <array>
#include <cstdint>
#include <string_view>

namespace vsdbg_proxy {

// Returns the SHA-256 digest of `input` using a small self-contained C++23
// implementation (no OpenSSL or platform crypto dependency).
std::array<std::uint8_t, 32> Sha256(std::string_view input);

}  // namespace vsdbg_proxy

#endif  // VSDBG_PROXY_SHA256_H_
