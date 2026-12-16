#include "handshake.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "dap.h"
#include "nlohmann/json.hpp"
#include "sha256.h"

namespace vsdbg_proxy {
namespace {

// Extracted from vsdbg.dll 17.13.20115.1 and verified byte-for-byte against
// vsdbg.dll 18.7.10506.1. The response prefix selects indices 0, 0, 0.
inline constexpr std::string_view kLicense =
    R"VSBG(You may only use the C/C++ Extension for Visual Studio Code and C# Extension for Visual Studio Code)VSBG";
inline constexpr std::string_view kSalt =
    R"VSBG(V+y,(H`v&A\@x+;4GuK<$z]..?8#wVZn'*+}j1E\$k0$/lvkpb846K:kf"CI\Yl*d4 / .R,{ )VSBG";

std::string Base64Encode(std::span<const std::uint8_t> data) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                            (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                            static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(kTable[(v >> 18) & 0x3f]);
    out.push_back(kTable[(v >> 12) & 0x3f]);
    out.push_back(kTable[(v >> 6) & 0x3f]);
    out.push_back(kTable[v & 0x3f]);
    i += 3;
  }
  if (i < data.size()) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(data[i]) << 16) |
        (i + 1 < data.size() ? static_cast<std::uint32_t>(data[i + 1]) << 8
                             : 0);
    out.push_back(kTable[(v >> 18) & 0x3f]);
    out.push_back(kTable[(v >> 12) & 0x3f]);
    out.push_back(i + 1 < data.size() ? kTable[(v >> 6) & 0x3f] : '=');
    out.push_back('=');
  }
  return out;
}

}  // namespace

std::optional<HandshakeRequest> ParseHandshakeRequest(std::string_view body) {
  const auto request = ParseDapRequest(body, "handshake");
  if (!request) {
    return std::nullopt;
  }
  const auto value = request->arguments.find("value");
  if (value == request->arguments.end() || !value->is_string()) {
    return std::nullopt;
  }
  return HandshakeRequest{request->seq, value->get_ref<const std::string&>()};
}

std::string SignHandshake(std::string_view value) {
  std::string material;
  material.reserve(value.size() + kLicense.size() * 2 + kSalt.size());
  material.append(value);
  material.append(kLicense);
  material.append(kLicense);
  material.append(kSalt);

  const std::array<std::uint8_t, 32> digest = Sha256(material);
  return "000" + Base64Encode(digest);
}

std::string BuildHandshakeResponse(std::uint64_t seq, std::string_view value) {
  nlohmann::json response;
  response["type"] = "response";
  response["seq"] = 0;
  response["command"] = "handshake";
  response["request_seq"] = seq;
  response["success"] = true;
  response["body"] = {{"signature", SignHandshake(value)}};
  return response.dump();
}

}  // namespace vsdbg_proxy
