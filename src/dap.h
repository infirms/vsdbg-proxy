#ifndef VSDBG_PROXY_DAP_H_
#define VSDBG_PROXY_DAP_H_

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "nlohmann/json.hpp"
#include "platform.h"

namespace vsdbg_proxy {

class MessageReader {
 public:
  explicit MessageReader(platform::Handle handle);

  bool Read(std::string& body);

 private:
  platform::Handle handle_;
  std::string buffer_;
};

std::string Frame(std::string_view body);

// Parses a client DAP request for `command` and returns its seq and arguments.
struct DapRequest {
  std::uint64_t seq = 0;
  nlohmann::json arguments;
};

std::optional<DapRequest> ParseDapRequest(std::string_view body,
                                          std::string_view command);

// Parses an adapter DAP reverse request to launch a terminal process.
struct RunInTerminalRequest {
  std::uint64_t seq = 0;
  std::string kind;
  std::vector<std::string> args;
};

std::optional<RunInTerminalRequest> ParseRunInTerminalRequest(
    std::string_view body);

// Builds a successful DAP response for a runInTerminal reverse request.
std::string BuildRunInTerminalResponse(std::uint64_t seq,
                                       std::uint32_t process_id);

// Parses a client DAP request and merges envFile entries into an existing
// launch or attach environment array. Invalid JSON passes through unchanged.
void PrepareClientMessage(std::string& body);

}  // namespace vsdbg_proxy

#endif  // VSDBG_PROXY_DAP_H_
