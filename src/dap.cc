#include "dap.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include "nlohmann/json.hpp"

namespace vsdbg_proxy {
namespace {

constexpr std::size_t kMaxMessageSize = 64 * 1024 * 1024;
constexpr std::size_t kMaxHeaderSize = 64 * 1024;

std::string_view TrimAscii(std::string_view text) {
  const auto first = text.find_first_not_of(" \t\r\n");
  if (first == std::string_view::npos) {
    return {};
  }
  const auto last = text.find_last_not_of(" \t\r\n");
  return text.substr(first, last - first + 1);
}

bool IEqualsAscii(std::string_view a, std::string_view b) {
  return std::ranges::equal(a, b, [](char x, char y) {
    return std::tolower(static_cast<unsigned char>(x)) ==
           std::tolower(static_cast<unsigned char>(y));
  });
}

bool ParseContentLength(std::string_view headers, std::size_t& length) {
  bool found = false;
  std::size_t line_start = 0;
  while (line_start < headers.size()) {
    std::size_t line_end = headers.find("\r\n", line_start);
    if (line_end == std::string_view::npos) {
      line_end = headers.size();
    }
    const std::string_view line =
        headers.substr(line_start, line_end - line_start);
    const auto colon = line.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view key = TrimAscii(line.substr(0, colon));
      if (IEqualsAscii(key, "content-length")) {
        if (found) {
          return false;
        }
        found = true;
        const std::string_view value = TrimAscii(line.substr(colon + 1));
        if (value.empty()) {
          return false;
        }
        std::size_t parsed = 0;
        const auto [ptr, error] =
            std::from_chars(value.data(), value.data() + value.size(), parsed);
        if (error != std::errc{} || ptr != value.data() + value.size() ||
            parsed > kMaxMessageSize) {
          return false;
        }
        length = parsed;
      }
    }
    line_start = line_end + 2;
  }
  return found;
}

bool NormalizeExternalConsole(nlohmann::json& arguments) {
  auto external = arguments.find("externalConsole");
  if (external == arguments.end()) {
    return false;
  }
  if (external->is_boolean() && external->get<bool>() &&
      !arguments.contains("console")) {
    arguments["console"] = "externalTerminal";
  }
  arguments.erase(external);
  return true;
}

bool ApplyEnvFile(nlohmann::json& arguments) {
  auto env_file = arguments.find("envFile");
  if (env_file == arguments.end() || !env_file->is_string()) {
    return false;
  }
  const std::string& path = env_file->get_ref<const std::string&>();
  if (path.empty()) {
    return false;
  }
  std::ifstream file{std::filesystem::path(path)};
  if (!file.is_open()) {
    return false;
  }
  bool changed = false;
  auto& environment = arguments["environment"];
  if (!environment.is_array()) {
    environment = nlohmann::json::array();
    changed = true;
  }
  std::string line;
  while (std::getline(file, line)) {
    const std::string_view trimmed = TrimAscii(line);
    if (trimmed.empty() || trimmed.front() == '#') {
      continue;
    }
    const auto equals = trimmed.find('=');
    if (equals == std::string_view::npos) {
      continue;
    }
    const std::string name(TrimAscii(trimmed.substr(0, equals)));
    std::string value(TrimAscii(trimmed.substr(equals + 1)));
    if (name.empty()) {
      continue;
    }
    if (value.size() >= 2 &&
        ((value.front() == '"' && value.back() == '"') ||
         (value.front() == '\'' && value.back() == '\''))) {
      value = value.substr(1, value.size() - 2);
    }
    const bool exists = std::any_of(
        environment.begin(), environment.end(), [&](const auto& entry) {
          return entry.is_object() && entry.value("name", "") == name;
        });
    if (!exists) {
      environment.push_back({{"name", name}, {"value", value}});
      changed = true;
    }
  }
  return changed;
}

}  // namespace

std::optional<DapRequest> ParseDapRequest(std::string_view body,
                                          std::string_view command) {
  if (body.find("\"request\"") == std::string_view::npos ||
      body.find(command) == std::string_view::npos) {
    return std::nullopt;
  }

  nlohmann::json document =
      nlohmann::json::parse(body.begin(), body.end(), nullptr, false);
  if (document.is_discarded() || !document.is_object()) {
    return std::nullopt;
  }
  const auto type = document.find("type");
  if (type == document.end() || !type->is_string() ||
      type->get_ref<const std::string&>() != "request") {
    return std::nullopt;
  }
  const auto command_it = document.find("command");
  if (command_it == document.end() || !command_it->is_string() ||
      command_it->get_ref<const std::string&>() != command) {
    return std::nullopt;
  }
  const auto seq = document.find("seq");
  if (seq == document.end() || !seq->is_number_integer()) {
    return std::nullopt;
  }
  const std::int64_t parsed_seq = seq->get<std::int64_t>();
  if (parsed_seq < 0) {
    return std::nullopt;
  }
  auto arguments = document.find("arguments");
  if (arguments == document.end() || !arguments->is_object()) {
    return std::nullopt;
  }
  return DapRequest{static_cast<std::uint64_t>(parsed_seq),
                    std::move(*arguments)};
}

std::optional<RunInTerminalRequest> ParseRunInTerminalRequest(
    std::string_view body) {
  const auto request = ParseDapRequest(body, "runInTerminal");
  if (!request) {
    return std::nullopt;
  }
  const auto kind = request->arguments.find("kind");
  if (kind == request->arguments.end() || !kind->is_string()) {
    return std::nullopt;
  }
  const auto args = request->arguments.find("args");
  if (args == request->arguments.end() || !args->is_array()) {
    return std::nullopt;
  }

  RunInTerminalRequest parsed;
  parsed.seq = request->seq;
  parsed.kind = kind->get<std::string>();
  parsed.args.reserve(args->size());
  for (const auto& arg : *args) {
    if (!arg.is_string()) {
      return std::nullopt;
    }
    parsed.args.push_back(arg.get<std::string>());
  }
  return parsed;
}

std::string BuildRunInTerminalResponse(std::uint64_t seq,
                                       std::uint32_t process_id) {
  nlohmann::json response;
  response["type"] = "response";
  response["seq"] = 0;
  response["command"] = "runInTerminal";
  response["request_seq"] = seq;
  response["success"] = true;
  response["body"] = {{"processId", process_id},
                      {"shellProcessId", process_id}};
  return response.dump();
}

MessageReader::MessageReader(platform::Handle handle) : handle_(handle) {}

bool MessageReader::Read(std::string& body) {
  for (;;) {
    const auto header_end = buffer_.find("\r\n\r\n");
    if (header_end == std::string::npos && buffer_.size() > kMaxHeaderSize) {
      return false;
    }
    if (header_end != std::string::npos) {
      if (header_end > kMaxHeaderSize) {
        return false;
      }
      std::size_t length = 0;
      if (!ParseContentLength(std::string_view(buffer_).substr(0, header_end),
                              length)) {
        return false;
      }
      const std::size_t body_start = header_end + 4;
      if (buffer_.size() >= body_start + length) {
        body.assign(buffer_, body_start, length);
        buffer_.erase(0, body_start + length);
        return true;
      }
    }

    char chunk[8192];
    std::size_t read = 0;
    if (!platform::ReadSome(handle_, chunk, sizeof(chunk), read)) {
      return false;
    }
    buffer_.append(chunk, read);
  }
}

std::string Frame(std::string_view body) {
  std::string out;
  out.reserve(32 + body.size());
  out += "Content-Length: ";
  out += std::to_string(body.size());
  out += "\r\n\r\n";
  out.append(body);
  return out;
}

void PrepareClientMessage(std::string& body) {
  if (body.find("\"launch\"") == std::string::npos &&
      body.find("\"attach\"") == std::string::npos) {
    return;
  }
  auto message = nlohmann::json::parse(body, nullptr, false);
  if (message.is_discarded() || !message.is_object()) {
    return;
  }
  const auto type = message.find("type");
  const auto command = message.find("command");
  if (type == message.end() || !type->is_string() ||
      type->get_ref<const std::string&>() != "request" ||
      command == message.end() || !command->is_string()) {
    return;
  }
  auto arguments = message.find("arguments");
  if (arguments == message.end() || !arguments->is_object()) {
    return;
  }
  const std::string& command_name = command->get_ref<const std::string&>();
  bool changed = false;
  if (command_name == "launch") {
    changed = NormalizeExternalConsole(*arguments);
  }
  if (command_name == "launch" || command_name == "attach") {
    changed = ApplyEnvFile(*arguments) || changed;
  }
  if (changed) {
    body = message.dump();
  }
}

}  // namespace vsdbg_proxy
