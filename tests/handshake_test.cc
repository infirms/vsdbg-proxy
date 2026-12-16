#include "handshake.h"

#include <array>
#include <cstdint>
#include <print>
#include <string>
#include <string_view>

#include "dap.h"
#include "nlohmann/json.hpp"
#include "sha256.h"

namespace {

int failures = 0;

void Check(bool condition, const char* expression, int line) {
  if (!condition) {
    std::println(stderr, "FAIL line {}: {}", line, expression);
    ++failures;
  }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

std::string HexEncode(const std::array<std::uint8_t, 32>& bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (std::uint8_t byte : bytes) {
    out.push_back(kHex[byte >> 4]);
    out.push_back(kHex[byte & 0x0f]);
  }
  return out;
}

void TestSha256() {
  const auto digest = vsdbg_proxy::Sha256("abc");
  CHECK(HexEncode(digest) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

void TestParsesRealVsdbgHandshake() {
  const std::string_view body =
      R"({"seq":2,"type":"request","command":"handshake","arguments":{"value":"r77+phvmzk7XDIQrRN3o2d3xF+vmnB/8e+fH8yKqYOA="}})";
  const auto request = vsdbg_proxy::ParseHandshakeRequest(body);
  CHECK(request.has_value());
  if (!request) {
    return;
  }
  CHECK(request->seq == 2);
  CHECK(request->value == "r77+phvmzk7XDIQrRN3o2d3xF+vmnB/8e+fH8yKqYOA=");

  const std::string signature = vsdbg_proxy::SignHandshake(request->value);
  CHECK(signature == "000EqlCbovy+uClbVTG0lrRcBvlAurwniKoDhmDU8B4gpw=");

  const nlohmann::json response = nlohmann::json::parse(
      vsdbg_proxy::BuildHandshakeResponse(request->seq, request->value));
  CHECK(response.at("type") == "response");
  CHECK(response.at("command") == "handshake");
  CHECK(response.at("request_seq") == 2);
  CHECK(response.at("success") == true);
  CHECK(response.at("body").at("signature") == signature);
}

void TestParsesReorderedFieldsAndEscapes() {
  const auto request = vsdbg_proxy::ParseHandshakeRequest(
      R"({"type":"request","arguments":{"other":[1,{"x":"y"}],"value":"abc"},"command":"handshake","seq":7})");
  CHECK(request.has_value());
  if (request) {
    CHECK(request->seq == 7);
    CHECK(request->value == "abc");
  }

  const auto escaped = vsdbg_proxy::ParseHandshakeRequest(
      R"({"seq":1,"type":"request","command":"handshake","arguments":{"value":"a\nb"}})");
  CHECK(escaped.has_value());
  if (escaped) {
    CHECK(escaped->value == "a\nb");
  }
}

void TestRunInTerminalRequestAndResponse() {
  const std::string_view body =
      R"({"seq":6,"type":"request","command":"runInTerminal","arguments":{"kind":"external","title":"program.exe","cwd":"","args":["C:\\vsdbg\\VsDebugConsole.exe","\\\\.\\pipe\\x","Local\\x","/AutoExit"]}})";
  const auto request = vsdbg_proxy::ParseRunInTerminalRequest(body);
  CHECK(request.has_value());
  if (request) {
    CHECK(request->seq == 6);
    CHECK(request->kind == "external");
    CHECK(request->args.size() == 4);
    CHECK(request->args[0] == "C:\\vsdbg\\VsDebugConsole.exe");
    CHECK(request->args[3] == "/AutoExit");

    const nlohmann::json response = nlohmann::json::parse(
        vsdbg_proxy::BuildRunInTerminalResponse(request->seq, 123));
    CHECK(response.at("type") == "response");
    CHECK(response.at("command") == "runInTerminal");
    CHECK(response.at("request_seq") == 6);
    CHECK(response.at("success") == true);
    CHECK(response.at("body").at("processId") == 123);
    CHECK(response.at("body").at("shellProcessId") == 123);
  }

  CHECK(
      !vsdbg_proxy::ParseRunInTerminalRequest(
           R"({"seq":6,"type":"request","command":"runInTerminal","arguments":{"kind":"external","args":["a",1]}})")
           .has_value());
  CHECK(
      !vsdbg_proxy::ParseRunInTerminalRequest(
           R"({"seq":6,"type":"request","command":"runInTerminal","arguments":{"args":["a"]}})")
           .has_value());
}

void TestIgnoresNonHandshakeMessages() {
  CHECK(
      !vsdbg_proxy::ParseHandshakeRequest(
           R"({"seq":3,"type":"event","event":"output","body":{"output":"\"command\":\"handshake\""}})")
           .has_value());
  CHECK(
      !vsdbg_proxy::ParseHandshakeRequest(
           R"({"seq":4,"type":"response","command":"handshake","request_seq":1,"success":true})")
           .has_value());
  CHECK(
      !vsdbg_proxy::ParseHandshakeRequest(
           R"({"seq":5,"type":"request","command":"handshake","arguments":{}})")
           .has_value());
  CHECK(!vsdbg_proxy::ParseHandshakeRequest("not json").has_value());
}

}  // namespace

int main() {
  TestSha256();
  TestParsesRealVsdbgHandshake();
  TestParsesReorderedFieldsAndEscapes();
  TestRunInTerminalRequestAndResponse();
  TestIgnoresNonHandshakeMessages();
  if (failures != 0) {
    std::println(stderr, "{} check(s) failed", failures);
    return 1;
  }
  std::println("handshake tests passed");
  return 0;
}
