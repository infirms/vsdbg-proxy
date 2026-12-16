#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <print>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "dap.h"
#include "handshake.h"
#include "platform.h"

namespace {

std::string PathToUtf8(const std::filesystem::path& path) {
  const std::u8string u8 = path.u8string();
  std::string out;
  out.reserve(u8.size());
  for (char8_t c : u8) {
    out.push_back(static_cast<char>(c));
  }
  return out;
}

std::filesystem::path PathFromUtf8(std::string_view text) {
  std::u8string u8;
  u8.reserve(text.size());
  for (const char c : text) {
    u8.push_back(static_cast<char8_t>(c));
  }
  return std::filesystem::path(u8);
}

void PrintUsage() {
  std::println(stderr,
               "usage: vsdbg-proxy --vsdbg <path-to-vsdbg.exe> [--log <file>]");
}

class Logger {
 public:
  explicit Logger(const std::filesystem::path& path) {
    if (!path.empty()) {
      log_.open(path, std::ios::app);
    }
  }
  Logger(const Logger&) = delete;
  Logger& operator=(const Logger&) = delete;

  void Log(std::string_view line) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!log_.is_open()) {
      return;
    }
    log_.write(line.data(), static_cast<std::streamsize>(line.size()));
    log_ << '\n';
    log_.flush();
  }

 private:
  std::ofstream log_;
  std::mutex mutex_;
};

class ChildStdin {
 public:
  explicit ChildStdin(vsdbg_proxy::platform::UniqueHandle handle)
      : handle_(std::move(handle)) {}
  ChildStdin(const ChildStdin&) = delete;
  ChildStdin& operator=(const ChildStdin&) = delete;
  ChildStdin(ChildStdin&&) = delete;
  ChildStdin& operator=(ChildStdin&&) = delete;

  bool Write(std::string_view data) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!handle_) {
      return false;
    }
    if (!vsdbg_proxy::platform::WriteAll(handle_.get(), data)) {
      handle_.Reset();
      return false;
    }
    return true;
  }

  void Close() {
    std::lock_guard<std::mutex> lock(mutex_);
    handle_.Reset();
  }

 private:
  vsdbg_proxy::platform::UniqueHandle handle_;
  std::mutex mutex_;
};

int Run(const std::vector<std::filesystem::path>& args) {
  const std::filesystem::path kVsdbgFlag(L"--vsdbg");
  const std::filesystem::path kLogFlag(L"--log");
  const std::filesystem::path kHelpFlag(L"--help");
  const std::filesystem::path kShortHelpFlag(L"-h");

  std::filesystem::path vsdbg_path;
  std::filesystem::path log_path;

  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::filesystem::path& arg = args[i];
    if (arg == kHelpFlag || arg == kShortHelpFlag) {
      PrintUsage();
      return 0;
    }
    if (arg == kVsdbgFlag || arg == kLogFlag) {
      if (i + 1 >= args.size()) {
        std::println(stderr, "vsdbg-proxy: missing value for {}",
                     PathToUtf8(arg));
        PrintUsage();
        return 2;
      }
      if (arg == kVsdbgFlag) {
        vsdbg_path = args[++i];
      } else {
        log_path = args[++i];
      }
      continue;
    }
    std::println(stderr, "vsdbg-proxy: unknown argument: {}", PathToUtf8(arg));
    PrintUsage();
    return 2;
  }

  if (vsdbg_path.empty()) {
    std::println(stderr, "vsdbg-proxy: --vsdbg is required");
    PrintUsage();
    return 2;
  }

  std::error_code error_code;
  if (!std::filesystem::is_regular_file(vsdbg_path, error_code)) {
    std::println(stderr, "vsdbg-proxy: vsdbg.exe not found at {}",
                 PathToUtf8(vsdbg_path));
    return 1;
  }

  auto logger = std::make_shared<Logger>(log_path);
  const std::vector<std::filesystem::path> vsdbg_args = {
      std::filesystem::path(L"--interpreter=vscode")};

  vsdbg_proxy::platform::ChildProcess child;
  std::string spawn_error;
  if (!vsdbg_proxy::platform::Spawn(vsdbg_path, vsdbg_args, child,
                                    spawn_error)) {
    std::println(stderr, "vsdbg-proxy: {}", spawn_error);
    logger->Log("spawn failed: " + spawn_error);
    return 1;
  }
  logger->Log("spawned vsdbg: " + PathToUtf8(vsdbg_path));

  auto child_stdin = std::make_shared<ChildStdin>(std::move(child.stdin_write));
  std::vector<std::unique_ptr<vsdbg_proxy::platform::ChildProcess>>
      external_consoles;
  const vsdbg_proxy::platform::Handle stdin_handle =
      vsdbg_proxy::platform::StdinHandle();
  const vsdbg_proxy::platform::Handle stdout_handle =
      vsdbg_proxy::platform::StdoutHandle();
  const vsdbg_proxy::platform::Handle stderr_handle =
      vsdbg_proxy::platform::StderrHandle();

  std::thread([stdin_handle, child_stdin, logger]() {
    vsdbg_proxy::MessageReader client_reader(stdin_handle);
    std::string body;
    while (client_reader.Read(body)) {
      vsdbg_proxy::PrepareClientMessage(body);
      if (!child_stdin->Write(vsdbg_proxy::Frame(body))) {
        logger->Log("failed to forward client message to vsdbg");
        break;
      }
    }
    child_stdin->Close();
  }).detach();

  std::thread([handle = std::move(child.stderr_read), stderr_handle]() {
    char chunk[4096];
    while (true) {
      std::size_t read = 0;
      if (!vsdbg_proxy::platform::ReadSome(handle.get(), chunk, sizeof(chunk),
                                           read)) {
        break;
      }
      if (!vsdbg_proxy::platform::WriteAll(stderr_handle,
                                           std::string_view(chunk, read))) {
        break;
      }
    }
  }).detach();

  vsdbg_proxy::MessageReader adapter_reader(child.stdout_read.get());
  std::string body;
  while (adapter_reader.Read(body)) {
    if (const auto request = vsdbg_proxy::ParseHandshakeRequest(body)) {
      logger->Log("answered handshake seq=" + std::to_string(request->seq));
      if (!child_stdin->Write(
              vsdbg_proxy::Frame(vsdbg_proxy::BuildHandshakeResponse(
                  request->seq, request->value)))) {
        logger->Log("failed to write handshake response to vsdbg");
        break;
      }
      continue;
    }

    if (const auto request = vsdbg_proxy::ParseRunInTerminalRequest(body);
        request.has_value() && request->kind == "external" &&
        !request->args.empty()) {
      const std::filesystem::path exe = PathFromUtf8(request->args.front());
      std::vector<std::filesystem::path> args;
      args.reserve(request->args.size() - 1);
      for (std::size_t i = 1; i < request->args.size(); ++i) {
        args.push_back(PathFromUtf8(request->args[i]));
      }
      auto console = std::make_unique<vsdbg_proxy::platform::ChildProcess>();
      std::string spawn_error;
      if (vsdbg_proxy::platform::SpawnConsole(exe, args, *console,
                                              spawn_error)) {
        const std::uint32_t pid =
            vsdbg_proxy::platform::ProcessId(console->process.get());
        logger->Log("spawned external console pid=" + std::to_string(pid));
        external_consoles.push_back(std::move(console));
        if (!child_stdin->Write(vsdbg_proxy::Frame(
                vsdbg_proxy::BuildRunInTerminalResponse(request->seq, pid)))) {
          logger->Log("failed to write external console response to vsdbg");
          break;
        }
        continue;
      }
      logger->Log("external console failed: " + spawn_error);
    }

    if (!vsdbg_proxy::platform::WriteAll(stdout_handle,
                                         vsdbg_proxy::Frame(body))) {
      logger->Log("failed to forward adapter message to client");
      if (!vsdbg_proxy::platform::Terminate(child)) {
        logger->Log("failed to terminate vsdbg job");
      }
      break;
    }
  }

  child_stdin->Close();
  const int exit_code = vsdbg_proxy::platform::Wait(child);
  logger->Log("vsdbg exited code=" + std::to_string(exit_code));
  return exit_code;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  std::vector<std::filesystem::path> args;
  args.reserve(static_cast<std::size_t>(argc));
  for (int i = 0; i < argc; ++i) {
    args.emplace_back(argv[i]);
  }
  return Run(args);
}
