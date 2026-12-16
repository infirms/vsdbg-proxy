#ifndef VSDBG_PROXY_PLATFORM_H_
#define VSDBG_PROXY_PLATFORM_H_

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace vsdbg_proxy::platform {

using Handle = void*;

Handle InvalidHandle();
Handle StdinHandle();
Handle StdoutHandle();
Handle StderrHandle();
void Close(Handle handle) noexcept;

class UniqueHandle {
 public:
  UniqueHandle() = default;
  explicit UniqueHandle(Handle handle) : handle_(handle) {}
  UniqueHandle(const UniqueHandle&) = delete;
  UniqueHandle& operator=(const UniqueHandle&) = delete;
  UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.Release()) {}
  UniqueHandle& operator=(UniqueHandle&& other) noexcept {
    if (this != &other) {
      Reset(other.Release());
    }
    return *this;
  }
  ~UniqueHandle() { Reset(); }

  Handle get() const { return handle_; }
  explicit operator bool() const { return handle_ != InvalidHandle(); }
  Handle Release() {
    const Handle handle = handle_;
    handle_ = InvalidHandle();
    return handle;
  }
  void Reset(Handle handle = InvalidHandle()) {
    if (handle_ != InvalidHandle()) {
      Close(handle_);
    }
    handle_ = handle;
  }

 private:
  Handle handle_ = InvalidHandle();
};

bool ReadSome(Handle handle, char* buffer, std::size_t capacity,
              std::size_t& bytes_read);
bool WriteAll(Handle handle, std::string_view data);

struct ChildProcess {
  ChildProcess() = default;
  ChildProcess(const ChildProcess&) = delete;
  ChildProcess& operator=(const ChildProcess&) = delete;
  ChildProcess(ChildProcess&&) = delete;
  ChildProcess& operator=(ChildProcess&&) = delete;

  UniqueHandle job;
  UniqueHandle process;
  UniqueHandle stdin_write;
  UniqueHandle stdout_read;
  UniqueHandle stderr_read;
};

bool Spawn(const std::filesystem::path& exe,
           const std::vector<std::filesystem::path>& args, ChildProcess& child,
           std::string& error);
bool SpawnConsole(const std::filesystem::path& exe,
                  const std::vector<std::filesystem::path>& args,
                  ChildProcess& child, std::string& error);
std::uint32_t ProcessId(Handle process);
int Wait(const ChildProcess& child);
bool Terminate(const ChildProcess& child);

}  // namespace vsdbg_proxy::platform

#endif  // VSDBG_PROXY_PLATFORM_H_
