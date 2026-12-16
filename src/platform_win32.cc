#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "defer.h"
#include "platform.h"

namespace vsdbg_proxy::platform {
namespace {

constexpr std::size_t kIoChunkSize = 1U << 20;

std::wstring QuoteArgument(std::wstring_view arg) {
  if (!arg.empty() &&
      arg.find_first_of(L" \t\n\v\"") == std::wstring_view::npos) {
    return std::wstring(arg);
  }
  std::wstring out;
  out.push_back(L'"');
  for (auto it = arg.begin();;) {
    std::size_t backslashes = 0;
    while (it != arg.end() && *it == L'\\') {
      ++it;
      ++backslashes;
    }
    if (it == arg.end()) {
      out.append(backslashes * 2, L'\\');
      break;
    }
    if (*it == L'"') {
      out.append(backslashes * 2 + 1, L'\\');
      out.push_back(L'"');
    } else {
      out.append(backslashes, L'\\');
      out.push_back(*it);
    }
    ++it;
  }
  out.push_back(L'"');
  return out;
}

UniqueHandle CreateJob(std::string& error) {
  UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
  if (!job) {
    error = "CreateJobObjectW failed";
    return {};
  }
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_limits{};
  job_limits.BasicLimitInformation.LimitFlags =
      JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation,
                               &job_limits, sizeof(job_limits))) {
    error = "SetInformationJobObject failed";
    return {};
  }
  return job;
}

std::wstring BuildCommandLine(const std::filesystem::path& exe,
                              const std::vector<std::filesystem::path>& args) {
  std::wstring command_line = QuoteArgument(exe.native());
  for (const auto& arg : args) {
    command_line += L" ";
    command_line += QuoteArgument(arg.native());
  }
  return command_line;
}

}  // namespace

Handle InvalidHandle() { return nullptr; }

Handle StdinHandle() { return GetStdHandle(STD_INPUT_HANDLE); }

Handle StdoutHandle() { return GetStdHandle(STD_OUTPUT_HANDLE); }

Handle StderrHandle() { return GetStdHandle(STD_ERROR_HANDLE); }

void Close(Handle handle) noexcept {
  if (handle != InvalidHandle()) {
    CloseHandle(handle);
  }
}

bool ReadSome(Handle handle, char* buffer, std::size_t capacity,
              std::size_t& bytes_read) {
  bytes_read = 0;
  if (handle == InvalidHandle() || buffer == nullptr || capacity == 0) {
    return false;
  }
  const DWORD chunk_size = static_cast<DWORD>(std::min(capacity, kIoChunkSize));
  DWORD read = 0;
  if (!ReadFile(handle, buffer, chunk_size, &read, nullptr) || read == 0) {
    return false;
  }
  bytes_read = static_cast<std::size_t>(read);
  return true;
}

bool WriteAll(Handle handle, std::string_view data) {
  if (handle == InvalidHandle()) {
    return false;
  }
  std::size_t offset = 0;
  while (offset < data.size()) {
    const DWORD chunk =
        static_cast<DWORD>(std::min(data.size() - offset, kIoChunkSize));
    DWORD written = 0;
    if (!WriteFile(handle, data.data() + offset, chunk, &written, nullptr) ||
        written == 0) {
      return false;
    }
    offset += written;
  }
  return true;
}

bool Spawn(const std::filesystem::path& exe,
           const std::vector<std::filesystem::path>& args, ChildProcess& child,
           std::string& error) {
  UniqueHandle job = CreateJob(error);
  if (!job) {
    return false;
  }

  SECURITY_ATTRIBUTES security{};
  security.nLength = sizeof(security);
  security.bInheritHandle = TRUE;

  HANDLE stdin_read = nullptr;
  HANDLE stdin_write = nullptr;
  HANDLE stdout_read = nullptr;
  HANDLE stdout_write = nullptr;
  HANDLE stderr_read = nullptr;
  HANDLE stderr_write = nullptr;
  defer {
    for (HANDLE handle : {stdin_read, stdin_write, stdout_read, stdout_write,
                          stderr_read, stderr_write}) {
      Close(handle);
    }
  };

  if (!CreatePipe(&stdin_read, &stdin_write, &security, 0) ||
      !CreatePipe(&stdout_read, &stdout_write, &security, 0) ||
      !CreatePipe(&stderr_read, &stderr_write, &security, 0)) {
    error = "CreatePipe failed";
    return false;
  }

  if (!SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0) ||
      !SetHandleInformation(stdout_read, HANDLE_FLAG_INHERIT, 0) ||
      !SetHandleInformation(stderr_read, HANDLE_FLAG_INHERIT, 0)) {
    error = "SetHandleInformation failed";
    return false;
  }

  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = stdin_read;
  startup.StartupInfo.hStdOutput = stdout_write;
  startup.StartupInfo.hStdError = stderr_write;

  SIZE_T attribute_size = 0;
  InitializeProcThreadAttributeList(nullptr, 2, 0, &attribute_size);
  std::vector<BYTE> attribute_buffer(attribute_size);
  auto attributes =
      reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_buffer.data());
  if (!InitializeProcThreadAttributeList(attributes, 2, 0, &attribute_size)) {
    error = "InitializeProcThreadAttributeList failed";
    return false;
  }
  defer { DeleteProcThreadAttributeList(attributes); };

  HANDLE inherited_handles[] = {stdin_read, stdout_write, stderr_write};
  if (!UpdateProcThreadAttribute(
          attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited_handles,
          sizeof(inherited_handles), nullptr, nullptr)) {
    error = "UpdateProcThreadAttribute failed";
    return false;
  }
  HANDLE jobs[] = {job.get()};
  if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                 jobs, sizeof(jobs), nullptr, nullptr)) {
    error = "UpdateProcThreadAttribute job list failed";
    return false;
  }
  startup.lpAttributeList = attributes;

  std::wstring command_line = BuildCommandLine(exe, args);

  PROCESS_INFORMATION info{};
  const BOOL created =
      CreateProcessW(exe.c_str(), command_line.data(), nullptr, nullptr, TRUE,
                     CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                     nullptr, &startup.StartupInfo, &info);
  if (!created) {
    error =
        "CreateProcessW failed with error " + std::to_string(GetLastError());
    return false;
  }

  CloseHandle(info.hThread);
  child.job = std::move(job);
  child.process.Reset(info.hProcess);
  child.stdin_write.Reset(stdin_write);
  stdin_write = nullptr;
  child.stdout_read.Reset(stdout_read);
  stdout_read = nullptr;
  child.stderr_read.Reset(stderr_read);
  stderr_read = nullptr;
  return true;
}

bool SpawnConsole(const std::filesystem::path& exe,
                  const std::vector<std::filesystem::path>& args,
                  ChildProcess& child, std::string& error) {
  UniqueHandle job = CreateJob(error);
  if (!job) {
    return false;
  }

  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof(startup);

  SIZE_T attribute_size = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
  std::vector<BYTE> attribute_buffer(attribute_size);
  auto attributes =
      reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attribute_buffer.data());
  if (!InitializeProcThreadAttributeList(attributes, 1, 0, &attribute_size)) {
    error = "InitializeProcThreadAttributeList failed";
    return false;
  }
  defer { DeleteProcThreadAttributeList(attributes); };

  HANDLE jobs[] = {job.get()};
  if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                                 jobs, sizeof(jobs), nullptr, nullptr)) {
    error = "UpdateProcThreadAttribute job list failed";
    return false;
  }
  startup.lpAttributeList = attributes;

  std::wstring command_line = BuildCommandLine(exe, args);
  PROCESS_INFORMATION info{};
  if (!CreateProcessW(exe.c_str(), command_line.data(), nullptr, nullptr, FALSE,
                      CREATE_NEW_CONSOLE | EXTENDED_STARTUPINFO_PRESENT,
                      nullptr, nullptr, &startup.StartupInfo, &info)) {
    error =
        "CreateProcessW failed with error " + std::to_string(GetLastError());
    return false;
  }

  CloseHandle(info.hThread);
  child.job = std::move(job);
  child.process.Reset(info.hProcess);
  return true;
}

std::uint32_t ProcessId(Handle process) {
  return process == InvalidHandle()
             ? 0
             : static_cast<std::uint32_t>(GetProcessId(process));
}

int Wait(const ChildProcess& child) {
  if (!child.process) {
    return -1;
  }
  if (WaitForSingleObject(child.process.get(), INFINITE) != WAIT_OBJECT_0) {
    return -1;
  }
  DWORD exit_code = 0;
  if (!GetExitCodeProcess(child.process.get(), &exit_code)) {
    return -1;
  }
  return static_cast<int>(exit_code);
}

bool Terminate(const ChildProcess& child) {
  return child.job && TerminateJobObject(child.job.get(), 1);
}

}  // namespace vsdbg_proxy::platform
