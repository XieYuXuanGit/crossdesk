#include "managed_identity_bridge.h"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <stdexcept>
#include <thread>
#include <vector>

#include "unattended_security.h"

namespace crossdesk {
namespace {
struct Handle {
  HANDLE value = nullptr;
  Handle() = default;
  explicit Handle(HANDLE v) : value(v) {}
  Handle(const Handle&) = delete;
  ~Handle() { reset(); }
  void reset() {
    if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    value = nullptr;
  }
};
void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}
struct Child {
  PROCESS_INFORMATION info{};
  ~Child() {
    if (info.hProcess &&
        WaitForSingleObject(info.hProcess, 0) == WAIT_TIMEOUT) {
      TerminateProcess(info.hProcess, ERROR_CANCELLED);
      WaitForSingleObject(info.hProcess, 5000);
    }
    if (info.hProcess) CloseHandle(info.hProcess);
    if (info.hThread) CloseHandle(info.hThread);
  }
};
struct Attributes {
  std::vector<unsigned char> bytes;
  LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
  ~Attributes() {
    if (list) DeleteProcThreadAttributeList(list);
  }
};
bool Drain(HANDLE pipe, std::string& output) {
  DWORD available = 0;
  if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr))
    return GetLastError() == ERROR_BROKEN_PIPE;
  if (available > 256 * 1024 - output.size()) return false;
  std::array<char, 4096> buffer{};
  while (available) {
    DWORD count = 0;
    if (!ReadFile(pipe, buffer.data(),
                  (std::min)(available, DWORD(buffer.size())), &count,
                  nullptr) ||
        !count)
      return false;
    output.append(buffer.data(), count);
    available -= count;
  }
  return true;
}
}  // namespace

nlohmann::json RunManagedIdentity(const nlohmann::json& request) {
  Require(IsLocalSystemProcess(), "SYSTEM_REQUIRED");
  auto input = request.dump();
  Require(input.size() <= 256 * 1024, "IDENTITY_REQUEST_TOO_LARGE");
  std::array<wchar_t, 32768> module{};
  const DWORD length =
      GetModuleFileNameW(nullptr, module.data(), DWORD(module.size()));
  Require(length && length < module.size(), "IDENTITY_HELPER_PATH_UNAVAILABLE");
  const auto directory =
      std::filesystem::path(std::wstring(module.data(), length)).parent_path();
  const auto executable = directory / L"cross-agent-identity.exe";
  const DWORD attributes = GetFileAttributesW(executable.c_str());
  Require(attributes != INVALID_FILE_ATTRIBUTES &&
              !(attributes &
                (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)),
          "IDENTITY_HELPER_UNAVAILABLE");
  SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  Handle child_in, parent_in, parent_out, child_out, parent_error, child_error;
  Require(CreatePipe(&child_in.value, &parent_in.value, &security, 0) &&
              CreatePipe(&parent_out.value, &child_out.value, &security, 0) &&
              CreatePipe(&parent_error.value, &child_error.value, &security, 0),
          "IDENTITY_PIPE_FAILED");
  for (const auto handle :
       {parent_in.value, parent_out.value, parent_error.value})
    Require(SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0),
            "IDENTITY_PIPE_FAILED");
  Attributes attrs;
  SIZE_T required = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &required);
  attrs.bytes.resize(required);
  auto* list =
      reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrs.bytes.data());
  Require(InitializeProcThreadAttributeList(list, 1, 0, &required),
          "IDENTITY_PROCESS_FAILED");
  attrs.list = list;
  HANDLE inherited[] = {child_in.value, child_out.value, child_error.value};
  Require(
      UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                inherited, sizeof(inherited), nullptr, nullptr),
      "IDENTITY_PROCESS_FAILED");
  STARTUPINFOEXW startup{};
  startup.StartupInfo.cb = sizeof(startup);
  startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  startup.StartupInfo.hStdInput = child_in.value;
  startup.StartupInfo.hStdOutput = child_out.value;
  startup.StartupInfo.hStdError = child_error.value;
  startup.lpAttributeList = list;
  Handle job(CreateJobObjectW(nullptr, nullptr));
  Require(job.value != nullptr, "IDENTITY_PROCESS_FAILED");
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
  limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  Require(SetInformationJobObject(job.value, JobObjectExtendedLimitInformation,
                                  &limit, sizeof(limit)),
          "IDENTITY_PROCESS_FAILED");
  Child child;
  std::wstring command = L"\"" + executable.wstring() + L"\"";
  Require(
      CreateProcessW(
          executable.c_str(), command.data(), nullptr, nullptr, TRUE,
          CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
          nullptr, directory.c_str(), &startup.StartupInfo, &child.info),
      "IDENTITY_PROCESS_FAILED");
  Require(AssignProcessToJobObject(job.value, child.info.hProcess),
          "IDENTITY_PROCESS_FAILED");
  Require(ResumeThread(child.info.hThread) != DWORD(-1),
          "IDENTITY_PROCESS_FAILED");
  child_in.reset();
  child_out.reset();
  child_error.reset();
  std::atomic<bool> written{false};
  // Kill the child before joining this writer on timeout, which unblocks a
  // helper that stopped reading. The request never enters a temporary file.
  std::thread writer([&] {
    DWORD count = 0;
    written = WriteFile(parent_in.value, input.data(), DWORD(input.size()),
                        &count, nullptr) &&
              count == input.size();
    parent_in.reset();
  });
  std::string output, error;
  bool complete = false, valid = true;
  const auto deadline = GetTickCount64() + 75000;
  try {
    while (GetTickCount64() < deadline) {
      if (!Drain(parent_out.value, output) ||
          !Drain(parent_error.value, error)) {
        valid = false;
        break;
      }
      const auto wait = WaitForSingleObject(child.info.hProcess, 20);
      if (wait == WAIT_OBJECT_0) {
        complete = true;
        break;
      }
      if (wait != WAIT_TIMEOUT) {
        valid = false;
        break;
      }
    }
    if (complete)
      valid = valid && Drain(parent_out.value, output) &&
              Drain(parent_error.value, error);
  } catch (...) {
    valid = false;
  }
  // Also retire any descendants after a successful helper exit; otherwise an
  // inherited read handle could keep a failed stdin writer blocked forever.
  TerminateJobObject(job.value, ERROR_CANCELLED);
  WaitForSingleObject(child.info.hProcess, 5000);
  writer.join();
  SecureZeroMemory(input.data(), input.size());
  Require(complete && valid && written, "IDENTITY_HELPER_TIMEOUT_OR_IO_ERROR");
  DWORD exit_code = 1;
  Require(GetExitCodeProcess(child.info.hProcess, &exit_code),
          "IDENTITY_HELPER_FAILED");
  if (exit_code != 0) {
    while (!error.empty() && (error.back() == '\n' || error.back() == '\r'))
      error.pop_back();
    if (!error.empty() && error.size() <= 80 &&
        error.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") ==
            std::string::npos)
      throw std::runtime_error(error);
    throw std::runtime_error("IDENTITY_HELPER_FAILED");
  }
  const auto result = nlohmann::json::parse(output, nullptr, false);
  Require(result.is_object(), "INVALID_IDENTITY_HELPER_RESPONSE");
  return result;
}
}  // namespace crossdesk
