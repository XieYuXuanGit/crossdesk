#include "path_manager.h"

#include <clocale>
#include <mutex>

#include "platform/path_backend.h"

#ifndef CROSSDESK_PORTABLE
#define CROSSDESK_PORTABLE 0
#endif

namespace {

#if CROSSDESK_PORTABLE
std::filesystem::path GetPortableRootPath() {
  std::filesystem::path executable_dir =
      crossdesk::platform::GetExecutableDirectory();
  if (!executable_dir.empty()) return executable_dir;

  std::error_code error;
  const std::filesystem::path current =
      std::filesystem::current_path(error);
  return error ? std::filesystem::path(".") : current;
}
#endif

}  // namespace

namespace crossdesk {

PathManager::PathManager(const std::string& app_name) : app_name_(app_name) {
#if defined(_WIN32) && CROSSDESK_PORTABLE
  // Older Windows versions ignore the UTF-8 manifest. Initialize each static
  // CRT (including the WGC plug-in's) before converting portable paths.
  static std::once_flag path_encoding;
  std::call_once(path_encoding, [] { std::setlocale(LC_CTYPE, ".UTF8"); });
#endif
}

std::filesystem::path PathManager::GetConfigPath() {
  // The installed agent executable directory is administrator-owned. Its
  // ordinary-user status window must never need write access to service code.
  if (app_name_ == "cross-agent") return platform::GetConfigPath(app_name_);
#if CROSSDESK_PORTABLE
  return app_name_ == "cross" ? GetPortableRootPath() / "data"
                              : GetPortableRootPath() / "data" / app_name_;
#else
  return platform::GetConfigPath(app_name_);
#endif
}

std::filesystem::path PathManager::GetCachePath() {
  if (app_name_ == "cross-agent") return platform::GetCachePath(app_name_);
#if CROSSDESK_PORTABLE
  return app_name_ == "cross" ? GetPortableRootPath() / "data"
                              : GetPortableRootPath() / "data" / app_name_;
#else
  return platform::GetCachePath(app_name_);
#endif
}

std::filesystem::path PathManager::GetLogPath() {
  if (app_name_ == "cross-agent") return platform::GetLogPath(app_name_);
#if CROSSDESK_PORTABLE
  return app_name_ == "cross" ? GetPortableRootPath() / "logs"
                              : GetPortableRootPath() / "logs" / app_name_;
#else
  return platform::GetLogPath(app_name_);
#endif
}

bool PathManager::CreateDirectories(const std::filesystem::path& path) {
  std::error_code error;
  const bool created = std::filesystem::create_directories(path, error);
  return !error && (created || std::filesystem::exists(path));
}

}  // namespace crossdesk
