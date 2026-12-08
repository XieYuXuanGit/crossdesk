#include <SDL3/SDL.h>
#include <Windows.h>

#include <array>
#include <chrono>
#include <cstring>
#include <future>
#include <stdexcept>

#include "application/gui_application.h"
#include "managed_identity_bridge.h"
#include "platform/windows/winrt_apartment.h"
#include "rd_log.h"
#include "unattended_config.h"

namespace crossdesk {
namespace {
using Json = managed::Json;
struct AgentBootstrap {
  managed::Deployment deployment;
  std::unique_ptr<managed::Session> session;
};
Json ReadEnrollment() {
  const auto root = UnattendedDataPath();
  const auto file = unattended_detail::OpenPrivateMachineFile(
      root, root / L"enrollment.json", GENERIC_READ, FILE_SHARE_READ,
      OPEN_EXISTING);
  if (file == INVALID_HANDLE_VALUE || !file)
    throw std::runtime_error("ENROLLMENT_REQUIRED");
  std::array<char, 256 * 1024 + 1> bytes{};
  DWORD count = 0;
  const bool read =
      ReadFile(file, bytes.data(), DWORD(bytes.size()), &count, nullptr);
  CloseHandle(file);
  if (!read || !count || count > 256 * 1024)
    throw std::runtime_error("INVALID_ENROLLMENT_FILE");
  auto result = Json::parse(bytes.data(), bytes.data() + count, nullptr, false);
  SecureZeroMemory(bytes.data(), bytes.size());
  if (!result.is_object() || result.value("operation", Json{}) != "enroll")
    throw std::runtime_error("INVALID_ENROLLMENT_FILE");
  return result;
}
AgentBootstrap BootstrapAgent() {
  Json descriptor;
  try {
    descriptor = RunManagedIdentity({{"operation", "describe"}});
  } catch (const std::exception& e) {
    const std::string code = e.what();
    if (code != "IDENTITY_STORE_UNAVAILABLE" &&
        code != "IDENTITY_NOT_ACTIVATED")
      throw;
    // The installer writes this under a SYSTEM/Administrators-only directory
    // after explicit elevation/consent. No command-line enrollment credential.
    RunManagedIdentity(ReadEnrollment());
    descriptor = RunManagedIdentity({{"operation", "describe"}});
  }
  const auto& config = descriptor.at("config");
  if (config.at("version") != 1) throw std::runtime_error("INVALID_DEPLOYMENT");
  AgentBootstrap prepared;
  prepared.deployment = {config.at("platform_origin"),
                         config.at("platform_key"),
                         config.value("tls_ca_pem", std::string{})};
  managed::ControllerAPI validate(
      prepared.deployment);  // Same strict HTTPS origin/CA limits.
  prepared.session = std::make_unique<managed::Session>(
      prepared.deployment.platform_key,
      managed::Binding{managed::Role::Agent,
                       {},
                       descriptor.at("device_id"),
                       descriptor.at("generation")});
  const auto grant = RunManagedIdentity(
      {{"operation", "login"}, {"peer_key", prepared.session->PublicKey()}});
  const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
  prepared.session->SetGrant(grant, now);
  // Successful hardware login proves a completed binding, including recovery
  // after a lost final enrollment response. The link is no longer needed here.
  DeleteFileW((UnattendedDataPath() / L"enrollment.json").c_str());
  return prepared;
}
}  // namespace

void GuiRuntime::StartManagedAgent(std::unique_ptr<managed::Session> session,
                                   const managed::Deployment& deployment) {
  if constexpr (managed::kBuildRole != managed::BuildRole::Agent)
    throw std::runtime_error("AGENT_ROLE_REQUIRED");
  if (!unattended_host_ || !IsLocalSystemProcess() || !session || peer_ ||
      connection_peer_cleanup_.valid())
    throw std::runtime_error("AGENT_HOST_UNAVAILABLE");
  if (devices_.EnsureCaptureReady() != 0)
    throw std::runtime_error("CAPTURE_UNAVAILABLE");
  const auto id = session->SignalID();
  if (id.size() >= sizeof(client_id_))
    throw std::runtime_error("INVALID_SIGNAL_ID");
  std::memcpy(client_id_, id.c_str(), id.size() + 1);
  auto events = std::make_shared<PeerEventHandler>(*this);
  events->BindManaged(
      std::make_shared<managed::Transport>(std::move(session)), deployment,
      [](const std::string& key) {
        return RunManagedIdentity({{"operation", "login"}, {"peer_key", key}});
      });
  params_ = ManagedPeerParams(events.get(), deployment);
  params_.user_id = client_id_;
  {
    std::unique_lock lock(remote_sessions_mutex_);
    peer_events_ = events;
    peer_ =
        MiniRtcCreatePeerWithVideoCodec(&params_, dll_log_path_.c_str(),
                                        config_center_->GetVideoEncodeFormat());
  }
  if (!peer_) throw std::runtime_error("AGENT_PEER_CREATION_FAILED");
  events->SetManagedPeer(peer_);
  RegisterStreams(peer_,
                  (std::max)(size_t(1), devices_.display_info_list().size()));
  signal_connected_ = false;
  signal_status_ = MiniRtcSignalStatus::MiniRtcSignalConnecting;
  if (MiniRtcInit(peer_) != 0) {
    CloseConnectionPeer();
    throw std::runtime_error("AGENT_PEER_INIT_FAILED");
  }
}

int GuiApplication::RunManagedUnattended(void* stop_event) {
  if constexpr (managed::kBuildRole != managed::BuildRole::Agent) return 1;
  if (!stop_event || !IsLocalSystemProcess() || !IsUnattendedEnabled() ||
      !RepairUnattendedDirectory(false))
    return 1;
  DWORD session = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &session) || !session)
    return 1;
  unattended_host_ = true;
  path_manager_ = std::make_unique<PathManager>(managed::ApplicationName());
  cache_path_ = UnattendedDataPath().string();
  exec_log_path_ = UnattendedLogPath().string();
  dll_log_path_ = exec_log_path_;
  InitializeLogger();
  ScopedWinRtApartment apartment;
  if (!apartment.ready()) return 1;
  config_center_ = std::make_unique<ConfigCenter>(cache_path_ + "/config.ini");
  if (config_center_->SetPrivacyScreen(false) ||
      config_center_->SetSaveRemotePreviews(false) || !InitializeSettings() ||
      !SDL_Init(SDL_INIT_EVENTS))
    return 1;
  devices_.Initialize();
  std::future<AgentBootstrap> bootstrap;
  ULONGLONG retry = 0, publish = 0;
  std::string activation_error;
  while (WaitForSingleObject(stop_event, 16) == WAIT_TIMEOUT) {
    HandleSessionCleanup();
    TickManagedConnections();
    const auto now = GetTickCount64();
    if (bootstrap.valid() && bootstrap.wait_for(std::chrono::seconds(0)) ==
                                 std::future_status::ready) {
      try {
        auto prepared = bootstrap.get();
        StartManagedAgent(std::move(prepared.session), prepared.deployment);
        activation_error.clear();
      } catch (const std::exception& e) {
        // Helper errors are bounded machine codes, never credential payloads.
        LOG_WARN("Managed agent activation/startup unavailable: {}", e.what());
        activation_error = e.what();
        if (activation_error.size() > 80 || activation_error.find_first_not_of(
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != std::string::npos)
          activation_error = "NATIVE_STARTUP_FAILED";
        CloseConnectionPeer();
        retry = now + 30000;
      }
    }
    if (!peer_ && !connection_peer_cleanup_.valid() && !bootstrap.valid() &&
        now >= retry) {
      retry = now + 30000;
      bootstrap = std::async(std::launch::async, BootstrapAgent);
    } else if (peer_ && !signal_connected_ && now >= retry) {
      retry = now + 30000;
      ForceSignalReconnect();
    }
    HandleScreenLock();
    HandleWindowsServiceIntegration();
    devices_.UpdateInteractions();
    ShareLocalCursorState();
    if (now >= publish) {
      publish = now + 1000;
      WriteUnattendedStatus(client_id_, signal_connected_.load(), session, nullptr, activation_error);
    }
    MSG message{};
    while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
      TranslateMessage(&message);
      DispatchMessageW(&message);
    }
  }
  remote_input_.Stop();
  CloseAllRemoteSessions();
  WaitForSessionCleanup();
  keyboard_.ReleaseAllRemotePressedKeys("managed_agent_exit");
  devices_.DestroyDevices();
  devices_.DestroyFactories();
  privacy_.Shutdown();
  WriteUnattendedStatus(client_id_, false, session);
  SDL_Quit();
  return 0;
}
}  // namespace crossdesk
