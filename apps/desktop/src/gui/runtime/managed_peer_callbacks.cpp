#include "runtime/peer_event_handler.h"

#include <chrono>
#include <cstring>
#include <stdexcept>
#include <remote_action.h>

#include "rd_log.h"
#include "runtime/gui_runtime.h"

namespace crossdesk {
namespace {
int64_t ManagedNow() {
  return std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}
}

void PeerEventHandler::BindManaged(std::shared_ptr<managed::Transport> transport,
    managed::Deployment deployment, GrantProvider grant, managed::Json ticket,
    std::string target) {
  if (!transport || !grant || direct_bound_ || managed_)
    throw std::runtime_error("INVALID_MANAGED_BINDING");
  managed_ = std::move(transport);
  managed_deployment_ = std::move(deployment);
  managed_grant_ = std::move(grant);
  managed_ticket_ = std::move(ticket);
  managed_target_ = std::move(target);
  managed_initial_deadline_ = ManagedNow() + 60;
}

bool PeerEventHandler::ManagedAllowed(const std::string& remote) const {
  return managed_ && managed_->Allowed(remote);
}

int PeerEventHandler::ManagedSignal(MiniRtcSignalExchangeStage stage,
    const char* message, size_t size, char* response, size_t capacity) {
  try {
    if (!message || size > 256 * 1024) throw std::runtime_error("SIGNAL_TOO_LARGE");
    managed::Json reply;
    if (stage == MiniRtcSignalExchangeStage::PrepareLogin) {
      if (managed_login_started_)
        managed_->RestartLogin(managed_grant_(managed_->PublicKey()), ManagedNow());
      managed_login_started_ = true;
      reply = managed_->Login(ManagedNow());
    } else {
      const auto j = managed::Json::parse(message, message + size);
      const auto type = j.at("type").get<std::string>();
      if (type == "login_challenge") reply = managed_->AnswerLogin(j, ManagedNow());
      else if (type == "login") managed_->AcceptLogin(j, ManagedNow());
      else if (type == "user_join_transmission" && j.value("status", "") == "success") {
        // Renew from the TPM-backed platform login immediately before allowing
        // a new channel. An API outage never reuses an old admission grant.
        if (managed_->PeerRole() != managed::Role::Agent)
          throw std::runtime_error("AGENT_ROLE_REQUIRED");
        managed_->RenewAgent(managed_grant_(managed_->PublicKey()), ManagedNow());
        managed_->Incoming(j, ManagedNow());
      } else if (type == "offer") managed_->Offer(j);
    }
    if (reply.is_null()) return 0;
    const auto text = reply.dump();
    if (!response || text.size() > capacity) throw std::runtime_error("SIGNAL_TOO_LARGE");
    std::memcpy(response, text.data(), text.size());
    return static_cast<int>(text.size());
  } catch (const std::exception&) {
    LOG_WARN("Managed signaling authorization rejected");
    return -1;
  }
}

void PeerEventHandler::ManagedReject(const std::string& remote) {
  if (!managed_) return;
  managed_->Drop(remote);
  std::lock_guard lock(managed_pending_mutex_);
  managed_early_data_.erase(remote);
  managed_failures_.insert(remote);
}

std::vector<std::string> PeerEventHandler::ManagedFailures() {
  if (!managed_) return {};
  if (!managed_target_.empty() && !managed_initial_expired_ &&
      ManagedNow() >= managed_initial_deadline_ && !ManagedAllowed(managed_target_)) {
    managed_initial_expired_ = true;
    ManagedReject(managed_target_);
  }
  auto expired = managed_->Expire(ManagedNow());
  for (const auto& remote : expired) ManagedReject(remote);
  std::lock_guard lock(managed_pending_mutex_);
  std::vector<std::string> result(managed_failures_.begin(), managed_failures_.end());
  managed_failures_.clear();
  return result;
}

void PeerEventHandler::ManagedAction(const std::string& remote,
                                    managed::Transport::Action action) {
  if (!action.message.is_null()) {
    const auto message = action.message.dump();
    if (!managed_peer_ || PeerSendReliableDataFrameToPeer(managed_peer_,
        message.data(), message.size(), owner_.control_data_label_.c_str(),
        remote.data(), remote.size()) != 0) {
      ManagedReject(remote);
      return;
    }
  }
  if (action.admitted) {
    DispatchConnectionStatus(MiniRtcConnectionStatus::MiniRtcConnectionConnected,
                              remote.data(), remote.size(), this);
    FlushManagedData(remote);
  }
}

// Returns true when this is protocol traffic or application data is not yet
// admitted. No input/file/clipboard operation is ever buffered before proof.
bool PeerEventHandler::ManagedData(const std::string& remote, const char* data,
                                  size_t size, const std::string& label) {
  if (!managed_) return false;
  if (label == owner_.control_data_label_ && data && size <= 16 * 1024) {
    const auto j = managed::Json::parse(data, data + size, nullptr, false);
    if (j.is_object() && j.contains("type") && j["type"].is_string() &&
        j["type"].get_ref<const std::string&>().rfind("managed_session_", 0) == 0) {
      try { ManagedAction(remote, managed_->Receive(remote, j, ManagedNow())); }
      catch (...) { ManagedReject(remote); }
      return true;
    }
  }
  if (ManagedAllowed(remote)) return false;
  // Reliable metadata may arrive just before this side's ICE Connected
  // callback. Keep it bounded and replay only after mutual authentication.
  if (label == owner_.control_data_label_ && data && size <= 8192) {
    RemoteAction metadata{};
    if (!metadata.from_json(std::string(data, size)) ||
        metadata.type != ControlType::host_infomation) return true;
    bool overflow = false;
    {
      std::lock_guard lock(managed_pending_mutex_);
      if (managed_early_data_.size() >= 64 && !managed_early_data_.count(remote))
        overflow = true;
      else {
        auto& queued = managed_early_data_[remote];
        if (queued.size() >= 8) overflow = true;
        else queued.emplace_back(data, size);
      }
    }
    if (overflow) ManagedReject(remote);
  }
  return true;
}

void PeerEventHandler::FlushManagedData(const std::string& remote) {
  std::vector<std::string> queued;
  {
    std::lock_guard lock(managed_pending_mutex_);
    auto it = managed_early_data_.find(remote);
    if (it != managed_early_data_.end()) {
      queued = std::move(it->second);
      managed_early_data_.erase(it);
    }
  }
  const auto& label = owner_.control_data_label_;
  for (const auto& data : queued)
    OnReceiveDataBuffer(data.data(), data.size(), remote.data(), remote.size(),
                       label.data(), label.size(), this);
}
}  // namespace crossdesk
