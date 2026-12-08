#include "managed_transport.h"

#include <algorithm>
#include <stdexcept>
namespace crossdesk::managed {
namespace {
void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}
}  // namespace
Transport::Transport(std::unique_ptr<Session> session)
    : session_(std::move(session)) {
  Require(bool(session_), "NATIVE_SESSION_REQUIRED");
}
std::string Transport::Field(const Json& j, const char* name) {
  Require(j.is_object() && j.contains(name) && j.at(name).is_string(),
          "INVALID_MANAGED_SIGNAL");
  auto value = j.at(name).get<std::string>();
  Require(!value.empty() && value.size() <= 128, "INVALID_MANAGED_SIGNAL");
  return value;
}
std::string Transport::Route(const Json& j) {
  auto route = Field(j, "route_generation");
  Require(route.size() == 32 &&
              route.find_first_not_of("0123456789abcdef") == std::string::npos,
          "INVALID_ROUTE_GENERATION");
  return route;
}
Json Transport::Login(int64_t now) {
  std::lock_guard lock(mutex_);
  return session_->BeginLogin(now);
}
Json Transport::AnswerLogin(const Json& j, int64_t now) {
  std::lock_guard lock(mutex_);
  return session_->AnswerLogin(j, now);
}
void Transport::AcceptLogin(const Json& j, int64_t now) {
  std::lock_guard lock(mutex_);
  session_->AcceptLogin(j, now);
}
void Transport::RestartLogin(const Json& grant, int64_t now) {
  std::lock_guard lock(mutex_);
  session_->RestartLogin(grant, now);
  for (auto& [remote, channel] : channels_) {
    if (channel.phase != Phase::Admitted) channel.phase = Phase::Failed;
  }
}
void Transport::RenewAgent(const Json& grant, int64_t now) {
  std::lock_guard lock(mutex_);
  session_->RefreshAgentGrant(grant, now);
}
std::string Transport::SignalID() const {
  std::lock_guard lock(mutex_);
  return session_->SignalID();
}
std::string Transport::PublicKey() const {
  std::lock_guard lock(mutex_);
  return session_->PublicKey();
}
Role Transport::PeerRole() const {
  std::lock_guard lock(mutex_);
  return session_->PeerRole();
}
void Transport::CheckAvailable(const std::string& remote) {
  Require(channels_.size() < 64 && channels_.count(remote) == 0,
          "MANAGED_CHANNEL_EXISTS_OR_LIMITED");
}
Json Transport::Outgoing(const Json& ticket, int64_t now) {
  std::lock_guard lock(mutex_);
  auto join = session_->Join(ticket, now);
  const auto remote = Field(join, "transmission_id");
  CheckAvailable(remote);
  auto claims = session_->ValidateTicket(ticket, now);
  Channel channel;
  channel.ticket = ticket;
  channel.deadline = claims.at("exp").get<int64_t>();
  channels_.emplace(remote, std::move(channel));
  return join;
}
void Transport::Incoming(const Json& joined, int64_t now) {
  std::lock_guard lock(mutex_);
  const auto claims = session_->ValidateIncoming(joined, now);
  const auto remote = Field(joined, "user_id"), route = Route(joined);
  CheckAvailable(remote);
  Channel channel;
  channel.joined = joined;
  channel.instance = remote + ":" + route;
  channel.deadline = claims.at("exp").get<int64_t>();
  channels_.emplace(remote, std::move(channel));
}
void Transport::Offer(const Json& message) {
  std::lock_guard lock(mutex_);
  Require(session_->PeerRole() == Role::Controller, "CONTROLLER_ROLE_REQUIRED");
  const auto remote = Field(message, "remote_user_id");
  const auto it = channels_.find(remote);
  Require(Field(message, "type") == "offer" &&
              Field(message, "transmission_id") == remote &&
              it != channels_.end() && it->second.phase != Phase::Failed,
          "UNAUTHORIZED_MANAGED_OFFER");
  const auto instance = remote + ":" + Route(message);
  Require(it->second.instance.empty() || it->second.instance == instance,
          "ROUTE_GENERATION_CHANGED");
  it->second.instance = instance;
}
Transport::Action Transport::Release(Channel& c) {
  if (c.connected && c.phase == Phase::Admitted && !c.delivered) {
    c.delivered = true;
    return {Json{}, true};
  }
  return {};
}
Transport::Action Transport::Connected(const std::string& remote, int64_t now) {
  std::lock_guard lock(mutex_);
  auto it = channels_.find(remote);
  Require(it != channels_.end(), "MANAGED_CHANNEL_REQUIRED");
  auto& c = it->second;
  try {
    Require(c.phase != Phase::Failed && !c.instance.empty(),
            "MANAGED_CHANNEL_REJECTED");
    c.connected = true;
    if (c.phase != Phase::Negotiating) return Release(c);
    Require(now > 0 && now < c.deadline, "MANAGED_NEGOTIATION_EXPIRED");
    c.deadline = std::min(c.deadline, now + 10);
    if (session_->PeerRole() == Role::Agent) {
      c.challenge = session_->Challenge(c.instance, c.joined, now);
      c.phase = Phase::AwaitProof;
      return {c.challenge, false};
    }
    c.phase = Phase::AwaitChallenge;
    return {};
  } catch (...) {
    c.phase = Phase::Failed;
    throw;
  }
}
Transport::Action Transport::Receive(const std::string& remote,
                                     const Json& message, int64_t now) {
  std::lock_guard lock(mutex_);
  auto it = channels_.find(remote);
  Require(it != channels_.end(), "MANAGED_CHANNEL_REQUIRED");
  auto& c = it->second;
  try {
    Require(now > 0 && now < c.deadline, "MANAGED_PROOF_EXPIRED");
    const auto type = Field(message, "type");
    if (session_->PeerRole() == Role::Agent) {
      Require(type == "managed_session_proof" && c.phase == Phase::AwaitProof,
              "MANAGED_PROOF_PHASE_REJECTED");
      session_->AcceptProof(c.instance, message, now);
      c.phase = Phase::Admitted;
      auto action = Release(c);
      action.message = session_->Ready(c.instance);
      return action;
    }
    if (type == "managed_session_challenge") {
      Require(
          (c.phase == Phase::Negotiating || c.phase == Phase::AwaitChallenge) &&
              !c.instance.empty(),
          "MANAGED_PROOF_PHASE_REJECTED");
      const auto proof = session_->Prove(message, c.ticket, now);
      c.challenge = message;
      c.deadline = std::min(c.deadline, now + 10);
      c.phase = Phase::AwaitReady;
      return {proof, false};
    }
    Require(type == "managed_session_ready" && c.phase == Phase::AwaitReady,
            "MANAGED_READY_PHASE_REJECTED");
    session_->ConfirmReady(c.challenge, message, c.ticket, now);
    c.phase = Phase::Admitted;
    return Release(c);
  } catch (...) {
    c.phase = Phase::Failed;
    session_->Forget(c.instance);
    throw;
  }
}
bool Transport::Allowed(const std::string& remote) const {
  std::lock_guard lock(mutex_);
  const auto it = channels_.find(remote);
  return it != channels_.end() && it->second.connected &&
         it->second.phase == Phase::Admitted;
}
void Transport::Drop(const std::string& remote) {
  std::lock_guard lock(mutex_);
  const auto it = channels_.find(remote);
  if (it != channels_.end()) {
    session_->Forget(it->second.instance);
    channels_.erase(it);
  }
}
std::vector<std::string> Transport::Expire(int64_t now) {
  std::lock_guard lock(mutex_);
  std::vector<std::string> expired;
  for (auto& [remote, c] : channels_) {
    if (c.phase != Phase::Admitted && !c.failure_reported &&
        (c.phase == Phase::Failed || now >= c.deadline)) {
      c.phase = Phase::Failed;
      c.failure_reported = true;
      session_->Forget(c.instance);
      expired.push_back(remote);
    }
  }
  return expired;
}
}  // namespace crossdesk::managed
