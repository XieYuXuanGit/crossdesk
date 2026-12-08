#ifndef CROSS_MANAGED_TRANSPORT_H
#define CROSS_MANAGED_TRANSPORT_H
#include <mutex>
#include <vector>

#include "managed_protocol.h"
namespace crossdesk::managed {
// Serializes signaling, ICE and data callbacks. No network or application
// callback runs while this lock is held. The caller sends returned messages,
// and releases application Connected only when Action::admitted is true.
class Transport {
 public:
  struct Action {
    Json message;
    bool admitted = false;
  };
  explicit Transport(std::unique_ptr<Session> session);
  Json Login(int64_t now);
  Json AnswerLogin(const Json& challenge, int64_t now);
  void AcceptLogin(const Json& result, int64_t now);
  void RestartLogin(const Json& grant, int64_t now);
  void RenewAgent(const Json& grant, int64_t now);
  std::string SignalID() const;
  std::string PublicKey() const;
  Role PeerRole() const;
  // Outgoing returns the authorized join request; incoming validates the exact
  // server notification before MiniRTC is allowed to create a transport.
  Json Outgoing(const Json& ticket, int64_t now);
  void Incoming(const Json& joined, int64_t now);
  void Offer(const Json& message);
  Action Connected(const std::string& remote, int64_t now);
  Action Receive(const std::string& remote, const Json& message, int64_t now);
  bool Allowed(const std::string& remote) const;
  void Drop(const std::string& remote);
  std::vector<std::string> Expire(int64_t now);

 private:
  enum class Phase {
    Negotiating,
    AwaitChallenge,
    AwaitProof,
    AwaitReady,
    Admitted,
    Failed
  };
  struct Channel {
    std::string instance;
    Json ticket, joined, challenge;
    int64_t deadline = 0;
    Phase phase = Phase::Negotiating;
    bool connected = false, delivered = false, failure_reported = false;
  };
  static std::string Field(const Json& message, const char* name);
  static std::string Route(const Json& message);
  Action Release(Channel& channel);
  void CheckAvailable(const std::string& remote);
  mutable std::mutex mutex_;
  std::unique_ptr<Session> session_;
  std::map<std::string, Channel> channels_;
};
}  // namespace crossdesk::managed
#endif
