#ifndef CROSS_MANAGED_PROTOCOL_H
#define CROSS_MANAGED_PROTOCOL_H

#include <openssl/evp.h>

#include <cstdint>
#include <map>
#include <memory>
#include <nlohmann/json.hpp>
#include <string>

namespace crossdesk::managed {
using Json = nlohmann::json;
enum class Role { Controller, Agent };
struct Binding {
  Role role;
  // Agent bootstrap may leave owner empty; the first verified grant pins it.
  std::string owner_id;
  std::string device_id;
  int64_t generation = 0;
};

// One native signaling peer. Its Ed25519 key exists only in memory, never in
// portable settings. Callers must acquire a new platform grant after reconnect.
// Not thread-safe: the owner serializes signal/data callbacks for this peer.
class Session {
 public:
  Session(std::string platform_key, Binding binding);
  std::string PublicKey() const;
  void SetGrant(const Json& grant, int64_t now);
  void RestartLogin(const Json& grant, int64_t now);
  void RefreshAgentGrant(const Json& grant, int64_t now);
  Json BeginLogin(int64_t now);
  Json AnswerLogin(const Json& challenge, int64_t now);
  void AcceptLogin(const Json& result, int64_t now);
  bool Authenticated() const { return phase_ == Phase::Authenticated; }
  Json Join(const Json& ticket, int64_t now) const;
  Json ValidateTicket(const Json& ticket, int64_t now) const;

  // These proof messages travel over the established reliable data channel.
  // Capture, input, audio, files and clipboard MUST remain gated until proof
  // completion. Admission requires a freshly renewed agent grant.
  Json Challenge(const std::string& connection, const Json& joined,
                 int64_t now);
  Json Prove(const Json& challenge, const Json& ticket, int64_t now) const;
  void AcceptProof(const std::string& connection, const Json& proof,
                   int64_t now);
  Json Ready(const std::string& connection) const;
  void ConfirmReady(const Json& challenge, const Json& ready,
                    const Json& ticket, int64_t now) const;
  Json ValidateIncoming(const Json& joined, int64_t now) const;
  Role PeerRole() const { return binding_.role; }
  bool Admitted(const std::string& connection) const;
  void Forget(const std::string& connection);
  const std::string& SignalID() const { return signal_id_; }

 private:
  enum class Phase { Empty, Ready, Challenge, Result, Authenticated, Failed };
  Json Verify(const Json& permit, const char* audience, int64_t now) const;
  void CheckGrant(const Json& claims, const std::string& peer) const;
  std::string Sign(const std::string& text) const;
  static void VerifyPeer(const std::string& public_key,
                         const std::string& signature, const std::string& text);
  static std::string ProofTranscript(const Json& challenge);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key_{nullptr,
                                                           EVP_PKEY_free};
  std::string platform_key_, public_key_, signal_id_;
  Binding binding_;
  Json grant_, claims_;
  Phase phase_ = Phase::Empty;
  struct Admission {
    Json challenge;
    int64_t deadline;
    bool pending = true;
    bool admitted = false;
  };
  std::map<std::string, Admission> admissions_;
  std::map<std::string, int64_t> consumed_tickets_;
};
}  // namespace crossdesk::managed
#endif
