#include "managed_protocol.h"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <vector>

namespace crossdesk::managed {
namespace {
void Require(bool ok, const char* reason) {
  if (!ok) throw std::runtime_error(reason);
}
std::string Hex(const unsigned char* data, size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (size_t i = 0; i < size; ++i) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 15];
  }
  return out;
}
bool IsHex(const std::string& text, size_t bytes) {
  return text.size() == bytes * 2 &&
         std::all_of(text.begin(), text.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}
std::vector<unsigned char> Unhex(const std::string& text, size_t bytes) {
  Require(IsHex(text, bytes), "INVALID_HEX");
  auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
  std::vector<unsigned char> out(bytes);
  for (size_t i = 0; i < bytes; ++i)
    out[i] = static_cast<unsigned char>((digit(text[i * 2]) << 4) |
                                        digit(text[i * 2 + 1]));
  return out;
}
std::vector<unsigned char> Decode(const std::string& text, size_t limit) {
  Require(!text.empty() && text.size() <= (limit * 4 + 2) / 3 &&
              text.size() % 4 != 1,
          "INVALID_BASE64URL");
  std::string padded = text;
  for (char& c : padded) {
    Require((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_',
            "INVALID_BASE64URL");
    if (c == '-')
      c = '+';
    else if (c == '_')
      c = '/';
  }
  const size_t padding = (4 - padded.size() % 4) % 4;
  padded.append(padding, '=');
  std::vector<unsigned char> out(padded.size() / 4 * 3);
  const int size = EVP_DecodeBlock(
      out.data(), reinterpret_cast<const unsigned char*>(padded.data()),
      static_cast<int>(padded.size()));
  Require(size >= static_cast<int>(padding), "INVALID_BASE64URL");
  out.resize(size - padding);
  // Reject alternate encodings with nonzero unused bits.
  std::string encoded(4 * ((out.size() + 2) / 3), '\0');
  EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()), out.data(),
                  static_cast<int>(out.size()));
  while (!encoded.empty() && encoded.back() == '=') encoded.pop_back();
  for (char& c : encoded) {
    if (c == '+')
      c = '-';
    else if (c == '/')
      c = '_';
  }
  Require(out.size() <= limit && encoded == text, "INVALID_BASE64URL");
  return out;
}
std::string Text(const Json& j, const char* key, size_t limit = 128) {
  Require(j.contains(key) && j.at(key).is_string(), "MISSING_PERMIT_FIELD");
  auto s = j.at(key).get<std::string>();
  Require(!s.empty() && s.size() <= limit, "INVALID_PERMIT_FIELD");
  return s;
}
int64_t Integer(const Json& j, const char* key) {
  Require(j.contains(key) && j.at(key).is_number_integer() &&
              !j.at(key).is_number_unsigned(),
          "INVALID_PERMIT_INTEGER");
  return j.at(key).get<int64_t>();
}
// nlohmann parses positive JSON integers as unsigned; reject overflow, floats
// and negatives.
int64_t Positive(const Json& j, const char* key) {
  Require(j.contains(key) && j.at(key).is_number_integer(),
          "INVALID_PERMIT_INTEGER");
  if (j.at(key).is_number_unsigned()) {
    const auto n = j.at(key).get<uint64_t>();
    Require(n > 0 && n <= INT64_MAX, "INVALID_PERMIT_INTEGER");
    return static_cast<int64_t>(n);
  }
  auto n = Integer(j, key);
  Require(n > 0, "INVALID_PERMIT_INTEGER");
  return n;
}
bool Signal(const std::string& value, bool controller) {
  const auto prefix = controller ? 2u : 0u;
  return value.size() == 9 + prefix &&
         (!controller || value.substr(0, 2) == "C-") &&
         std::all_of(value.begin() + prefix, value.end(),
                     [](char c) { return c >= '0' && c <= '9'; });
}
std::string Nonce() {
  std::array<unsigned char, 32> bytes{};
  Require(RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) == 1,
          "RANDOM_FAILED");
  return Hex(bytes.data(), bytes.size());
}
}  // namespace
Session::Session(std::string platform_key, Binding binding)
    : platform_key_(std::move(platform_key)), binding_(std::move(binding)) {
  Require(Decode(platform_key_, 32).size() == 32, "INVALID_PLATFORM_KEY");
  Require(binding_.role == Role::Agent || !binding_.owner_id.empty(), "OWNER_REQUIRED");
  if (binding_.role == Role::Agent)
    Require(!binding_.device_id.empty() && binding_.generation > 0,
            "DEVICE_BINDING_REQUIRED");
  key_.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"));
  Require(bool(key_), "PEER_KEY_UNAVAILABLE");
  std::array<unsigned char, 32> pub{};
  size_t n = pub.size();
  Require(
      EVP_PKEY_get_raw_public_key(key_.get(), pub.data(), &n) == 1 && n == 32,
      "PEER_KEY_UNAVAILABLE");
  public_key_ = Hex(pub.data(), pub.size());
}
std::string Session::PublicKey() const { return public_key_; }
std::string Session::Sign(const std::string& text) const {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                              EVP_MD_CTX_free);
  Require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr,
                                    key_.get()) == 1,
          "SIGN_FAILED");
  std::array<unsigned char, 64> sig{};
  size_t n = sig.size();
  Require(EVP_DigestSign(ctx.get(), sig.data(), &n,
                         reinterpret_cast<const unsigned char*>(text.data()),
                         text.size()) == 1 &&
              n == 64,
          "SIGN_FAILED");
  return Hex(sig.data(), sig.size());
}
void Session::VerifyPeer(const std::string& public_key,
                         const std::string& signature,
                         const std::string& text) {
  auto pub = Unhex(public_key, 32), sig = Unhex(signature, 64);
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(),
                                  pub.size()),
      EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),
                                                              EVP_MD_CTX_free);
  Require(
      key && ctx &&
          EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr,
                               key.get()) == 1 &&
          EVP_DigestVerify(ctx.get(), sig.data(), sig.size(),
                           reinterpret_cast<const unsigned char*>(text.data()),
                           text.size()) == 1,
      "INVALID_PEER_PROOF");
}
Json Session::Verify(const Json& permit, const char* audience,
                     int64_t now) const {
  const auto bytes = Decode(Text(permit, "payload", 5500), 4096),
             sig = Decode(Text(permit, "signature", 86), 64),
             pub = Decode(platform_key_, 32);
  Require(sig.size() == 64, "INVALID_PLATFORM_SIGNATURE");
  VerifyPeer(Hex(pub.data(), pub.size()), Hex(sig.data(), sig.size()),
             std::string(bytes.begin(), bytes.end()));
  // Duplicate JSON members are forbidden, even when a signature is valid.
  std::vector<std::string> seen;
  auto j = Json::parse(
      bytes.begin(), bytes.end(),
      [&](int, Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::key) {
          auto name = value.get<std::string>();
          Require(std::find(seen.begin(), seen.end(), name) == seen.end(),
                  "DUPLICATE_PERMIT_FIELD");
          seen.push_back(name);
        }
        return true;
      });
  Require(j.is_object() && Positive(j, "version") == 1 &&
              Text(j, "aud") == audience,
          "WRONG_PERMIT_AUDIENCE");
  const auto expiry = Positive(j, "exp");
  Require(now > 0 && expiry > now && expiry - now <= 120,
          "EXPIRED_PLATFORM_PERMIT");
  Require(IsHex(Text(j, "peer_key"), 32), "INVALID_PEER_KEY");
  Text(j, "jti");
  Text(j, "owner_id");
  return j;
}
void Session::CheckGrant(const Json& c, const std::string& peer) const {
  const bool controller = binding_.role == Role::Controller;
  Require(Text(c, "role") == (controller ? "controller" : "agent") &&
              ((!controller && binding_.owner_id.empty()) ||
               Text(c, "owner_id") == binding_.owner_id) &&
              Text(c, "peer_key") == peer &&
              Signal(Text(c, "signal_id"), controller),
          "GRANT_BINDING_MISMATCH");
  if (controller)
    Text(c, "session_hash");
  else
    Require(Text(c, "device_id") == binding_.device_id &&
                Positive(c, "generation") == binding_.generation,
            "GRANT_BINDING_MISMATCH");
}
void Session::SetGrant(const Json& grant, int64_t now) {
  phase_ = Phase::Failed;
  admissions_.clear();
  auto c = Verify(grant, "cross-private-signal", now);
  CheckGrant(c, public_key_);
  // The SYSTEM identity store pins deployment/device/generation, not account
  // metadata. Learn the owner only from the first verified platform grant.
  // It becomes immutable for all subsequent grant/ticket checks on this peer.
  if (binding_.owner_id.empty()) binding_.owner_id = Text(c, "owner_id");
  grant_ = grant;
  claims_ = std::move(c);
  signal_id_ = Text(claims_, "signal_id");
  phase_ = Phase::Ready;
}
void Session::RestartLogin(const Json& grant, int64_t now) {
  auto claims = Verify(grant, "cross-private-signal", now);
  CheckGrant(claims, public_key_);
  if (binding_.role == Role::Agent && !signal_id_.empty())
    Require(Text(claims, "signal_id") == signal_id_, "GRANT_BINDING_MISMATCH");
  // A signaling outage must not revoke authenticated media transports. Pending
  // handshakes, however, cannot survive a new signaling authentication epoch.
  for (auto it = admissions_.begin(); it != admissions_.end();) {
    if (!it->second.admitted)
      it = admissions_.erase(it);
    else
      ++it;
  }
  grant_ = grant;
  claims_ = std::move(claims);
  signal_id_ = Text(claims_, "signal_id");
  phase_ = Phase::Ready;
}

void Session::RefreshAgentGrant(const Json& grant, int64_t now) {
  Require(Authenticated() && binding_.role == Role::Agent,
          "AGENT_ROLE_REQUIRED");
  auto c = Verify(grant, "cross-private-signal", now);
  CheckGrant(c, public_key_);
  Require(Text(c, "signal_id") == signal_id_, "GRANT_BINDING_MISMATCH");
  grant_ = grant;
  claims_ = std::move(c);
}
Json Session::BeginLogin(int64_t now) {
  Require(phase_ == Phase::Ready, "LOGIN_PHASE_REJECTED");
  phase_ = Phase::Failed;
  CheckGrant(Verify(grant_, "cross-private-signal", now), public_key_);
  phase_ = Phase::Challenge;
  return {{"type", "login"},
          {"user_id", signal_id_},
          {"managed_grant", grant_},
          {"device_key", {{"version", 1}, {"public_key", public_key_}}}};
}
Json Session::AnswerLogin(const Json& challenge, int64_t now) {
  Require(phase_ == Phase::Challenge, "LOGIN_PHASE_REJECTED");
  phase_ = Phase::Failed;
  Verify(grant_, "cross-private-signal", now);
  Require(Text(challenge, "type") == "login_challenge" &&
              Text(challenge, "user_id") == signal_id_ &&
              Positive(challenge, "device_key_version") == 1 &&
              challenge.at("password_required") == false,
          "LOGIN_CHALLENGE_REJECTED");
  auto nonce = Text(challenge, "nonce");
  Require(IsHex(nonce, 32), "LOGIN_NONCE_REJECTED");
  auto transcript =
      Json::array({"crossdesk.device-login.v1", signal_id_, public_key_, nonce})
          .dump();
  phase_ = Phase::Result;
  return {{"type", "login"},
          {"user_id", signal_id_},
          {"managed_grant", grant_},
          {"device_key",
           {{"version", 1},
            {"public_key", public_key_},
            {"nonce", nonce},
            {"signature", Sign(transcript)}}}};
}
void Session::AcceptLogin(const Json& result, int64_t now) {
  Require(phase_ == Phase::Result, "LOGIN_PHASE_REJECTED");
  phase_ = Phase::Failed;
  Verify(grant_, "cross-private-signal", now);
  Require(Text(result, "type") == "login" &&
              Text(result, "status") == "success" &&
              Text(result, "user_id") == signal_id_ &&
              Positive(result, "device_key_version") == 1 &&
              Positive(result, "managed_protocol_version") == 1,
          "LOGIN_RESULT_REJECTED");
  phase_ = Phase::Authenticated;
}
Json Session::ValidateTicket(const Json& ticket, int64_t now) const {
  Require((phase_ == Phase::Ready || Authenticated()) &&
              binding_.role == Role::Controller,
          "CONTROLLER_ROLE_REQUIRED");
  auto t = Verify(ticket, "cross-private-session", now);
  Require(Text(t, "role") == "controller" &&
              Text(t, "owner_id") == binding_.owner_id &&
              Text(t, "peer_key") == public_key_ &&
              Text(t, "session_hash") == Text(claims_, "session_hash") &&
              Signal(Text(t, "signal_id"), false),
          "SESSION_BINDING_MISMATCH");
  Text(t, "device_id");
  Positive(t, "generation");
  return t;
}
Json Session::Join(const Json& ticket, int64_t now) const {
  Require(Authenticated(), "SIGNAL_LOGIN_REQUIRED");
  auto t = ValidateTicket(ticket, now);
  return {{"type", "join_transmission"},
          {"user_id", signal_id_},
          {"transmission_id", Text(t, "signal_id")},
          {"managed_ticket", ticket}};
}
std::string Session::ProofTranscript(const Json& c) {
  return Json::array({"cross.managed.session-proof.v1", Text(c, "nonce"),
                      Text(c, "agent_peer_key"), Text(c, "controller_peer_key"),
                      Text(c, "controller_id"), Text(c, "device_id"),
                      Positive(c, "generation"),
                      Text(c, "ticket_payload", 5500)})
      .dump();
}
bool Session::Admitted(const std::string& connection) const {
  auto it = admissions_.find(connection);
  return it != admissions_.end() && it->second.admitted;
}
void Session::Forget(const std::string& connection) {
  admissions_.erase(connection);
}
Json Session::ValidateIncoming(const Json& joined, int64_t now) const {
  Require(Authenticated() && binding_.role == Role::Agent,
          "AGENT_ROLE_REQUIRED");
  auto t = Verify(joined.at("managed_ticket"), "cross-private-session", now);
  Require(Text(joined, "type") == "user_join_transmission" &&
              Text(joined, "status") == "success" &&
              Text(joined, "transmission_id") == signal_id_ &&
              Text(t, "signal_id") == signal_id_ &&
              Text(t, "role") == "controller" &&
              Text(t, "device_id") == binding_.device_id &&
              Positive(t, "generation") == binding_.generation &&
              Text(t, "peer_key") == Text(joined, "managed_peer_key") &&
              Signal(Text(joined, "user_id"), true),
          "SESSION_BINDING_MISMATCH");
  return t;
}

Json Session::Challenge(const std::string& connection, const Json& joined,
                        int64_t now) {
  Require(Authenticated() && binding_.role == Role::Agent,
          "AGENT_ROLE_REQUIRED");
  for (auto i = admissions_.begin(); i != admissions_.end();) {
    if (!i->second.admitted && i->second.deadline <= now)
      i = admissions_.erase(i);
    else
      ++i;
  }
  Require(!connection.empty() && connection.size() <= 128 &&
              admissions_.size() < 64 && admissions_.count(connection) == 0,
          "ADMISSION_ALREADY_STARTED");
  CheckGrant(Verify(grant_, "cross-private-signal", now), public_key_);
  auto ticket = joined.at("managed_ticket");
  auto t = ValidateIncoming(joined, now);
  for (auto i = consumed_tickets_.begin(); i != consumed_tickets_.end();) {
    if (i->second <= now)
      i = consumed_tickets_.erase(i);
    else
      ++i;
  }
  Require(consumed_tickets_.size() < 4096 &&
              consumed_tickets_.count(Text(t, "jti")) == 0,
          "SESSION_TICKET_REPLAY");
  Json challenge = {{"type", "managed_session_challenge"},
                    {"version", 1},
                    {"nonce", Nonce()},
                    {"agent_peer_key", public_key_},
                    {"controller_peer_key", Text(t, "peer_key")},
                    {"controller_id", Text(joined, "user_id")},
                    {"device_id", binding_.device_id},
                    {"generation", binding_.generation},
                    {"ticket_payload", Text(ticket, "payload", 5500)},
                    {"agent_grant", grant_}};
  challenge["signature"] = Sign(ProofTranscript(challenge));
  auto deadline = std::min(
      now + 10, std::min(Positive(t, "exp"), Positive(claims_, "exp")));
  consumed_tickets_.emplace(Text(t, "jti"), Positive(t, "exp"));
  admissions_.emplace(connection, Admission{challenge, deadline});
  return challenge;
}
Json Session::Prove(const Json& challenge, const Json& ticket,
                    int64_t now) const {
  // Join validates the controller session and ticket binding independently of
  // signaling.
  Join(ticket, now);
  auto t = Verify(ticket, "cross-private-session", now),
       a = Verify(challenge.at("agent_grant"), "cross-private-signal", now);
  Require(Text(challenge, "type") == "managed_session_challenge" &&
              Positive(challenge, "version") == 1 &&
              IsHex(Text(challenge, "nonce"), 32) &&
              Text(challenge, "controller_id") == signal_id_ &&
              Text(challenge, "controller_peer_key") == public_key_ &&
              Text(challenge, "ticket_payload", 5500) ==
                  Text(ticket, "payload", 5500),
          "SESSION_CHALLENGE_REJECTED");
  Require(Text(a, "role") == "agent" &&
              Text(a, "device_id") == Text(t, "device_id") &&
              Positive(a, "generation") == Positive(t, "generation") &&
              Text(a, "signal_id") == Text(t, "signal_id") &&
              Text(a, "peer_key") == Text(challenge, "agent_peer_key") &&
              Text(challenge, "device_id") == Text(t, "device_id") &&
              Positive(challenge, "generation") == Positive(t, "generation"),
          "AGENT_BINDING_MISMATCH");
  auto transcript = ProofTranscript(challenge);
  VerifyPeer(Text(a, "peer_key"), Text(challenge, "signature"), transcript);
  return {{"type", "managed_session_proof"},
          {"version", 1},
          {"nonce", Text(challenge, "nonce")},
          {"signature", Sign(transcript)}};
}
void Session::AcceptProof(const std::string& connection, const Json& proof,
                          int64_t now) {
  auto it = admissions_.find(connection);
  Require(it != admissions_.end() && it->second.pending && !it->second.admitted,
          "SESSION_PROOF_NOT_PENDING");
  auto& a = it->second;
  a.pending = false;
  Require(now > 0 && now < a.deadline &&
              Text(proof, "type") == "managed_session_proof" &&
              Positive(proof, "version") == 1 &&
              Text(proof, "nonce") == Text(a.challenge, "nonce"),
          "SESSION_PROOF_REJECTED");
  VerifyPeer(Text(a.challenge, "controller_peer_key"), Text(proof, "signature"),
             ProofTranscript(a.challenge));
  a.admitted = true;
}
Json Session::Ready(const std::string& connection) const {
  const auto it = admissions_.find(connection);
  Require(it != admissions_.end() && it->second.admitted,
          "SESSION_NOT_ADMITTED");
  const auto& challenge = it->second.challenge;
  return {{"type", "managed_session_ready"},
          {"version", 1},
          {"nonce", Text(challenge, "nonce")},
          {"signature",
           Sign("cross.managed.ready.v1:" + ProofTranscript(challenge))}};
}

void Session::ConfirmReady(const Json& challenge, const Json& ready,
                           const Json& ticket, int64_t now) const {
  // Recheck both signed platform bindings before trusting the agent's ack.
  Prove(challenge, ticket, now);
  Require(Text(ready, "type") == "managed_session_ready" &&
              Positive(ready, "version") == 1 &&
              Text(ready, "nonce") == Text(challenge, "nonce"),
          "SESSION_READY_REJECTED");
  VerifyPeer(Text(challenge, "agent_peer_key"), Text(ready, "signature"),
             "cross.managed.ready.v1:" + ProofTranscript(challenge));
}

}  // namespace crossdesk::managed
