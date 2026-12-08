#include "managed_controller_api.h"
#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include <httplib.h>
#include <openssl/pem.h>

#include <chrono>
#include <regex>
#include <stdexcept>
namespace crossdesk::managed {
namespace {
void Require(bool value, const char* code) {
  if (!value) throw std::runtime_error(code);
}
int64_t Now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}
bool Identifier(const std::string& value) {
  return !value.empty() && value.size() <= 128 &&
         value.find_first_not_of(
             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-"
             "_") == std::string::npos;
}
}  // namespace
ControllerAPI::ControllerAPI(Deployment config) : config_(std::move(config)) {
  const std::regex origin(
      R"(^https://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:([0-9]{1,5}))?$)");
  std::smatch match;
  Require(config_.origin.size() <= 200 &&
              std::regex_match(config_.origin, match, origin),
          "TRUSTED_HTTPS_ORIGIN_REQUIRED");
  host_ = match[1];
  if (host_.front() == '[') host_ = host_.substr(1, host_.size() - 2);
  if (match[3].matched) port_ = std::stoi(match[3]);
  Require(
      port_ > 0 && port_ <= 65535 && config_.tls_ca_pem.size() <= 128 * 1024,
      "INVALID_DEPLOYMENT");
  // Validate the deployment signing key before sending account credentials.
  Session verifier(config_.platform_key,
                   Binding{Role::Controller, "configuration-check", {}, 0});
}
ControllerAPI::~ControllerAPI() { EraseToken(); }
void ControllerAPI::EraseToken() {
  OPENSSL_cleanse(token_.data(), token_.size());
  token_.clear();
  owner_.clear();
}
Json ControllerAPI::Request(const char* method, const std::string& path,
                            const Json& body) {
  httplib::SSLClient client(host_, port_);
#ifdef SO_NOSIGPIPE
  // OpenSSL can write a TLS alert after the peer has closed the socket. On
  // macOS that otherwise delivers SIGPIPE and terminates the whole process.
  client.set_socket_options([](socket_t socket) {
    int enabled = 1;
    setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
  });
#endif
  Require(client.is_valid(), "TLS_UNAVAILABLE");
  SSL_CTX_set_min_proto_version(client.ssl_context(), TLS1_2_VERSION);
  client.enable_server_certificate_verification(true);
  client.enable_server_hostname_verification(true);
  client.set_follow_location(false);
  client.set_connection_timeout(8);
  client.set_read_timeout(10);
  client.set_write_timeout(8);
  client.set_max_timeout(20000);
  if (!config_.tls_ca_pem.empty()) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(
        BIO_new_mem_buf(config_.tls_ca_pem.data(),
                        static_cast<int>(config_.tls_ca_pem.size())),
        BIO_free);
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(
        X509_STORE_new(), X509_STORE_free);
    Require(bio && store, "INVALID_TLS_CA");
    int count = 0;
    while (auto* cert =
               PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) {
      const int added = X509_STORE_add_cert(store.get(), cert);
      X509_free(cert);
      Require(added == 1, "INVALID_TLS_CA");
      ++count;
    }
    ERR_clear_error();
    Require(count > 0, "INVALID_TLS_CA");
    client.set_ca_cert_store(store.release());
  }
  httplib::Request req;
  // cpp-httplib 0.26.0 initializes this in Get/Post, but not in send(Request).
  // Its bounded-response API needs an explicit start time for max_timeout;
  // subtracting the default time_point::min() overflows the clock duration.
  req.start_time_ = std::chrono::steady_clock::now();
  req.method = method;
  req.path = path;
  req.headers.emplace("Content-Type", "application/json");
  if (!token_.empty()) req.headers.emplace("Authorization", "Bearer " + token_);
  if (req.method == "POST") req.body = body.dump();
  Require(req.body.size() <= 256 * 1024, "INVALID_REQUEST");
  std::string data;
  req.content_receiver = [&](const char* bytes, size_t size, uint64_t,
                             uint64_t) {
    if (size > 256 * 1024 - data.size()) return false;
    data.append(bytes, size);
    return true;
  };
  const auto response = client.send(req);
  OPENSSL_cleanse(req.body.data(), req.body.size());
  if (!response)
    throw std::runtime_error("PLATFORM_UNREACHABLE_OR_TLS_REJECTED");
  if (response->status < 200 || response->status >= 300) {
    const auto error = Json::parse(data, nullptr, false);
    if (error.is_object() && error.contains("error") &&
        error["error"].is_string()) {
      auto code = error["error"].get<std::string>();
      if (!code.empty() && code.size() <= 80 &&
          code.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") ==
              std::string::npos)
        throw std::runtime_error(code);
    }
    throw std::runtime_error("PLATFORM_REQUEST_REJECTED");
  }
  auto result = Json::parse(data, nullptr, false);
  Require(!result.is_discarded(), "INVALID_PLATFORM_RESPONSE");
  return result;
}
Json ControllerAPI::Login(const std::string& username,
                          const std::string& password) {
  std::lock_guard lock(mutex_);
  Require(token_.empty(), "ALREADY_LOGGED_IN");
  Require(!username.empty() && username.size() <= 128 && !password.empty() &&
              password.size() <= 1024,
          "INVALID_CREDENTIALS");
  const auto result = Request("POST", "/api/auth/login",
                              {{"username", username}, {"password", password}});
  Require(result.is_object() && result.contains("token") &&
              result["token"].is_string() && result.contains("user") &&
              result["user"].is_object(),
          "INVALID_LOGIN_RESPONSE");
  const auto& user = result["user"];
  Require(user.contains("id") && user["id"].is_string() &&
              Identifier(user["id"].get<std::string>()) &&
              user.contains("username") && user["username"].is_string() &&
              (user.value("role", std::string()) == "admin" ||
               user.value("role", std::string()) == "user"),
          "INVALID_LOGIN_RESPONSE");
  auto token = result["token"].get<std::string>();
  Require(token.size() == 43 && Identifier(token), "INVALID_LOGIN_RESPONSE");
  token_ = std::move(token);
  owner_ = user["id"];
  return user;
}
Json ControllerAPI::Devices() {
  std::lock_guard lock(mutex_);
  Require(!token_.empty(), "LOGIN_REQUIRED");
  auto result = Request("GET", "/api/devices", {});
  Require(result.is_array() && result.size() <= 4096, "INVALID_DEVICE_LIST");
  for (const auto& d : result) {
    Require(d.is_object() && d.contains("id") && d["id"].is_string() &&
                Identifier(d["id"].get<std::string>()) && d.contains("name") &&
                d["name"].is_string() &&
                d["name"].get_ref<const std::string&>().size() <= 512 &&
                d.contains("online") && d["online"].is_boolean() &&
                (d.value("status", std::string()) == "active" ||
                 d.value("status", std::string()) == "pending" ||
                 d.value("status", std::string()) == "disabled"),
            "INVALID_DEVICE_LIST");
  }
  return result;
}
PreparedConnection ControllerAPI::Prepare(const std::string& device_id) {
  std::lock_guard lock(mutex_);
  Require(!token_.empty(), "LOGIN_REQUIRED");
  Require(Identifier(device_id), "INVALID_DEVICE_ID");
  auto session = std::make_unique<Session>(
      config_.platform_key, Binding{Role::Controller, owner_, {}, 0});
  Json peer = {{"peer_key", session->PublicKey()}};
  session->SetGrant(Request("POST", "/api/controller/grant", peer), Now());
  auto ticket = Request("POST", "/api/devices/" + device_id + "/connect", peer);
  auto target = session->ValidateTicket(ticket, Now());
  Require(target.at("device_id") == device_id, "SESSION_TARGET_MISMATCH");
  return {std::move(session), std::move(ticket), std::move(target)};
}
Json ControllerAPI::Grant(const std::string& peer_key) {
  std::lock_guard lock(mutex_);
  Require(!token_.empty(), "LOGIN_REQUIRED");
  return Request("POST", "/api/controller/grant", {{"peer_key", peer_key}});
}
void ControllerAPI::Logout() {
  std::lock_guard lock(mutex_);
  try {
    if (!token_.empty()) Request("POST", "/api/auth/logout", Json::object());
  } catch (...) {
    EraseToken();
    throw;
  }
  EraseToken();
}
}  // namespace crossdesk::managed
