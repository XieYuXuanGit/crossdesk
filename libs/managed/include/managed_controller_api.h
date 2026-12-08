#ifndef CROSS_MANAGED_CONTROLLER_API_H
#define CROSS_MANAGED_CONTROLLER_API_H
#include <mutex>

#include "managed_protocol.h"
namespace crossdesk::managed {
struct Deployment {
  std::string origin;
  std::string platform_key;
  std::string tls_ca_pem;
};
struct PreparedConnection {
  std::unique_ptr<Session> session;
  Json ticket;
  Json target;
};
// Blocking API, called only from the native UI's worker. Account tokens and
// peer keys never enter portable settings or command-line arguments.
class ControllerAPI {
 public:
  explicit ControllerAPI(Deployment config);
  ~ControllerAPI();
  Json Login(const std::string& username, const std::string& password);
  Json Devices();
  PreparedConnection Prepare(const std::string& device_id);
  Json Grant(const std::string& peer_key);
  const Deployment& Configuration() const { return config_; }
  void Logout();  // Local credentials are erased even when the API is offline.
 private:
  Json Request(const char* method, const std::string& path, const Json& body);
  void EraseToken();
  Deployment config_;
  std::string host_, token_, owner_;
  int port_ = 443;
  std::mutex mutex_;
};
}  // namespace crossdesk::managed
#endif
