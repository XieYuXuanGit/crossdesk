// Test-only JSON-lines adapter: no network, filesystem identity or exported
// keys.
#include <iostream>
#include <memory>

#include "ice_server_config.h"
#include "managed_controller_api.h"
#include "managed_protocol.h"
#include "managed_transport.h"
using namespace crossdesk::managed;
int main() {
  std::unique_ptr<Session> session;
  std::unique_ptr<Transport> transport;
  std::unique_ptr<ControllerAPI> api;
  std::string line;
  while (std::getline(std::cin, line)) {
    Json result;
    try {
      if (line.size() > 32768) throw std::runtime_error("size");
      auto r = Json::parse(line);
      const auto op = r.at("op").get<std::string>();
      const auto now = r.value("now", int64_t(0));
      if (op == "init") {
        const auto role = r.at("role").get<std::string>();
        if (role != "controller" && role != "agent")
          throw std::runtime_error("role");
        session = std::make_unique<Session>(
            r.at("platform_key").get<std::string>(),
            Binding{role == "controller" ? Role::Controller : Role::Agent,
                    r.at("owner_id"), r.value("device_id", std::string()),
                    r.value("generation", int64_t(0))});
        result = {{"public_key", session->PublicKey()}};
      } else if (op == "transport_wrap") {
        transport = std::make_unique<Transport>(std::move(session));
      } else if (op.rfind("transport_", 0) == 0) {
        if (!transport) throw std::runtime_error("transport init");
        if (op == "transport_outgoing")
          result = transport->Outgoing(r.at("ticket"), now);
        else if (op == "transport_incoming")
          transport->Incoming(r.at("message"), now);
        else if (op == "transport_offer")
          transport->Offer(r.at("message"));
        else if (op == "transport_connected" || op == "transport_receive") {
          auto action =
              op == "transport_connected"
                  ? transport->Connected(r.at("remote"), now)
                  : transport->Receive(r.at("remote"), r.at("message"), now);
          result = {{"message", action.message}, {"admitted", action.admitted}};
        } else if (op == "transport_allowed")
          result = {{"allowed", transport->Allowed(r.at("remote"))}};
        else if (op == "transport_drop")
          transport->Drop(r.at("remote"));
        else if (op == "transport_expire")
          result = {{"expired", transport->Expire(now)}};
        else if (op == "transport_restart")
          transport->RestartLogin(r.at("grant"), now);
        else
          throw std::runtime_error("transport operation");
      } else if (op == "api_init") {
        api = std::make_unique<ControllerAPI>(
            Deployment{r.at("origin"), r.at("platform_key"),
                       r.value("tls_ca_pem", std::string())});
      } else if (op.rfind("api_", 0) == 0) {
        if (!api) throw std::runtime_error("api init");
        if (op == "api_login")
          result = api->Login(r.at("username"), r.at("password"));
        else if (op == "api_devices")
          result = {{"devices", api->Devices()}};
        else if (op == "api_logout")
          api->Logout();
        else if (op == "api_prepare") {
          auto prepared = api->Prepare(r.at("device_id"));
          result = {{"ticket", prepared.ticket},
                    {"target", prepared.target},
                    {"public_key", prepared.session->PublicKey()}};
          session = std::move(prepared.session);
        } else
          throw std::runtime_error("api operation");
      } else {
        if (!session) throw std::runtime_error("init");
        if (op == "grant")
          session->SetGrant(r.at("grant"), now);
        else if (op == "refresh")
          session->RefreshAgentGrant(r.at("grant"), now);
        else if (op == "login")
          result = session->BeginLogin(now);
        else if (op == "answer_login")
          result = session->AnswerLogin(r.at("message"), now);
        else if (op == "accept_login")
          session->AcceptLogin(r.at("message"), now);
        else if (op == "join")
          result = session->Join(r.at("ticket"), now);
        else if (op == "challenge")
          result = session->Challenge(r.at("connection"), r.at("message"), now);
        else if (op == "prove")
          result = session->Prove(r.at("message"), r.at("ticket"), now);
        else if (op == "accept_proof")
          session->AcceptProof(r.at("connection"), r.at("message"), now);
        else if (op == "admitted")
          result = {{"admitted", session->Admitted(r.at("connection"))}};
        else if (op == "forget")
          session->Forget(r.at("connection"));
        else if (op == "ice") {
          minirtc::IceServerConfiguration config;
          if (!minirtc::ParseIceServerConfiguration(r.at("ice"), config))
            throw std::runtime_error("ice");
          result = {{"servers", config.servers.size()}, {"id", config.id}};
        } else
          throw std::runtime_error("operation");
      }
      std::cout << Json{{"ok", true}, {"result", result}}.dump() << std::endl;
    } catch (...) {
      std::cout << "{\"ok\":false,\"error\":\"PROTOCOL_REJECTED\"}"
                << std::endl;
    }
  }
}
