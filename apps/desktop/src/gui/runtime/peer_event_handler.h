/*
 * @Author: DI JUNKUN
 * @Date: 2026-09-04
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _PEER_EVENT_HANDLER_H_
#define _PEER_EVENT_HANDLER_H_

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <functional>
#include <set>

#include "managed_controller_api.h"
#include "managed_transport.h"

#include "minirtc.h"
#include "runtime/session_lifecycle.h"
#include "runtime/device_login.h"

namespace crossdesk {

class GuiRuntime;
namespace lan {
struct Session;
}

// Adapts MiniRTC C callbacks to the GUI runtime.
class PeerEventHandler {
public:
  explicit PeerEventHandler(GuiRuntime &owner);

  void BindDirect(const std::shared_ptr<lan::Session>& session) {
    direct_ = session;
    direct_bound_ = true;
  }
  std::string ConnectionKey(const char* id, size_t size) const;
  std::string WireId(const std::string& key) const;
  bool DataAllowed() const;
  using GrantProvider = std::function<managed::Json(const std::string&)>;
  void BindManaged(std::shared_ptr<managed::Transport> transport,
                   managed::Deployment deployment, GrantProvider grant,
                   managed::Json ticket = {}, std::string target = {});
  bool ManagedAllowed(const std::string& remote) const;
  bool IsManaged() const { return bool(managed_); }
  void SetManagedPeer(MiniRtcPeerPtr* peer) { managed_peer_ = peer; }
  const char* ManagedCA() const { return managed_deployment_.tls_ca_pem.c_str(); }
  std::vector<std::string> ManagedFailures();
  bool IsDirect() const { return direct_bound_; }
  void SetDirectPeer(MiniRtcPeerPtr* peer) { direct_peer_ = peer; }
  MiniRtcPeerPtr* DirectPeer() const { return direct_peer_; }
  void FlushEarlyData();
  void ApplyConnectionStatus(MiniRtcConnectionStatus status, const std::string& id) {
    DispatchConnectionStatus(status, id.data(), id.size(), this);
  }
  bool StopAcceptingIfIdle() { return callbacks_.StopAcceptingIfIdle(); }
  void StopAccepting() { callbacks_.StopAccepting(); }
  bool IsActive() const { return callbacks_.IsActive(); }
  auto EnterCallback() { return callbacks_.Enter(); }
  void Deactivate() { callbacks_.Close(); }

  static void OnReceiveVideoBuffer(const MiniRtcVideoFrame *video_frame,
                                   const char *user_id, size_t user_id_size,
                                   const char *src_id, size_t src_id_size,
                                   void *user_data);
  static void OnReceiveAudioBuffer(const char *data, size_t size,
                                   const char *user_id, size_t user_id_size,
                                   const char *src_id, size_t src_id_size,
                                   void *user_data);
  static void OnReceiveDataBuffer(const char *data, size_t size,
                                  const char *user_id, size_t user_id_size,
                                  const char *src_id, size_t src_id_size,
                                  void *user_data);
  static void OnSignalStatus(MiniRtcSignalStatus status, const char *user_id,
                             size_t user_id_size, void *user_data);
  static void OnSignalMessage(const char *message, size_t size,
                              void *user_data);
  static int OnSignalExchange(MiniRtcSignalExchangeStage stage, const char* message,
                              size_t size, char* response, size_t capacity,
                              void* user_data);
  static void OnConnectionStatus(MiniRtcConnectionStatus status, const char *user_id,
                                 size_t user_id_size, void *user_data);
  static void OnNetStatusReport(const char *client_id, size_t client_id_size,
                                MiniRtcTraversalMode mode,
                                const MiniRtcNetTrafficStats *net_traffic_stats,
                                const char *user_id, size_t user_id_size,
                                void *user_data);

private:
  int ManagedSignal(MiniRtcSignalExchangeStage stage, const char* message,
                    size_t size, char* response, size_t capacity);
  bool ManagedData(const std::string& remote, const char* data, size_t size,
                   const std::string& label);
  void ManagedAction(const std::string& remote, managed::Transport::Action action);
  void ManagedReject(const std::string& remote);
  void FlushManagedData(const std::string& remote);
  std::shared_ptr<managed::Transport> managed_;
  managed::Deployment managed_deployment_;
  GrantProvider managed_grant_;
  managed::Json managed_ticket_;
  std::string managed_target_;
  MiniRtcPeerPtr* managed_peer_ = nullptr;
  bool managed_login_started_ = false, managed_join_sent_ = false;
  int64_t managed_initial_deadline_ = 0;
  bool managed_initial_expired_ = false; // UI/host tick only.
  std::mutex managed_pending_mutex_;
  std::set<std::string> managed_failures_;
  std::map<std::string, std::vector<std::string>> managed_early_data_;
  static void DispatchConnectionStatus(MiniRtcConnectionStatus status, const char* id,
                                       size_t size, void* context);
  static void SendClientInfo(MiniRtcPeerPtr* peer, const std::string& client_id);
  bool QueueEarlyData(const char* data, size_t size, const char* label,
                      size_t label_size);
  std::weak_ptr<lan::Session> direct_;
  bool direct_bound_ = false;
  MiniRtcPeerPtr* direct_peer_ = nullptr;
  std::mutex early_data_mutex_;
  std::vector<std::string> early_data_;
  size_t early_data_bytes_ = 0;

  GuiRuntime& owner_;
  DeviceLogin device_login_;
  gui_detail::SessionCallbackGate callbacks_;
};

} // namespace crossdesk

#endif
