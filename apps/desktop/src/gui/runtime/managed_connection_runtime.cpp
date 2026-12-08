#include "runtime/gui_runtime.h"

#include <cstring>
#include <stdexcept>

namespace crossdesk {
MiniRtcParams GuiRuntime::ManagedPeerParams(PeerEventHandler* events,
                                           const managed::Deployment& deployment) {
  MiniRtcParams params{};
#ifdef MINIRTC_MANAGED_TRANSPORT_V1
  const auto endpoint = deployment.origin + "/api/signal";
  if (!events || !events->IsManaged() || endpoint.size() >= sizeof(params.signal_server_ip))
    throw std::runtime_error("INVALID_MANAGED_ENDPOINT");
  std::memcpy(params.signal_server_ip, endpoint.c_str(), endpoint.size() + 1);
  params.signal_server_port = 443;
  params.preserve_media_on_signal_loss = true;
  params.managed_signal_ca_pem = events->ManagedCA();
  params.hardware_acceleration = true;
  params.native_video_output = true;
  params.enable_srtp = true;
  params.turn_mode = MiniRtcTurnMode::MiniRtcTurnAutoUdpTcp;
  params.direct_start_bitrate_bps = config_center_->GetDirectStartBitrateBps();
  params.relay_start_bitrate_bps = config_center_->GetRelayStartBitrateBps();
  params.disable_receiver_padding_probing = config_center_->IsReceiverPaddingProbingDisabled();
  params.desktop_encoding_mode = config_center_->GetDesktopEncodingMode();
  params.video_content_type = MiniRtcVideoContentType::ScreenContent;
  params.video_quality = MiniRtcVideoQuality::MiniRtcVideoQualityHigh;
  params.video_frame_rate = 60;
  params.video_degradation_preference = MiniRtcVideoDegradationPreference::MaintainResolution;
  params.on_receive_video_frame = PeerEventHandler::OnReceiveVideoBuffer;
  params.on_receive_audio_buffer = PeerEventHandler::OnReceiveAudioBuffer;
  params.on_receive_data_buffer = PeerEventHandler::OnReceiveDataBuffer;
  params.on_connection_status = PeerEventHandler::OnConnectionStatus;
  params.on_net_status_report = PeerEventHandler::OnNetStatusReport;
  params.on_signal_status = PeerEventHandler::OnSignalStatus;
  params.on_signal_message = PeerEventHandler::OnSignalMessage;
  params.on_signal_exchange = PeerEventHandler::OnSignalExchange;
  params.user_data = events;
#else
  (void)events;
  (void)deployment;
  throw std::runtime_error("MANAGED_SDK_PATCH_REQUIRED");
#endif
  return params;
}

void GuiRuntime::ConnectManaged(managed::PreparedConnection prepared,
                               std::shared_ptr<managed::ControllerAPI> api) {
  if constexpr (managed::kBuildRole != managed::BuildRole::Controller)
    throw std::runtime_error("CONTROLLER_ROLE_REQUIRED");
  if (stopping_ || !api || !prepared.session)
    throw std::runtime_error("MANAGED_CONNECTION_UNAVAILABLE");
  const auto remote = prepared.target.at("signal_id").get<std::string>();
  if (session_cleanup_tasks_.count(remote) || FindRemoteSession(remote))
    throw std::runtime_error("SESSION_ALREADY_OPEN_OR_CLOSING");
  auto transport = std::make_shared<managed::Transport>(std::move(prepared.session));
  auto props = std::make_shared<RemoteSession>();
  props->remote_id_ = remote;
  props->local_id_ = transport->SignalID();
  props->device_preference_key_ = managed::Json::array({"managed", api->Configuration().origin,
      prepared.target.at("device_id"), prepared.target.at("generation")}).dump();
  props->stream_window_open_ = true;
  props->control_mouse_ = true;
  props->enable_mouse_control_ = true;
  props->audio_capture_button_pressed_ = true;
  props->peer_events_ = std::make_shared<PeerEventHandler>(*this);
  props->peer_events_->BindManaged(transport, api->Configuration(),
      [api](const std::string& key) { return api->Grant(key); },
      std::move(prepared.ticket), remote);
  props->params_ = ManagedPeerParams(props->peer_events_.get(), api->Configuration());
  props->params_.user_id = props->local_id_.c_str();
  props->connection_status_ = MiniRtcConnectionStatus::MiniRtcConnectionConnecting;
  props->peer_ = MiniRtcCreatePeerWithVideoCodec(&props->params_, dll_log_path_.c_str(),
                                               config_center_->GetVideoEncodeFormat());
  if (!props->peer_) throw std::runtime_error("MANAGED_PEER_CREATION_FAILED");
  props->peer_events_->SetManagedPeer(props->peer_);
  RegisterStreams(props->peer_, devices_.display_info_list().size());
  {
    std::unique_lock lock(remote_sessions_mutex_);
    remote_sessions_[remote] = props;
  }
  connection_dialog_target_ = remote;
  show_connection_status_window_ = true;
  if (MiniRtcInit(props->peer_) != 0) {
    CloseRemoteSession(props);
    throw std::runtime_error("MANAGED_PEER_INIT_FAILED");
  }
}

void GuiRuntime::TickManagedConnections() {
  if constexpr (!managed::IsManaged()) return;
  std::vector<std::shared_ptr<PeerEventHandler>> events;
  {
    std::shared_lock lock(remote_sessions_mutex_);
    if (peer_events_) events.push_back(peer_events_);
    for (const auto& [_, props] : remote_sessions_)
      if (props && !props->closing_ && props->peer_events_) events.push_back(props->peer_events_);
  }
  for (const auto& handler : events) {
    for (const auto& remote : handler->ManagedFailures()) {
      if (auto props = FindRemoteSession(remote)) {
        if (props->peer_events_ == handler) CloseRemoteSession(props);
      } else if (ControllerEvents(remote) == handler) CloseServerController(remote);
    }
  }
}
}  // namespace crossdesk
