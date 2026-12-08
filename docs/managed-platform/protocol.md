# 设备激活与登录协议 v1（开发契约）

接口均为 JSON；二进制字段使用标准 Base64。链接令牌、挑战 ID 和账户令牌使用无填充 Base64URL。
HTTP 仅用于回环开发；分发客户端必须使用验证证书的 HTTPS/WSS。

## 激活

1. 用户添加设备，管理 API 返回独立下载链接。数据库仅保存链接令牌 SHA-256；下载不消耗令牌。
2. 被控服务在 LocalSystem 下创建 Windows TPM 业务密钥与 AK。业务密钥必须不可导出且不可迁移。
3. `POST /api/agent/enroll/start` 提交 `token`、`ek_certificate`、`intermediates`、`ak`、`key`。
   `ak`/`key` 采用固定依赖版本 go-attestation 的 AttestationParameters/CertificationParameters 字段结构。
4. 服务端验证 EK 根链、TCG EK 证书用途、AK 与业务密钥属性及认证签名，产生仅相应 EK/AK 可解开的随机凭据。
5. 返回 `challenge_id`、`device_id`、`generation`、`encrypted_credential`，有效期 300 秒。
6. `POST /api/agent/enroll/finish` 提交 `challenge_id` 和 TPM 解出的 `secret`。
7. 每次尝试消耗挑战。正确证明仅能在设备仍为 pending、令牌摘要与世代均匹配时原子绑定。并发最多一方成功。
8. 完成后令牌摘要清空。若成功响应丢失，可使用之前保存的 device_id 和 TPM 密钥进行登录挑战；不得创建软件替代身份。

## 被控身份登录

1. 每次信令连接创建临时 Ed25519 密钥，不把私钥写入可分发包。
2. `POST /api/agent/login/start` 提交 `device_id` 与 64 位小写 hex 的 `peer_key`。
3. 返回 `challenge_id` 与 Base64 编码的精确待签名字节 `message`，有效期 60 秒。
4. 待签名内容是紧凑 JSON 数组：
   `["cross.managed.agent-login.v1", device_id, generation, peer_key, nonce]`。
   使用服务端返回的原始字节；客户端不要自行重新序列化。
5. 用已证明的 TPM 业务密钥签名，RSA 使用 SHA-256 / PKCS#1 v1.5，ECDSA 使用 SHA-256 / ASN.1 DER。
6. `POST /api/agent/login/finish` 提交 `challenge_id` 与 `signature`。验证当前状态、世代、签名；挑战不可重放。
7. 成功返回平台签名的 `payload` 与 `signature`，都使用无填充 Base64URL。payload 签名为 Ed25519，含 audience、role、device_id、owner_id、generation、peer_key、jti、exp。

## 主控身份与会话许可

1. 用账号登录 `/api/auth/login`，在进程内保管会话令牌；不把令牌写进通用分发包。
2. 为每个信令 socket 产生 Ed25519 临时密钥；携带 Bearer 令牌调用 `POST /api/controller/grant`，JSON 为 `{"peer_key":"64位小写hex"}`。
3. 返回 `aud=cross-private-signal`、`role=controller` 的签名许可；服务端分配 `C-` 加九位数字的 `signal_id`，许可绑定账号会话摘要和公钥，有效期 60 秒。
4. 同一令牌调用 `POST /api/devices/{id}/connect`，提交相同 `peer_key`；只有设备所有者或平台管理员能申请。
5. 返回 `aud=cross-private-session` 的签名许可，绑定目标逻辑设备、九位 `signal_id`、当前激活世代、主控公钥、账号会话、单次 jti 和 60 秒有效期。

## 已实现的私有 WebSocket 信令

端点 `/api/signal`；分发客户端必须使用 WSS。服务端与 API 同进程、单实例运行。

1. 首帧 `type=login`、`user_id=许可signal_id`、`managed_grant={payload,signature}`、`device_key={version:1,public_key:peer_key}`。
2. 服务端验证平台签名，返回 `type=login_challenge`、相同 user_id、`device_key_version=1`、64 位 hex nonce、`password_required=false`。
3. 客户端重发首帧，在 `device_key` 增加 nonce 和 128 位 hex Ed25519 signature。
   签名字节是紧凑 JSON 数组 `["crossdesk.device-login.v1",signal_id,peer_key,nonce]`，与现有原生持钥挑战兼容。
4. 服务端再次查询设备状态/世代或账号会话，原子消费登录 jti；成功返回 `type=login,status=success,device_key_version=1,managed_protocol_version=1`。
5. 主控发送 `join_transmission`，`transmission_id` 为目标九位数字，`managed_ticket` 为上述会话许可。禁止 `@password`。
6. 服务端核对双方角色、在线身份、设备归属、世代、公钥和账号会话，事务消费票据；同一票据并发只允许一个成功。
7. 被控收到 `user_join_transmission`，附原始签名 `managed_ticket` 和 `managed_peer_key`。被控端仍需自行验证平台许可和主控的端到端持钥证明；服务端检查不能替代端上检查。
8. 仅允许该授权路由转发 offer、answer、new_candidate、new_candidate_mid；重写发送者身份。被控才能发 offer、主控才能发 answer。其他设备不能借 remote_user_id 注入。
9. 停用/重发/退出登录移除本进程关联路由并通知对端。数据库不可达时拒绝新加入，已有路由继续转发；媒体从不经过此 Go 服务。
10. 不接受旧公开注册、密码登录、任意设备发现或旧公共服务器身份。客户端的公共服务器、LAN、CLI/MCP 入口隔离仍待原生集成。

## 验收边界

WebSocket 正向路由及伪造、重放、越权、角色反转、并发消费、数据库中断测试已实现。
这些是协议测试；Windows C++ 客户端、TPM 正向激活、端到端媒体、UAC、TURN 和下载安装链路仍需完成。
客户端下载保持关闭，`native_clients_ready=false`；不会把旧通用客户端作为管理版分发。

## 私有 ICE 配置

服务端环境变量：`CROSS_STUN_URLS` 和 `CROSS_TURN_URLS` 为以空白分隔的 URI；`CROSS_TURN_SECRET_FILE` 指向 Coturn REST 共享密钥文件（至少 32 字节），`CROSS_TURN_TTL_SECONDS` 默认 3600，范围 60–86400。密钥不进入分发包。现有 MiniRTC 支持 `stun:host:port`、`turn:host:port?transport=udp|tcp`；当前不支持 `turns:`，配置会明确拒绝而不会降级。

未配置时 `servers` 为空，只保留主机候选，不能承诺跨 NAT 通信。双方获得不同临时凭据。仅授权后的 join/offer 下发 ICE；客户端自行提交的 ICE 配置不会被转发。已建立授权路由可在数据库暂时不可用时重新协商，TURN 凭据到期及网络故障依然会影响连接。

## 原生预览部署配置

固定角色构建参数：`--CROSS_MANAGED_ROLE=controller` / `agent`，目前仅 Windows x64。原生主控从可执行文件旁 `cross-platform.json` 读取 `version: 1`、`platform_origin`（HTTPS）、`platform_key`（平台 Ed25519 公钥 base64url）及可选 `tls_ca_pem`（部署者信任的 CA PEM）。配置不包含密码或账户 token；无配置/不可信证书时拒绝登录。该文件是部署信任锚，应由最终签名安装包保护。当前预览不是完成的安装/升级方案。

账号客户端支持登录、设备列表、获取并校验连接许可；原生 UI 新增设备连接入口。每个主控会话使用独立的 MiniRTC peer、临时密钥与签名票据。`Transport` 串行处理信令、ICE 和数据回调；双向持钥证明及被控签名 ready 消息完成后才向应用发布 Connected，音视频、控制、文件和剪贴板均受逐连接校验约束。被控服务、安装分发和真实双机验收仍待完成，预览包与健康检查仍明确标为未就绪。

管理版构建前执行 `python scripts/prepare_managed_sdk.py`。脚本对固定 MiniRTC 子模块应用 `deps/patches/minirtc-managed.patch`，重复执行无副作用，遇到冲突拒绝覆盖。补丁新增管理专用参数，必须整套重新编译，不可混用旧 SDK 二进制。它保留信令断开时的已有媒体，并使用系统证书加可选部署 CA 验证 WSS 证书及主机名。显式退出、撤销和媒体网络失败仍关闭连接。信令掉线会移除服务器路由，但不发送媒体关闭通知；恢复后新连接仍需重新申请授权。
