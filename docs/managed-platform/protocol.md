# 设备激活与登录协议 v1（开发契约）

接口均为 JSON；二进制字段使用标准 Base64。链接令牌、挑战 ID 和账户令牌使用无填充 Base64URL。
HTTP 仅用于回环开发；分发客户端必须使用验证证书的 HTTPS/WSS。

## 激活

1. 用户添加设备，管理 API 返回独立下载链接。数据库仅保存链接令牌 SHA-256；下载不消耗令牌。
2. 被控服务在 LocalSystem 下创建 Windows TPM 业务密钥与 AK。业务密钥必须不可导出且不可迁移。
3. `POST /api/agent/enroll/start` 提交 `token`、`ek_certificate`、`intermediates`、`ak`、`key`。
   `ak`/`key` 采用固定依赖版本 go-attestation 的 AttestationParameters/CertificationParameters 字段结构。
4. 服务端验证 EK 根链、TCG EK 证书用途、AK 与业务密钥属性及认证签名，产生仅相应 EK/AK 可解开的随机凭据。
5. 返回 `challenge_id`、`device_id`、`encrypted_credential`，有效期 300 秒。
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

## 仍需完成的信令执行约束

签发登录许可不是完成远控鉴权。私有信令接入还必须：

- 固定部署公钥，验证许可签名、受众、有效期、世代与一次性 jti；挑战临时公钥的持有者。
- 主控使用账号登录与独立连接许可。许可绑定控制者、目标设备、世代及会话 ID。
- agent 不能发起会话，controller 不能成为目标。
- 每次新会话查验账号所有权和设备状态；管理 API 失联时禁止新会话，已有媒体连接不因管理 API 失联而主动关闭。
- 禁止公共服务器、旧密码、未授权 IP/LAN/CLI/MCP 入口绕过同一权限规则。
- 新版本仅在上述执行约束和 Windows 集成验收完成后开放客户端下载和连接入口。

当前实现保留这些入口为明确的 503，不能使用健康检查或一份平台签名来推断远控已经可用。
