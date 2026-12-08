# cross 管理平台（开发中）

本目录是三端平台的管理端与 Windows TPM 基础组件，**不是已经完成的主控／被控发行版**。
需求与验收基线见 ../../docs/managed-platform/requirements.md。

## 已实现

- Vue 3 管理界面：公开注册、登录、自己的设备列表、设备添加与停用、审计记录。
- Go + PostgreSQL API：用户隔离、密码散列、会话过期、来源校验、限流、数据库事务。
- 换机申请：普通用户提交；只有平台管理员可重新发放链接或拒绝申请。
- 一次性设备激活挑战：校验部署者配置的 EK 证书根、AK 证明、不可迁移业务密钥证明，完成密钥激活后事务绑定。
- 设备登录挑战：TPM 业务密钥签名绑定临时信令公钥、设备和激活世代；签发短期平台许可。
- Windows LocalSystem 激活/登录组件：HTTPS 证书验证、平台签名校验、挑战内容校验、受保护机器状态和最终响应丢失恢复。
- Windows 原生 CNG TPM 桥接组件与只读检查工具：已交叉编译；两台真实云电脑上的无 TPM 拒绝检查通过，正向 TPM 激活仍未实测。
- Go 私有 WebSocket 信令：平台许可＋临时公钥挑战、账号归属、一次性会话票据、世代撤销和 SDP/ICE 路由校验。
- HTTPS 直接监听；非回环地址禁止无 TLS 启动。推送后的 GitHub 工作流执行测试并生成开发包。
- C++ 原生平台协议与 HTTPS 账号客户端：临时持钥证明、许可签名/账号/角色/目标绑定、登录和设备列表；已与真实 Go 服务互通并通过 ASan/UBSan。
- 主控/被控固定编译角色与原生预览界面，隔离配置和单实例状态，禁用旧公共信令、密码、LAN、CLI/MCP 入口。Windows 完整构建由独立工作流验证。
- 私有 ICE 配置与 Coturn 短期凭据；未配置服务器时只使用主机候选，不回退公共服务器。

## 原生接入与验收状态

- 主控的登录、设备列表、连接按钮已经接入私有信令与双向持钥证明；未授权媒体、输入与文件事件被拦截。
- 被控已接入独立 `crossAgentService`、SYSTEM 身份组件和受保护安装目录；状态窗口可查看激活错误、停止服务和启动卸载。
- MiniRTC 管理版补丁保留已经授权的媒体会话，不因信令连接中断主动清空；真实断网、TURN 和 UAC 行为仍需双机验证。
- Windows 工作流编译两个固定角色，检查退出码，生成主控便携 ZIP 与被控安装 ZIP，并运行安装/更新/停止/卸载回归。只有对应提交的工作流成功，才能算该版本构建通过。
- 被控 SYSTEM 进程不提供用户文件或剪贴板访问。此版本重点是账号授权、画面、输入和 UAC；用户会话文件/剪贴板桥接尚未接入。

尚未完成的实机验收：可信 TPM/vTPM 正向激活、复制拒绝、管理版实际远控和 UAC、重启无人登录、断网保持和真实 TURN。当前两台云电脑都没有 TPM/vTPM，不能完成强制 TPM 的正向验收。
`/api/health` 中 `native_clients_ready=false`；新创建设备只产生待激活记录，不表示已经安装或绑定。

## Windows 开发分发

从对应提交成功的 **Managed Windows native preview** 工作流下载 `managed-distribution-<commit>`。
其中 `controller.zip` 可自由分发；`agent.zip` 是无激活凭据的基础包，首次安装必须从管理平台的设备专属链接下载。
在 HTTPS 管理服务启动前设置：

```sh
export CROSS_NATIVE_PACKAGES_DIR='/private/path/managed-distribution'
# 仅在使用内部 CA 时设置；必须是部署者独立信任的公开 CA PEM：
export CROSS_CLIENT_CA_FILE='/private/path/client-trusted-ca.pem'
```

服务启动时校验 ZIP 路径、角色、版本一致性、文件清单与 SHA-256；不合格则拒绝启动。
未配置目录时下载接口返回 `*_BUILD_PENDING`。配置后 `native_packages_available=true`，管理页面显示“下载开发版”；不改变 `native_clients_ready=false`。
主控 ZIP 添加公开平台地址、签名公钥和可选 TLS CA，不含账号；被控 ZIP 按链接添加设备 ID、世代及待激活令牌。
下载不消耗激活次数；成功激活、停用或重新发放后旧链接失效。下载响应禁止缓存，不将专属包暂存磁盘。

被控解压后双击 `install-agent.cmd`，经管理员授权安装无人值守服务，默认优先非 C 盘。
状态窗口关闭不会停止服务；“停止服务”禁用自动启动，“卸载”移除服务并清理 SYSTEM 持有的自有 TPM 密钥。
程序更新使用新的基础 `agent.zip`，提权执行 `install-agent.ps1 -InstallDirectory "D:\cross-agent"`，保留原绑定。
更新中断时服务保持停止，重新执行同一完整包。不要混用不同版本的服务、主程序与辅助 DLL。
这些 ZIP 是未完成实机验收的开发构建，不是正式发行版；安装成功不等于 TPM 激活成功。

## 本机启动

需要 Go 1.27.4、Node.js 20.19+、PostgreSQL（已在 PostgreSQL 18 上验证）。
数据库与签名密钥必须持久保存；不要将它们提交 Git 或放进分发 ZIP。

```sh
cd apps/management/web
npm ci
npm run build
cd ../server
go build -o cross-management ./cmd/cross-management
umask 077
./cross-management keygen > /private/path/signing-seed
export CROSS_DATABASE_URL='postgres://USER:PASSWORD@127.0.0.1:5432/cross_dev?sslmode=disable'
export CROSS_SIGNING_KEY_FILE='/private/path/signing-seed'
export CROSS_WEB_ROOT='../web/dist'
export CROSS_ORIGIN='http://127.0.0.1:8080'
./cross-management
```

访问 http://127.0.0.1:8080。首次公开注册的账号始终是普通用户。
`keygen` 只在首次部署时执行，不要覆盖已有部署密钥。
HTTP 开发模式仅允许绑定 127.0.0.1:8080。LAN/公网客户端接入需要受信任 HTTPS/WSS 和匹配的 `CROSS_ORIGIN`；不得关闭客户端证书验证。

创建平台管理员：将强密码保存到仅当前用户可读的文件，然后执行：

```sh
export CROSS_ADMIN_USERNAME='platform.admin'
export CROSS_ADMIN_PASSWORD_FILE='/private/path/admin-password'
./cross-management create-admin
```

管理员密码文件用于部署引导，不会被写入数据库明文字段。生产部署应在完成引导后妥善处理该文件。

前端热更新开发时，另起 `npm run dev`，后端 `CROSS_ORIGIN` 改为 `http://127.0.0.1:5173`。
Vite 把 `/api` 转发到 127.0.0.1:8080，保持同源 Cookie 与来源校验。

## TPM/vTPM 信任

`CROSS_TPM_ROOTS_FILE` 指向部署者独立核实的厂商／云平台 EK 根证书 PEM。
没有该配置时账号与设备管理仍可使用，但激活返回 `TPM_TRUST_NOT_CONFIGURED`。
客户端提交的中间证书不得成为信任根。EK 证书必须具有 TCG EK 用途（2.23.133.8.1）。
无证书、证书不可信或算法/证明不兼容时拒绝激活；需要针对真实云平台核验，不能降级为软件密钥。

`cross-tpm-check.exe` 只读检查 TPM 和公开 EK 证书信息，不清除 TPM、不生成身份、不改变 Windows 策略。
`cross-tpm-bridge.exe` 仅允许 LocalSystem 调用，通过标准输入/输出交换单次 JSON：

- `create`：在 Microsoft Platform Crypto Provider 中创建不可导出的机器业务密钥和 AK，返回公开证明及 AK 引用。
- `activate`：使用 AK 解开服务端凭据挑战。
- `sign`：使用指定 cross 业务密钥签署挑战（SHA-256 / RSA PKCS#1 v1.5）。

身份组件已由管理版 crossAgentService 的 SYSTEM 宿主调用；独立桥接程序用于诊断，不是完整被控端。
调用方必须保护 AK 引用、设备世代与配置，限制服务 IPC，并禁止记录激活响应、会话令牌及密码。

## 验证

```sh
cd apps/management/server
export CROSS_TEST_DATABASE_URL='postgres://USER:PASSWORD@127.0.0.1:5432/cross_test?sslmode=disable'
go test -race ./...
go vet ./...
# 可选的 TPM 模拟器证明测试，需要 C 编译器和 OpenSSL 开发头文件/库：
go test -tags tpmsim -run TestSimulatedTPMEnrollmentProof -v ./internal/platform
# 仅交叉编译，不代表 Windows 硬件运行通过：
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/cross-tpm-check
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/cross-tpm-bridge
```

集成测试在指定测试数据库创建独立随机 schema，结束后删除该 schema，不清空原有业务表。
未设置 `CROSS_TEST_DATABASE_URL` 时数据库集成测试会明确跳过；不能把此结果当成集成验收。
模拟器与自签测试 CA 仅存在于 `_test.go` 中，生产程序没有相关开关。

浏览器端到端测试（先启动后端和构建后的前端，使用专用测试数据库）：

```sh
cd apps/management/web
npm ci
npx playwright install chromium
npm run test:e2e
```

可用 `CROSS_E2E_URL` 指定本地测试地址，`CROSS_E2E_CHROME` 指定已安装 Chrome。
该测试会创建带 `e2e_` 前缀的测试用户及设备，不在生产数据库运行。

## 开发包

在源码干净且已提交时，运行 `python3 apps/management/scripts/package_dev.py --go /path/to/go`。
脚本构建 Mac Intel/Linux x64 管理 API、Vue 静态页面和 Windows TPM 组件，收集许可证并校验 ZIP。
该开发包明确标记 `remote_clients_ready=false`，不是主控 ZIP 或被控安装程序。

## 私有信令与部署

主控使用 `/api/auth/login` 的账号令牌申请 `/api/controller/grant`；
通过 `/api/devices/{id}/connect` 申请与该临时公钥绑定的会话许可。
两端在 `/api/signal` 完成平台许可和 Ed25519 持钥挑战后才能交换 SDP/ICE。
详见 ../../docs/managed-platform/protocol.md。

当前信令与 API 同进程、单实例部署；不支持直接横向多实例扩容。
实例内停用/重发立即移除信令路由并通知在线原生端退出；真实媒体断开的实机验收仍待完成。
数据库不可达时不创建新会话，已授权路由不依赖数据库逐帧转发。
未完成实际 TURN 与原生端双机验收前，不宣称任意公网两机均可远控。

直接 HTTPS 可设置 `CROSS_LISTEN=0.0.0.0:8443`、`CROSS_ORIGIN=https://your-host:8443`、
`CROSS_TLS_CERT_FILE`、`CROSS_TLS_KEY_FILE`。证书必须被分发客户端信任并匹配主机名；
不得用跳过验证的方式处理自签名证书。使用 TLS 反向代理时，API 仅绑定回环地址。

## 2026-12-08 云电脑检查

两台 Tencent Cloud CVM 均为 Windows Server 2025 Datacenter x64、4 核/8 GB。
均未提供 TPM/vTPM 或 EK 证书；只读工具实际返回 `TPM_UNAVAILABLE`（退出码 1）。
这两台目前能验证无 TPM 拒绝，不能完成要求 TPM 的正向被控绑定。
只有 C 盘可写，D 为光驱。本轮只把检查工具、身份组件和测试文件放在 C:\cross-test，未安装完整构建工具链。
完整状态见 ../../docs/managed-platform/verification-2026-12-08.md。

## Windows 激活服务组件

`cross-agent-identity.exe` 仅允许 LocalSystem 调用。它接收单次 stdin JSON，输出一次 JSON 结果，
由受保护安装目录中的管理版 SYSTEM 宿主通过有界子进程管道调用；与独立版 crossService 隔离。

- `operation=enroll`：提供 `config`（version=1、platform_origin、platform_key、可选 tls_ca_pem）、token、可选 intermediates。
- `operation=login`：提供当前信令实例的 `peer_key`（Ed25519 公钥，小写 hex）。
- `config` 来自可信安装包，不能在每次登录时从网络重新取一个未经验证的平台公钥。
- 身份引用保存在系统 ProgramData/cross-managed，SYSTEM 所有、不可继承的 SYSTEM-only ACL；拒绝已有不安全目录和重解析点。TPM 私钥仍由 Windows Provider 保存，不写入 JSON。
- 保存引用在最终激活之前完成；相同 enroll 请求可恢复未完成激活：先证明已经完成的绑定，否则使用原有密钥重试。最终响应丢失不会产生新身份。未保存的失败激活清理本组件创建的 TPM 密钥。
- 已完成的身份拒绝再次 enroll；未完成身份只接受同一部署、同一链接、同一世代恢复。跨进程排他文件锁防止两个激活请求覆盖身份；繁忙返回 IDENTITY_BUSY_RETRY。管理员重发后的端侧替换与卸载集成尚未完成，不手工重置 TPM。

普通管理员进程也不能直接要求此组件签名；需要已授权的 Windows 服务身份。
组件的 TLS/协议测试用替身只位于测试文件，生产程序无软件密钥替代选项。

Windows 权限回归使用 `scripts/test_windows_identity.ps1`，在专用测试机的 LocalSystem 任务下运行测试二进制；检查实际 ACL、排他锁、原子替换、不安全 ACL 和重解析点拒绝。测试拒绝覆盖已有绑定身份，不创建 TPM 密钥，任务结束后自动清理。
