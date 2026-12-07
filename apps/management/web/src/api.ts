const messages: Record<string, string> = {
  UNAUTHORIZED: "登录已失效或账号密码不正确。",
  USERNAME_UNAVAILABLE: "该用户名已被使用。",
  INVALID_USERNAME_OR_PASSWORD_LENGTH:
    "用户名为 3–40 位字母、数字、点、下划线或短横线；密码为 12–72 字节。",
  ADMIN_REQUIRED: "此操作仅限平台管理员。",
  NOT_FOUND: "记录不存在或无权访问。",
  RATE_LIMITED: "请求过于频繁，请稍后重试。",
  REQUEST_ALREADY_PENDING: "已有待处理的换机申请。",
  CONTROLLER_BUILD_PENDING: "Windows 主控分发包尚未完成验收。",
  AGENT_BUILD_PENDING: "Windows 被控安装包尚未完成验收。",
  TPM_TRUST_NOT_CONFIGURED: "平台尚未配置可信 TPM／vTPM 证明根证书。",
  NATIVE_INTEGRATION_PENDING: "Windows 远控集成尚未完成。",
};
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const response = await fetch("/api" + path, {
    method: body === undefined ? "GET" : "POST",
    credentials: "same-origin",
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok)
    throw new Error(messages[result.error] ?? "操作失败，请稍后重试。");
  return result as T;
}
