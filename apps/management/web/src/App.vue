<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { api } from "./api";
type User = { id: string; username: string; role: "user" | "admin" };
type Device = {
  id: string;
  owner_id: string;
  name: string;
  status: "pending" | "active" | "disabled";
  generation: number;
  last_seen: string | null;
  online: boolean;
};
type Rebind = {
  id: string;
  device_id: string;
  name: string;
  reason: string;
  status: string;
  created_at: string;
};
type Audit = {
  id: number;
  device_id: string;
  actor_id: string;
  action: string;
  created_at: string;
};
const user = ref<User | null>(null),
  devices = ref<Device[]>([]),
  requests = ref<Rebind[]>([]),
  audits = ref<Audit[]>([]);
const page = ref("devices"),
  register = ref(false),
  username = ref(""),
  password = ref(""),
  error = ref(""),
  notice = ref(""),
  busy = ref(false),
  loading = ref(true);
const newName = ref(""),
  nativePackagesAvailable = ref(false),
  showAdd = ref(false),
  downloadLink = ref(""),
  requestDevice = ref<Device | null>(null),
  reason = ref("");
const confirmAction = ref<{
  title: string;
  text: string;
  run: () => Promise<void>;
} | null>(null);
const active = computed(
  () => devices.value.filter((d) => d.status === "active").length,
);
const pending = computed(
  () => requests.value.filter((r) => r.status === "pending").length,
);
const statusNames: Record<string, string> = {
  pending: "待激活",
  active: "已绑定",
  disabled: "已停用",
};
const requestNames: Record<string, string> = {
  pending: "待审核",
  approved: "已重新发放",
  rejected: "已拒绝",
};
const actionNames: Record<string, string> = {
  "session.permit-issued": "申请远控许可",
  "session.authorized": "授权远控会话",
  "device.created": "添加设备",
  "device.disabled": "停用设备",
  "device.reissued": "重新发放链接",
  "device.activated": "激活绑定",
  "device.rebind_requested": "申请换机",
  "device.rebind_rejected": "拒绝换机申请",
};
const date = (value: string | null) =>
  value ? new Date(value).toLocaleString("zh-CN") : "—";
async function refresh() {
  const [d, r, a, health] = await Promise.all([
    api<Device[]>("/devices"),
    api<Rebind[]>("/rebind-requests"),
    api<Audit[]>("/audit"),
    api<{ native_packages_available: boolean }>("/health"),
  ]);
  devices.value = d;
  requests.value = r;
  audits.value = a;
  nativePackagesAvailable.value = health.native_packages_available === true;
}
async function perform(fn: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    await fn();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "操作失败。";
  } finally {
    busy.value = false;
  }
}
async function authenticate() {
  await perform(async () => {
    if (register.value) {
      await api("/auth/register", {
        username: username.value,
        password: password.value,
      });
      register.value = false;
      notice.value = "注册成功，请登录。";
      password.value = "";
      return;
    }
    const result = await api<{ user: User }>("/auth/login", {
      username: username.value,
      password: password.value,
    });
    user.value = result.user;
    password.value = "";
    await refresh();
  });
}
async function logout() {
  await perform(async () => {
    await api("/auth/logout", {});
    user.value = null;
    devices.value = [];
    requests.value = [];
    audits.value = [];
    downloadLink.value = "";
    requestDevice.value = null;
    confirmAction.value = null;
    page.value = "devices";
  });
}
async function add() {
  await perform(async () => {
    const result = await api<{ download_url: string }>("/devices", {
      name: newName.value,
    });
    downloadLink.value = result.download_url;
    showAdd.value = false;
    newName.value = "";
    await refresh();
  });
}
async function reissue(id: string) {
  const result = await api<{ download_url: string }>(
    "/devices/" + id + "/reissue",
    {},
  );
  downloadLink.value = result.download_url;
  await refresh();
}
function askDisable(d: Device) {
  confirmAction.value = {
    title: "停用 " + d.name + "？",
    text: "旧激活凭据将失效。恢复使用需要平台管理员重新发放链接。",
    run: async () => {
      await api("/devices/" + d.id + "/disable", {});
      await refresh();
    },
  };
}
function askReissue(id: string, name: string) {
  confirmAction.value = {
    title: "重新发放 " + name + "？",
    text: "旧绑定和旧链接将失效。新链接只显示一次，请复制并交给设备所属用户。",
    run: () => reissue(id),
  };
}
async function confirm() {
  const action = confirmAction.value;
  if (!action) return;
  await perform(async () => {
    await action.run();
    confirmAction.value = null;
  });
}
async function sendRequest() {
  if (!requestDevice.value) return;
  const id = requestDevice.value.id;
  await perform(async () => {
    await api("/devices/" + id + "/rebind-request", { reason: reason.value });
    requestDevice.value = null;
    reason.value = "";
    notice.value = "申请已提交，等待平台管理员处理。";
    await refresh();
  });
}
onMounted(async () => {
  try {
    user.value = await api<User>("/me");
    await refresh();
  } catch (e) {
    if (user.value)
      error.value = e instanceof Error ? e.message : "无法读取数据";
  } finally {
    loading.value = false;
  }
});
</script>
<template>
  <div v-if="loading" class="loading">正在连接 cross…</div>
  <div v-else-if="!user" class="auth-shell">
    <section class="auth-intro">
      <div class="brand">cross<span>管理平台</span></div>
      <h1>你的设备，<br />有序连接。</h1>
      <p>集中管理远程设备、分发与授权。每一台被控设备，都有明确的归属。</p>
      <div class="intro-foot">Windows 设备管理 · 开发预览</div>
    </section>
    <main class="auth-panel">
      <form @submit.prevent="authenticate">
        <span class="eyebrow">WELCOME TO CROSS</span>
        <h2>{{ register ? "创建账号" : "登录管理平台" }}</h2>
        <p class="muted">
          {{
            register
              ? "注册后即可添加和管理自己的设备。"
              : "使用同一账号管理设备与登录主控端。"
          }}
        </p>
        <label
          >用户名<input
            v-model="username"
            autocomplete="username"
            required
            minlength="3"
            maxlength="40"
            placeholder="例如 team.alex"
        /></label>
        <label
          >密码<input
            v-model="password"
            type="password"
            :autocomplete="register ? 'new-password' : 'current-password'"
            required
            :minlength="register ? 12 : 1"
            maxlength="72"
            :placeholder="register ? '至少 12 位字符' : '输入密码'"
        /></label>
        <p v-if="error" role="alert" class="error">{{ error }}</p>
        <p v-if="notice" role="status" class="notice">{{ notice }}</p>
        <button class="primary" :disabled="busy">
          {{ busy ? "处理中…" : register ? "注册账号" : "登录" }}</button
        ><button
          type="button"
          class="text-button"
          :disabled="busy"
          @click="
            register = !register;
            error = '';
            notice = '';
          "
        >
          {{ register ? "已有账号？返回登录" : "还没有账号？立即注册" }}
        </button>
      </form>
    </main>
  </div>
  <div v-else class="layout">
    <aside>
      <div class="brand">cross<span>管理平台</span></div>
      <nav>
        <button
          :class="{ selected: page === 'devices' }"
          @click="page = 'devices'"
        >
          设备管理 <span>{{ devices.length }}</span></button
        ><button
          :class="{ selected: page === 'requests' }"
          @click="page = 'requests'"
        >
          换机申请 <span>{{ pending }}</span></button
        ><button
          :class="{ selected: page === 'audit' }"
          @click="page = 'audit'"
        >
          操作记录</button
        ><button
          :class="{ selected: page === 'downloads' }"
          @click="page = 'downloads'"
        >
          客户端下载
        </button>
      </nav>
      <div class="account">
        <strong>{{ user.username }}</strong
        ><small>{{ user.role === "admin" ? "平台管理员" : "个人账号" }}</small
        ><button class="text-button" :disabled="busy" @click="logout">
          退出登录
        </button>
      </div>
    </aside>
    <main class="workspace">
      <header>
        <span>{{
          user.role === "admin" ? "全部设备空间" : "我的设备空间"
        }}</span
        ><span class="preview">开发预览</span>
      </header>
      <div v-if="error" class="error" role="alert">{{ error }}</div>
      <div v-if="notice" class="notice" role="status">{{ notice }}</div>
      <section v-if="page === 'devices'">
        <div class="page-heading">
          <div>
            <span class="eyebrow">WORKSPACE / DEVICES</span>
            <h1>设备管理</h1>
            <p class="muted">添加设备，为每台被控电脑创建专属分发链接。</p>
          </div>
          <button class="primary" :disabled="busy" @click="showAdd = true">
            ＋ 添加设备
          </button>
        </div>
        <div class="stats">
          <article>
            <small>全部设备</small><strong>{{ devices.length }}</strong>
          </article>
          <article>
            <small>已完成绑定</small><strong>{{ active }}</strong>
          </article>
          <article>
            <small>待处理申请</small><strong>{{ pending }}</strong>
          </article>
        </div>
        <div class="card">
          <div class="card-title">
            <h2>设备列表</h2>
            <button :disabled="busy" @click="perform(refresh)">刷新</button>
          </div>
          <div v-if="!devices.length" class="empty">
            <div class="empty-icon">▣</div>
            <h3>添加你的第一台设备</h3>
            <p>创建专属链接，在目标电脑完成安装和 TPM 激活。</p>
            <button :disabled="busy" @click="showAdd = true">添加设备</button>
          </div>
          <div v-else class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>设备</th>
                  <th>绑定状态</th>
                  <th>连接状态</th>
                  <th>最近身份验证</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="d in devices" :key="d.id">
                  <td>
                    <strong>{{ d.name }}</strong
                    ><small class="mono"
                      >{{ d.id.slice(0, 12) }}… · 第
                      {{ d.generation }} 次授权</small
                    >
                  </td>
                  <td>
                    <span :class="['badge', d.status]">{{
                      statusNames[d.status]
                    }}</span>
                  </td>
                  <td>
                    <span
                      v-if="d.status === 'active'"
                      :class="['badge', d.online ? 'active' : 'offline']"
                      >{{ d.online ? "在线" : "离线" }}</span
                    >
                    <span v-else class="muted">—</span>
                  </td>
                  <td>{{ date(d.last_seen) }}</td>
                  <td class="actions">
                    <button
                      v-if="user.role === 'admin'"
                      :disabled="busy"
                      @click="askReissue(d.id, d.name)"
                    >
                      重新发放</button
                    ><button v-else :disabled="busy" @click="requestDevice = d">
                      申请换机</button
                    ><button
                      :disabled="busy || d.status === 'disabled'"
                      class="danger"
                      @click="askDisable(d)"
                    >
                      停用
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
      <section v-else-if="page === 'requests'">
        <div class="page-heading">
          <div>
            <span class="eyebrow">WORKSPACE / REQUESTS</span>
            <h1>换机申请</h1>
            <p class="muted">
              重装系统、清除 TPM 或更换电脑后，由平台管理员重新发放链接。
            </p>
          </div>
        </div>
        <div class="card">
          <div v-if="!requests.length" class="empty">暂无换机申请。</div>
          <article v-for="q in requests" :key="q.id" class="request">
            <div>
              <h3>
                {{ q.name }}
                <span class="badge">{{ requestNames[q.status] }}</span>
              </h3>
              <p>{{ q.reason }}</p>
              <small>{{ date(q.created_at) }}</small>
            </div>
            <div
              v-if="user.role === 'admin' && q.status === 'pending'"
              class="actions"
            >
              <button :disabled="busy" @click="askReissue(q.device_id, q.name)">
                批准并重新发放</button
              ><button
                :disabled="busy"
                @click="
                  perform(async () => {
                    await api('/rebind-requests/' + q.id + '/reject', {});
                    await refresh();
                  })
                "
              >
                拒绝
              </button>
            </div>
          </article>
        </div>
      </section>
      <section v-else-if="page === 'audit'">
        <div class="page-heading">
          <div>
            <span class="eyebrow">WORKSPACE / ACTIVITY</span>
            <h1>操作记录</h1>
            <p class="muted">最近 100 条设备与授权操作。</p>
          </div>
        </div>
        <div class="card table-wrap">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>操作</th>
                <th>设备标识</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="a in audits" :key="a.id">
                <td>{{ date(a.created_at) }}</td>
                <td>{{ actionNames[a.action] ?? a.action }}</td>
                <td class="mono">{{ a.device_id.slice(0, 12) }}…</td>
              </tr>
              <tr v-if="!audits.length">
                <td colspan="3" class="empty">暂无操作记录。</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
      <section v-else>
        <div class="page-heading">
          <div>
            <span class="eyebrow">WORKSPACE / DOWNLOADS</span>
            <h1>客户端下载</h1>
            <p class="muted">主控自由分发，被控按设备授权。</p>
          </div>
        </div>
        <div class="download-grid">
          <article class="card download">
            <span class="eyebrow">CONTROLLER</span>
            <h2>cross 主控端</h2>
            <p>Windows x64 · 便携 ZIP</p>
            <p class="muted">
              登录后访问自己的设备。不提供被控入口，可在多台电脑使用。
            </p>
            <a v-if="nativePackagesAvailable" href="/api/downloads/controller"
              >下载开发版 ZIP</a
            >
            <button v-else disabled>等待 Windows 构建验收</button>
          </article>
          <article class="card download">
            <span class="eyebrow">AGENT</span>
            <h2>cross 被控端</h2>
            <p>Windows x64 · 专属 ZIP（含安装与卸载程序）</p>
            <p class="muted">
              需可信 TPM／vTPM。安装授权后支持无人值守，不可发起远程连接。
            </p>
            <button v-if="nativePackagesAvailable" @click="showAdd = true">
              添加设备并生成专属链接
            </button>
            <button v-else disabled>等待 Windows 构建验收</button>
          </article>
        </div>
        <p class="muted">
          当前提供开发预览。下载可用不表示验收完成；真实 TPM／vTPM
          绑定、双机远控与 UAC 仍需验证，尚不可用于正式部署。
        </p>
      </section>
    </main>
  </div>
  <div v-if="showAdd" class="overlay">
    <form
      class="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="add-title"
      @submit.prevent="add"
    >
      <h2 id="add-title">添加被控设备</h2>
      <p class="muted">设备名称用于辨认电脑；首次激活后才会绑定实际设备。</p>
      <label
        >设备名称<input
          v-model="newName"
          required
          maxlength="120"
          placeholder="例如 办公室电脑"
      /></label>
      <div class="actions">
        <button type="button" :disabled="busy" @click="showAdd = false">
          取消</button
        ><button class="primary" :disabled="busy">创建专属链接</button>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </form>
  </div>
  <div v-if="downloadLink" class="overlay">
    <section
      class="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="link-title"
    >
      <h2 id="link-title">专属链接已生成</h2>
      <p>链接仅在此显示一次，请妥善保存。首次激活成功的电脑将绑定该设备。</p>
      <p v-if="!nativePackagesAvailable" class="notice">
        Windows 安装包尚未就绪，当前链接暂不能下载。
      </p>
      <p v-else class="notice">
        此链接提供开发版安装包。激活前可重复下载，首次成功激活后链接失效；请仅交给指定设备的使用者。
      </p>
      <label
        >下载链接<input
          :value="downloadLink"
          readonly
          @focus="($event.target as HTMLInputElement).select()"
      /></label>
      <p class="muted">链接遗失、换机或重装需由平台管理员重新发放。</p>
      <button class="primary" @click="downloadLink = ''">已保存，关闭</button>
    </section>
  </div>
  <div v-if="requestDevice" class="overlay">
    <form
      class="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="request-title"
      @submit.prevent="sendRequest"
    >
      <h2 id="request-title">申请换机 · {{ requestDevice.name }}</h2>
      <label
        >申请原因<textarea
          v-model="reason"
          required
          maxlength="1000"
          placeholder="请说明更换电脑、重装或其他原因"
        ></textarea>
      </label>
      <div class="actions">
        <button type="button" :disabled="busy" @click="requestDevice = null">
          取消</button
        ><button class="primary" :disabled="busy">提交申请</button>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </form>
  </div>
  <div v-if="confirmAction" class="overlay">
    <section
      class="dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-title"
    >
      <h2 id="confirm-title">{{ confirmAction.title }}</h2>
      <p>{{ confirmAction.text }}</p>
      <div class="actions">
        <button :disabled="busy" @click="confirmAction = null">取消</button
        ><button class="primary" :disabled="busy" @click="confirm">
          确认操作
        </button>
      </div>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </section>
  </div>
</template>
