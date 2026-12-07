import { test, expect } from "@playwright/test";
import { randomBytes } from "node:crypto";
test("registration, own-device management, admin-only rebind and account isolation", async ({
  page,
}) => {
  const username = "e2e_" + randomBytes(6).toString("hex"),
    password = randomBytes(18).toString("hex");
  await page.goto("/");
  await page.getByRole("button", { name: "还没有账号？立即注册" }).click();
  await page.getByLabel("用户名", { exact: true }).fill(username);
  await page.getByLabel("密码", { exact: true }).fill(password);
  await page.getByRole("button", { name: "注册账号", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("注册成功，请登录。");
  await page.getByLabel("密码", { exact: true }).fill(password);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "设备管理", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "＋ 添加设备", exact: true }).click();
  await page.getByLabel("设备名称").fill("云电脑验收设备");
  await page.getByRole("button", { name: "创建专属链接" }).click();
  const link = page.getByRole("dialog").getByLabel("下载链接");
  await expect(link).toHaveValue(/\/api\/downloads\/agent\/[A-Za-z0-9_-]{43}$/);
  await page.getByRole("button", { name: "已保存，关闭" }).click();
  await expect(
    page.getByRole("cell", { name: /云电脑验收设备/ }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "重新发放", exact: true }),
  ).toHaveCount(0);
  const forbidden = await page.evaluate(async () => {
    const devices = await fetch("/api/devices").then((r) => r.json());
    return fetch("/api/devices/" + devices[0].id + "/reissue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }).then((r) => r.status);
  });
  expect(forbidden).toBe(403);
  await page.getByRole("button", { name: "申请换机", exact: true }).click();
  await page.getByLabel("申请原因").fill("测试重装后的管理员审批流程");
  await page.getByRole("button", { name: "提交申请" }).click();
  await expect(page.getByRole("status")).toContainText("等待平台管理员处理");
  await page.getByRole("button", { name: /换机申请/ }).click();
  await expect(page.getByText("待审核", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: /设备管理/ }).click();
  await page.screenshot({
    path: process.env.CROSS_E2E_SCREENSHOT ?? "test-results/devices.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("heading", { name: "设备管理", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.getByRole("button", { name: "退出登录" }).click();
  await page.getByRole("button", { name: "还没有账号？立即注册" }).click();
  await page.getByLabel("用户名", { exact: true }).fill(username + "_b");
  await page.getByLabel("密码", { exact: true }).fill(password);
  await page.getByRole("button", { name: "注册账号", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("注册成功，请登录。");
  await page.getByLabel("密码", { exact: true }).fill(password);
  await page.getByRole("button", { name: "登录", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "添加你的第一台设备" }),
  ).toBeVisible();
  await expect(page.getByText("云电脑验收设备", { exact: true })).toHaveCount(
    0,
  );
  await page.getByRole("button", { name: "客户端下载", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "等待 Windows 构建验收" }),
  ).toHaveCount(2);
  await page.getByRole("button", { name: "退出登录" }).click();
});
