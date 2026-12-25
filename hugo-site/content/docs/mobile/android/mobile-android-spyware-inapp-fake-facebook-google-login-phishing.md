---
id: mobile-android-spyware-inapp-fake-facebook-google-login-phishing
title: Android 间谍软件应用内伪造 Facebook/Google 登录页：输入凭据先存 login/password 字段，再弹 Failed 提示掩盖
type: scenario
domain: mobile
path: mobile/android
technique: android-spyware-inapp-fake-social-login-phishing-failed-toast
tags:
- mobile
- android
- malware
- spyware
- phishing
- fake-login
- credential-theft
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:56:55+08:00'
  notes: 已对照原文 14 张图核对：图10 onClick 反编译（c.b(v0) 邮箱格式校验 + v1.length()>5、v1.length()<6 弹 Password Incorrect!、存 login/password、new e(...).execute、Connecting... Please wait! 与 Failed!）、图12 蓝底假 Facebook 登录页（test@test.com + Failed! toast）、图03 注册表 login/password 字段、图14 IOC 表均一致；已修正 PoC 伪代码中条件为 password.length()>5（原误写 email.length()>5，v1 为密码输入框）。dedup 复查仅 related，无重复。domain==path 首段（mobile）；无受影响版本；无 CVE；未执行 PoC。
url: /docs/mobile/android/mobile-android-spyware-inapp-fake-facebook-google-login-phishing/
draft: false
kb_aliases:
- 应用内伪造登录页钓鱼
- 仿 Facebook 登录界面钓鱼
- 仿 Google 登录页盗凭据
- Failed 提示掩盖
- MobSTSPY 钓鱼
---

## 一句话结论

Android 间谍软件在应用内直接绘制仿 Facebook / Google 的登录界面：用户提交的邮箱和密码先写入本地（SharedPreferences 的 `login`/`password` 字段）并异步回传 C&C，界面却弹出 "Connecting... Please wait!" 再 "Failed!" 的失败提示，让受害者以为登录没成功、不会怀疑凭据已被盗。

## 原理

- **伪造 UI**：恶意应用内置与 Facebook / Google 登录页一致的界面（官方 logo、输入框、LOG IN 按钮、Create New Facebook Account / Forgot Password 文案——原文截图为蓝底 Facebook 登录页，测试输入 `test@test.com` 与密码，点 LOG IN 后弹 `Failed!` toast）。
- **输入处理（反编译 onClick）**：先做本地“格式校验”仿真 UX——邮箱/手机格式不对 toast `Email or Phone Incorrect!`，密码长度 <6 toast `Password Incorrect!`；校验通过后把 `login` 与 `password` 存入 SharedPreferences（`c.a(context, "login", v0); c.a(context, "password", v1);`），并启动异步任务（`new e(this.a).execute(...)`）回传。
- **遮掩**：先 toast `Connecting... Please wait!`，上传（失败）后 toast `Failed!`——把“登录失败”的假象留给用户，实际凭据已落盘并上报；字段名 `login`/`password` 与设备信息上报表中的 login/password 字段一致，随设备注册信息一起回 C&C。
- **为什么可信**：钓鱼界面在恶意应用进程内自绘（或 WebView 载入攻击者 HTML），没有浏览器 URL 栏与证书告警，视觉上与应用内正常登录弹窗无异；受害者往往在游戏/手电筒等伪装应用里输入社交账号。
- **危害**：社交账号（Facebook/Google）凭据泄露可被用于撞库、账号接管；原文报告该家族同时窃取短信/联系人/通话记录/剪贴板等。

## 触发条件

- 用户安装了带伪造登录界面的恶意应用（如伪装成游戏/手电筒的间谍软件，2018 年在 Google Play 上架）。
- 应用自绘仿制品牌登录 UI（伪造 logo/文案），无需真实 OAuth/WebView 登录。
- 用户在该界面输入了社交账号凭据并提交。

## 利用步骤

（攻击构造 + 分析要点）

1. 攻击方：在恶意应用里用原生布局或 WebView 仿制 Facebook / Google 登录页（官方 logo、字体、配色、按钮文案）；onClick 读取 EditText 的账号/密码 → 存 SharedPreferences（key `login`/`password`）→ 异步上传 C&C → 弹 `Connecting... Please wait!`，随后 `Failed!`。
2. 分析：jadx 搜字符串 `Email or Phone Incorrect!`、`Password Incorrect!`、`Connecting... Please wait!`、`Failed!` 与 SharedPreferences key `login`/`password`，定位钓鱼 Activity 与回传逻辑；对照设备信息上报字段表里的 login/password。

## PoC

原文钓鱼 onClick 关键逻辑（反编译伪代码，据截图整理）：

```java
// onClick(View v)
String email = this.a.b.getText().toString();      // 邮箱/手机输入框
String password = this.a.c.getText().toString();   // 密码输入框
if (email == null || password == null) return;
if (email 格式不合法 && password.length() > 5) { toast("Email or Phone Incorrect!"); return; }
if (password.length() < 6) { toast("Password Incorrect!"); return; }
c.a(context, "login", email);        // 存 SharedPreferences
c.a(context, "password", password);
new e(this.a).execute(new Void[0]);  // 异步回传
toast("Connecting... Please wait!");
// 上传失败后
toast("Failed!");
```

（无完整可运行 PoC；原文仅给反编译截图与 Fake Facebook 登录页截屏。）

## 变体与关联

- 关联：[[mobile-android-spyware-remote-xml-config-file-exfil]]（同家族远程 XML 配置驱动窃密）、[[mobile-android-spyware-fcm-topic-c2-command-channel]]（同家族 FCM 指令通道）、[[mobile-android-spynote-fake-police-accessibility-credential-theft]]（仿冒公安装部的凭据窃取 RAT）、[[mobile-android-spymax-telegram-phishing-accessibility-keylogger-gzip-c2]]（仿冒 Telegram 投递的 RAT）。
- 变体：用 WebView 载入远程钓鱼页；用 SYSTEM_ALERT_WINDOW 覆盖层盖在真实应用登录页上；用无障碍服务读取输入。
- 检测信号：非官方包名的应用内出现 Facebook/Google 登录 UI；上述 toast 文案字符串与 `login`/`password` SharedPreferences key 可作为静态指纹。

## 检测与防御

- 检测：静态搜仿冒品牌登录 UI 的文案字符串与 SharedPreferences key（`login`/`password`）；应用商店审核检测应用内仿冒品牌登录界面；Play Protect 对伪装应用告警。
- 防御：用户只在官方 App 内登录社交账号；开启 2FA；不安装来路不明的游戏/工具类应用。
- 响应：凭据泄露后强制改密、吊销会话；下架样本并通知品牌方。
