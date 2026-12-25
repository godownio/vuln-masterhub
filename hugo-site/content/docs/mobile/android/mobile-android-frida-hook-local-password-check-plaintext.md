---
id: mobile-android-frida-hook-local-password-check-plaintext
title: Frida hook 本地密码校验方法：提取用户输入的明文口令
type: scenario
domain: mobile
path: mobile/android
technique: frida-hook-local-password-check-recover
tags:
- android
- frida
- hook
- credential-leak
- password
- mobile
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1050
  verified_at: '2026-12-10T18:51:21+08:00'
  notes: 已对照原文全文与图02-03核对：PwdCheck本地密码校验方法hook后明文口令回显与原文一致；PoC为按图02重建已注明类名打码；dedup仅related非同链；未复跑
url: /docs/mobile/android/mobile-android-frida-hook-local-password-check-plaintext/
draft: false
kb_aliases:
- PwdCheck
- checkPassword hook
- 密码强度本地校验
- hook 取明文密码
- 登录口令截获
---

## 一句话结论

应用把密码强度校验放在客户端本地方法（如 `PwdCheck.checkPassword(String)`）里完成，用户输入的明文口令会作为参数进入该校验函数；对测试设备上的 APP 用 Frida hook 该方法并打印入参，即可直接得到用户输入的明文密码——具备注入/监听能力的本地恶意软件同样可借此截获凭据。

## 原理

- 登录或设置密码页面在提交前常调用本地校验函数判断长度、字符类型等，明文口令因此出现在客户端方法的参数与局部变量中。
- Frida 注入进程后可用 `Java.use` 包装该类，覆写目标方法的 `implementation`，在回调中 `console.log` 入参后再调用原方法保持业务正常；原文 hook 校验类方法后密码被直接打印出来。
- 为什么危险：客户端进程内的明文口令对具备 hook/调试能力的本地攻击者（root、注入框架、重打包调试包）可见；若设备上存在能注入或被授予高权限的恶意应用，用户输入的口令可被实时截获。
- 要如实说明其边界：任何登录客户端在提交前都必然在进程内持有明文口令，这是设备侧威胁模型，不是服务端漏洞；厂商以“未直接危害服务器”拒收本问题，其实际价值在于授权渗透中从测试设备恢复/验证用户口令，或评估本地凭据泄露面。

## 触发条件

- 应用在本地对密码做校验（强度、格式、一致性）且逻辑在 Java/Kotlin 层可定位。
- 测试者能在设备上运行 Frida/objection（root、可调试包或注入环境），或恶意应用具备等价注入能力。
- 目标方法未被强混淆到不可定位，或有可用的调用链/字符串锚点辅助定位。

## 利用步骤

1. 逆向定位校验类与方法：搜索“密码”“checkPassword”“长度”“字符”等字符串与界面逻辑，确认登录/改密流程调用的本地校验函数。
2. 启动 frida-server 并 attach/spawn 目标应用，加载 hook 脚本。
3. 在页面上输入口令触发校验，观察控制台输出的明文口令。
4. 若方法重载/混淆，先枚举类方法签名（`Java.use(cls).class.getDeclaredMethods()`）再精确 hook。
5. 记录泄露路径与关联的提交接口，评估凭据在其他系统复用带来的影响。

## PoC

```javascript
Java.perform(function () {
  var PwdCheck = Java.use("com.example.app.security.PwdCheck");
  PwdCheck.checkPassword.overload("java.lang.String").implementation = function (pwd) {
    console.log("[password] " + pwd);       // 用户输入的明文口令
    return this.checkPassword(pwd);          // 保持原校验逻辑
  };
});
```

说明：原文对登录界面的密码强度校验类方法做 hook 后直接得到明文密码；类名与包名原文已打码，本库未复跑。

## 变体与关联

- 变体：hook `EditText.getText()`、登录按钮 `onClick`、网络层组包方法，同样能在提交前截获口令明文；输入法/无障碍类恶意软件则无需注入即可记录按键。
- 关联：[[mobile-android-logcat-request-plaintext-credential-leak]]（日志旁路泄露同一批凭据）、[[mobile-android-allowbackup-adb-backup-restore-account-takeover]]（本地凭据/备份面）、[[mobile-android-frida-hook-isrooted-issimulator-bypass]]（同类注入环境准备）。
- 边界：无 root/注入能力时不可行；服务端口令校验、安全键盘与加固/反调试可提高成本，但只要明文在进程内出现，具备注入能力的攻击者仍可在其暴露点截获。

## 检测与防御

- 检测：客户端存在本地口令校验函数且入参为明文；设备上出现 Frida/root/注入特征（客户端检测可被绕过）。
- 防御：口令强度与正确性以服务端校验为准，客户端仅做 UX 提示；关键校验逻辑加固/下沉 native 并做反调试、反注入检测；面向用户提示不在不可信设备上登录敏感应用。
