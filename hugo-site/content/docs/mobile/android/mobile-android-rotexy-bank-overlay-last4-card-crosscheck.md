---
id: mobile-android-rotexy-bank-overlay-last4-card-crosscheck
title: Rotexy 银行木马 bank.html 钓鱼覆盖页：C2 下发 {text} 话术加自带虚拟键盘，并用拦截短信中的银行卡后四位反向校验输入（“请输入尾号为 1234 的银行卡”）直到一致才上传
type: scenario
domain: mobile
path: mobile/android
technique: rotexy-bank-overlay-last4-card-crosscheck
tags:
- android
- malware
- banker
- rotexy
- phishing
- overlay
- html
- webview
- social-engineering
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:53:53+08:00'
  notes: 已对照原文与图 10/21/24/25/26 核对：bank.html 虚拟键盘、{text} 话术、尾号 1234 校验提示、Идёт проверка реквизитов/Перевод в обработке 屏与 register_ok 字段一致；已把触发条件里对 blocker_banking_autolock 的误挂引用改为原文未给字段名（KB 与草稿同步）；dedup top 候选均 related；无受影响版本。
url: /docs/mobile/android/mobile-android-rotexy-bank-overlay-last4-card-crosscheck/
draft: false
kb_aliases:
- bank.html 钓鱼页
- 银行卡后四位校验
- 尾号 1234 银行卡
- 虚拟键盘钓鱼
- BLOCKER_BANKING_START
- 银行钓鱼覆盖页
---

## 一句话结论

Rotexy 在 `assets/www` 中内置 `bank.html`（2016 年末变种为 `card.html`，部分版本页面文件名随机化）作为银行卡钓鱼覆盖页：收到 `BLOCKER_BANKING_START` 命令后挡住屏幕直到受害者填完全部卡片信息，`{text}` 占位符由 C2 下发的“收到汇款”话术填充，页面自带虚拟键盘并假装保护用户免受键盘记录器窃听；提交后木马会把输入与 C2 命令下发的预期尾号比对——若不一致就提示“Вы указали не верную карту. Укажите карту с последними цифрами: 1234”，而该尾号来自此前被短信模板截获的银行短信中与手机号绑定的银行卡后四位，从而迫使受害者输入攻击者已掌握的那张卡，通过校验后才把完整卡信息上传 C2。

## 原理

- **页面家族**：2016 年末部分变种在 `assets/www` 内置 `card.html` 窃取银行卡详情；2017 年初起 `assets` 里出现 `bank.html`、`update.html`、`extortionist.html` 三类 HTML 覆盖页（个别版本文件名随机字符串）；2018 版 `assets/www` 可见这三类页面，分别对应 `BLOCKER_BANKING_START`（银行钓鱼）、`BLOCKER_EXTORTIONIST_START`（勒索）、`BLOCKER_UPDATE_START`（假更新），`BLOCKER_STOP` 停止显示全部页面。
- **C2 下发参数**：`register_ok`（图 21）读取 `blocker_banking`、`blocker_banking_autolock`、`blocker_extortionist`、`blocker_extortionist_autolock` 并 `setPrivateData`，再由 `Blocker.setBlockerRefresh(context, "blocker_banking", Blocker.B_page, v4)` 刷新页面配置——即页面要显示的文本/话术与自动锁定开关由 C2 控制；`bank.html` 中 `{text}` 标记处会被替换为 C2 收到的文本（通常声称用户收到一笔汇款，需要输入银行卡信息才能把款转入账户）。
- **挡屏 + 虚拟键盘**：页面“模仿合法的银行页面，并挡住设备屏幕，直到用户输入所有信息为止”；木马“甚至拥有自己的虚拟键盘，假装可以保护受害者不受键盘记录器的影响”（图 24 可见卡片图案、表单与自绘键盘）。
- **尾号交叉校验**：木马提交输入后会检查数据，并“根据 C&C 服务器命令中发送的数据来检查银行卡号的最后四位数字”。典型攻击中：短信处理模板先截获一条银行短信，其中含与受害者手机号绑定的银行卡后四位；木马把这些数字发给 C2，C2 再返回命令，让页面弹出带该尾号的校验窗口——若受害者填的是另一张卡，就显示“您输入的卡片不正确，请输入尾号为 1234 的银行卡”（图 26）。用户只能输入正确的那张卡，因为木马会比对输入号码与攻击者先前从短信拿到的卡号后四位是否匹配。
- **校验后上传**：输入全部必要银行卡信息并通过卡号检查后，木马把所有信息上传 C2；图 25 显示提交后依次出现“Идёт проверка реквизитов...”与“Перевод в обработке. Срок зачисления средств до 3 дней”两屏假状态。
- **为什么有效**：覆盖页不依赖银行 App 界面，靠 `SYSTEM_ALERT_WINDOW`/悬浮窗或 Activity 顶层遮挡并禁止返回；自绘键盘绕过系统安全键盘/键盘记录器检测；尾号比对把“受害者可能随便输一张卡”的问题变成“必须输入与本机短信绑定、银行真实下发的卡”，且受害者在“你有一笔汇款待收款”语境下更倾向于配合输入——同时攻击者手里已有该卡号后四位与拦截到的 OTP，可立即完成盗刷。

## 触发条件

- 木马已获悬浮窗/后台弹窗权限且 `assets/www/bank.html` 存在；C2 下发 `BLOCKER_BANKING_START` 与 `blocker_banking` 话术文本（`{text}` 填充内容）。
- 短信模板处于工作状态并拦截到受害者银行短信（含“与手机号绑定的银行卡后四位”），木马把该尾号上传 C2；C2 下发尾号校验命令（原文未给出该命令的具体字段名；图 21 的 `blocker_banking_autolock` 是自动锁定开关，勿与之混同）。
- 受害者正在解锁/操作手机并按要求输入卡片信息（覆盖页挡屏，需人工输入）。
- 分析侧：解包 `assets/www/bank.html`、`update.html`、`extortionist.html`，搜索 `{text}`、`{reg_date}` 占位符与自绘键盘脚本；抓包可见 `register_ok` 响应里 `blocker_banking`/`blocker_banking_autolock` 字段。

## 利用步骤

（按样本行为还原，非攻击复现）

1. 木马注册成功（`register_ok`）后保存 C2 下发的 `blocker_banking` 文本与 `blocker_banking_autolock` 开关，并对 `bank.html` 做 `setBlockerRefresh`。
2. 收到 `BLOCKER_BANKING_START` 时把 `assets/www/bank.html` 载入挡屏视图，`{text}` 换成 C2 话术（“您有一笔汇款，请填写银行卡信息”）。
3. 短信模板截获银行短信，木马把其中的卡号后四位上报 C2；C2 返回校验命令（如期望尾号 `1234`）。
4. 受害者输入卡号/有效期/CVV/持卡人后提交：木马比对卡号后四位与 C2 命令的期望值；不一致则显示“请输入尾号为 1234 的银行卡”并继续挡屏；一致则显示“Идёт проверка реквизитов...”/“Перевод в обработке”假状态。
5. 全部通过后把卡号、有效期、CVV、持卡人信息上传 C2；结合被拦截的银行短信验证码完成盗刷。

## PoC

无 PoC（原文为威胁报告，样本页面源码未公开）。按原文文字重写的最小校验逻辑示意（未执行）：

```js
// 示意：期望尾号 expTail 来自 C2（由被拦截银行短信的卡号后四位喂给 C2 后下发），
// 页面先用自绘虚拟键盘收集输入，提交时本地比对，不一致则提示并要求重输。
function submitCard(card) {
  if (card.number.slice(-4) !== C2.exp_tail) {
    showDialog("Вы указали не верную карту. Укажите карту с последними цифрами: " + C2.exp_tail);
    return; // 继续挡屏，不接受这张卡
  }
  showStatus("Идёт проверка реквизитов...");
  postToC2({number: card.number, exp: card.exp, cvv: card.cvv, holder: card.holder});
  showStatus("Перевод в обработке. Срок зачисления средств до 3 дней");
}
```

## 变体与关联

- 同族其他卡：[[mobile-android-rotexy-c2-sms-patterns-autoreply-delete]]（提供银行卡后四位的短信模板）、[[mobile-android-rotexy-command-map-gcm-c2-sms]]（`BLOCKER_*` 命令与 `blocker_banking_autolock` 字段）。
- 其他 Android 钓鱼卡：[[mobile-android-spyware-inapp-fake-facebook-google-login-phishing]]（应用内仿冒登录页，先存凭据再弹 Failed 掩盖）、[[mobile-android-webview-sp-billing-response-hijack-old-new]]（WebView 响应劫持另一路）、[[mobile-android-anubis-banker-command-map]]（`/fafa.php` 的卡片抓取分支）。
- 变体：`card.html`（2016 年末）→ `bank.html`（2017 起）；页面文件名随机字符串；`update.html`/`extortionist.html` 同族挡屏页；C2 话术 `{text}` 与 `{reg_date}` 占位符可任意定制；尾号校验可换成“输入完整卡号”或“输入短信验证码”。
- 边界：Android 高版本悬浮窗/后台弹窗权限受限；自绘键盘无法阻止系统截屏或无障碍读取；受害者料如填错卡则停在提示循环；无短信模板或未截到银行短信时拿不到期望尾号，校验退化为普通表单。

## 检测与防御

- 检测：APK `assets` 中出现 `bank.html`/`update.html`/`extortionist.html`（或随机名 HTML）且含 `{text}` 占位符、自绘 `input` + 虚拟键盘脚本、俄语/他语“请输入尾号为…的银行卡”提示串；代码含 `BLOCKER_BANKING_START`/`BLOCKER_EXTORTIONIST_START`/`BLOCKER_UPDATE_START`/`BLOCKER_STOP` 与 `blocker_banking` 偏好键。
- 检测：用户侧看到与操作不符的全屏“银行/更新/勒索”页面、页面有自制键盘并要求输入卡号、有效期、CVV、持卡人信息——立即怀疑覆盖层钓鱼；系统设置中检查“显示在其他应用上层”权限与设备管理员列表。
- 防御：不授予来源不明应用悬浮窗/无障碍权限；银行 App 开启 FLAG_SECURE、焦点变化检测与无障碍检测；勿在手机弹窗内输入完整银行卡信息，银行转账只走官方 App。
- 响应：截屏留存覆盖页，卸载木马；立即联系发卡行挂失/冻结卡、修改网银密码；核对短信是否被转发/删除（看短信 App 与运营商详单）。
