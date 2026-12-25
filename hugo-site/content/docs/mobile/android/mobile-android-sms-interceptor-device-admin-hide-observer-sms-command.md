---
id: mobile-android-sms-interceptor-device-admin-hide-observer-sms-command
title: 冒充中国移动的 Android 短信拦截木马：设备管理器抗卸载 + 隐藏图标 + SMS_RECEIVED abort 转发 + ContentObserver 删短信 + AES 加密控制号码
type: scenario
domain: mobile
path: mobile/android
technique: android-sms-interceptor-device-admin-hide-observer
tags:
- android
- malware
- apk
- sms-intercept
- device-admin
- broadcast-receiver
- content-observer
- aes
- 10086
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V892
  verified_at: '2026-11-17T06:33:05+08:00'
  notes: 已对照原文全文与16张图片核对：图01 仿『中国移动掌上客户端』图标、图02 设备管理器激活页、图03『验证成功 112元』诱导页、图04 桌面图标消失、图05 应用信息页卸载/强行停止置灰；图07 权限表 READ_PHONE_STATE/RECEIVE_BOOT_COMPLETED/RECEIVE_SMS/WRITE_EXTERNAL_STORAGE/READ_SMS/SEND_SMS/WRITE_SMS/BIND_DEVICE_ADMIN；图08/正文 Manifest 包名 iuxkikw.zkjaksj.jhyvu、kc/kd 接收器、priority=2147483647、kse 服务均一致；图09 kc extends DeviceAdminReceiver onEnabled/onDisabled 调 kapi.s(ksj.cvh,'已激活'/'取消激活')；图10 MainActivity 的 !Build.MODEL.contains('Nexus') 门控、startService(kse)、kapi.s 上报型号/系统版本、setComponentEnabledSetting(getComponentName(),2,1) 隐藏图标、ADD_DEVICE_ADMIN；图11 ksj 硬编码 AES key AE920882F4F5818501AB6256F91691D5、密文 37349EC2...、URL http://wap.dzf10086.com/kk/ch.php；图12 kapi.decrypt Cipher AES；图13 kapi.s getDeviceId/getLine1Number、伪装中文分隔拼 IMEI+号码+MODEL+内容、x.length()>70 divideMessage 分片；图14 ka HttpPost ch.php 参数 x（UrlEncodedFormEntity utf-8）；图15 ke ContentObserver content://sms/inbox 查询 _id/address/body 后 delete；图16 kd abortBroadcast、createFromPdu/getMessageBody/getOriginatingAddress、cmd='号码'+sx+'内容'+sb、发件人含控制号码回传、@@
    指令格式提示（else 分支截断，卡片已注明未臆测）。均与卡片一致。无版本区间，未设 affected_versions 正确。dedup：银行仿冒短信转发卡为 C2 动态号码+JSON 的不同机制，其余为不同家族，非重复。未验证点：未运行样本复测 AES 解密与指令分支。
url: /docs/mobile/android/mobile-android-sms-interceptor-device-admin-hide-observer-sms-command/
draft: false
kb_aliases:
- 短信拦截马分析
- 冒充中国移动掌上客户端
- DeviceAdminReceiver 抗卸载
- setComponentEnabledSetting 隐藏图标
- ContentObserver 删除短信
- SMS_RECEIVED abortBroadcast 转发
---

## 一句话结论

一款冒充「中国移动掌上客户端」的 Android 恶意 APK 通过钓鱼短信诱导安装：首次运行即请求设备管理器激活（激活后普通界面无法卸载/强行停止），并用 `setComponentEnabledSetting(..., DISABLED)` 隐藏桌面图标；`kd` 广播接收器以最高优先级监听 `SMS_RECEIVED`、`abortBroadcast()` 截断系统与其它应用对短信的接收，解析 PDU 取发件人/正文；`kapi.s()` 读取 IMEI 与本机号码，把短信内容通过 `SmsManager`（超过 70 字自动 `divideMessage` 分片）发给 AES 加密存储的控制者手机号，同时经 `ka` 线程 HTTP POST 到 `http://wap.dzf10086.com/kk/ch.php`；`ke` 这个 ContentObserver 监控 `content://sms/inbox` 并把已拦截短信从收件箱删除。整套逻辑还带 Nexus 型号规避（`Build.MODEL.contains("Nexus")` 时不执行敏感行为）。

## 原理

- **钓鱼与仿冒**：短信冒充 10086「积分兑换现金」，引导下载仿冒 App（名称/图标均为「中国移动掌上客户端」），页面显示「验证成功、112 元 3 个工作日内到账」诱导继续操作。
- **设备管理器抗卸载**：manifest 注册 `receiver com.fhgfd.heee.kc`，`android:permission="android.permission.BIND_DEVICE_ADMIN"` 并带 `meta-data android.app.device_admin`；`MainActivity` 用 `Intent(android.app.action.ADD_DEVICE_ADMIN)` + `EXTRA_DEVICE_ADMIN` 弹出系统激活页。激活后该应用成为设备管理员，设置页的「卸载」「强行停止」变灰不可用。`kc extends DeviceAdminReceiver` 在 `onEnabled`/`onDisabled` 时调用 `kapi.s(控制者号码, "已激活"/"取消激活")`，把激活状态短信通知控制者，便于掌握受害机状态。
- **隐藏图标**：`MainActivity.onCreate` 调 `getPackageManager().setComponentEnabledSetting(getComponentName(), COMPONENT_ENABLED_STATE_DISABLED(2), DONT_KILL_APP(1))` 禁用自身入口 Activity——桌面图标消失，但已注册的 Service/Receiver 继续随系统运行；用户找不到应用也就无从卸载（叠加设备管理器后更强）。
- **广播拦截与转发**：`kd` 的 intent-filter `android:priority="2147483647"`（int 最大值，抢最高优先级），监听 `b.b.b`、`android.provider.Telephony.SMS_RECEIVED`、`BOOT_COMPLETED`、`USER_PRESENT` 与 `PACKAGE_ADDED/REMOVED`（含开机自启、解锁、安装变化后复活）。收到 `SMS_RECEIVED` 先 `abortBroadcast()`，再遍历 `pdus` 用 `SmsMessage.createFromPdu` 解析 `getMessageBody()` 与 `getOriginatingAddress()`，拼成「号码+发件人+内容+正文」的 `cmd`；发件人包含内置控制号码时经 `kapi.s` 回传并中止，正文含 `@@` 时按「发送短信:号码@@内容」解析为短信指令（可实现远程发短信/指令控制）；普通短信分支同样进入转发逻辑（截图在此截断）。
- **双通道外传**：`kapi.s(String h, String x, Context)` 取 `TelephonyManager.getDeviceId()`（IMEI）与 `getLine1Number()`（本机号码），把 `IMEI + 本机号码 + Build.MODEL + 短信内容` 用伪装中文分隔拼串；然后 `SmsManager.getDefault().sendTextMessage(h, ...)` 发给控制号码（长度 >70 用 `divideMessage` 分段），并 `new ka().cs(...); a.start()` 起线程把同一串 HTTP POST 到 `http://wap.dzf10086.com/kk/ch.php`（`x` 参数，UrlEncodedFormEntity）。短信通道即时、HTTP 通道可批量留存。
- **删除痕迹**：`ke extends ContentObserver` 构造时注册 `Uri.parse("content://sms/inbox")`；`Change()` 查询收件箱 `_id/address/body`，读取后 `delete(_id)` 删除该短信，用户事后无法在短信 App 里看到被转发的验证码。
- **控制号码加密**：`ksj` 类硬编码 AES 密钥（hex）与密文，static 块 `kapi.decrypt(密文, 密钥)` 还原出控制者手机号，避免明文字符串被静态扫描；`kapi.decrypt` 使用 `Cipher.getInstance("AES")` + `SecretKeySpec(hex 解码后的 key)`。
- **沙箱规避**：多处 `if (!Build.MODEL.contains("Nexus"))`，在 Nexus（常见测试/沙箱机型）上不启动服务、不执行敏感动作，干扰自动化分析。
- **持久化组合**：设备管理器（防卸载）+ 隐藏图标 + BOOT_COMPLETED/USER_PRESENT/PACKAGE_* 广播（多时机拉起）+ 高优先级短信广播，构成完整的「常驻-拦截-外传-藏匿」闭环。

## 触发条件

- 用户在 Android 设备上安装并打开仿冒 APK，授予短信/电话/存储权限并同意激活设备管理器（Android 6+ 有权限弹窗与设备管理激活页，需用户手动同意）。
- 应用进程存活（或由 BOOT_COMPLETED/USER_PRESENT 拉起）；机型不包含 "Nexus"（规避判断）。
- 设备能收发短信且联网；控制者号码与 C2 域名可达。
- 设备管理员激活后，普通「设置 → 应用」界面无法卸载/强停，需先取消设备管理器再卸载。

## 利用步骤

1. 传播：向目标发送冒充 10086 的钓鱼短信（积分兑换现金），诱导下载安装仿冒 App。
2. 首次运行：App 弹出权限请求与设备管理器激活页（图 02），用户点「激活」后 `kc.onEnabled` 向控制者号码发送「已激活」。
3. 隐藏与驻留：`MainActivity` 执行 `setComponentEnabledSetting(..., 2, 1)` 隐藏图标；`startService(kse)` 启动后台服务；此后由 BOOT_COMPLETED/USER_PRESENT 等广播维持运行。
4. 拦截：收到短信时 `kd.onReceive` 先 `abortBroadcast()`，解析 PDU 取发件人/正文，调用 `kapi.s` 转发。
5. 外传：控制号码收到短信副本；同时 `ka` 线程把 IMEI、本机号码、型号、短信内容 POST 到 `http://wap.dzf10086.com/kk/ch.php`。
6. 清理痕迹：`ke` 删除收件箱中对应短信记录。
7. 指令控制：控制者向受害机发送特定格式短信（如 `发送短信:号码@@内容`），`kd` 解析后执行（截图 else 分支截断，指令集需按样本完整版确认）。
8. 分析侧复现：`unzip apk`（改后缀 rar）取 `classes.dex` → dex2jar + jadx/JEB → 正则扫 URL/手机号/邮箱 → JEB 看 Manifest 与 `ksj/kapi/ka/kd/ke` → 用硬编码 AES 密钥解密密文还原控制号码。

## PoC

```python
# 静态提取 IoC 的正则（原文分析脚本核心）
re_email = r'[0-9a-zA-Z_]{0,19}@[0-9a-zA-Z]{1,13}\.[com,cn,net]{1,3}'
re_phone = r'1[35678]\d{9}'
re_url   = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
```

```java
// 控制号码解密（AES/ECB 无 IV，key 为 hex）
byte[] ct = parseHexStr2Byte("37349EC2F427A1AF812DA757988CB9DE");
Cipher cipher = Cipher.getInstance("AES");
cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(parseHexStr2Byte("AE920882F4F5818501AB6256F91691D5"), "AES"));
String number = new String(cipher.doFinal(ct)); // 还原出控制者手机号（样本 IOC）
```

```text
关键组件：
- MainActivity com.fhgfd.heee.MainActivity：隐藏图标 + 请求设备管理器 + 启动 kse
- kc extends DeviceAdminReceiver：激活/取消时短信通知控制者
- kd extends BroadcastReceiver：priority=2147483647；SMS_RECEIVED → abortBroadcast + 解析 + 转发
- ke extends ContentObserver：content://sms/inbox 查询后删除
- kapi.s()：IMEI/getLine1Number + SmsManager 分片发送 + HTTP POST
- ka extends Thread：POST http://wap.dzf10086.com/kk/ch.php（参数 x）
```

## 变体与关联

- 另一类 Android 短信木马（银行仿冒）用 C2 动态下发转发号码、JSON POST 回传，见 [[mobile-android-sms-received-forward-c2-number-banking-trojan]]；本卡差异是设备管理器抗卸载、隐藏图标、收件箱删除与 AES 加密控制号码。
- 其他 Android 恶意样本家族：[[mobile-android-ahmyth-rat-static-command-map]]、[[mobile-android-droidjack-sandrorat-controller-module-command-map]]、[[mobile-android-ermak-banking-trojan-command-dispatch-map]]、[[mobile-android-joker-beauty-wallpaper-dex-webview-sms]]。
- 分析/反混淆方法：[[mobile-android-apk-debuggable-repack-jadx-attach]]、[[mobile-android-apk-xor-string-batch-deobfuscation]]。
- 变体：用 `content://sms` 监听而非广播；用 accessibility 服务替代设备管理器；控制号码改为 C2 动态下发；短信指令扩展为控制呼叫转移/发送短信/上传联系人（同类样本常见功能）。

## 检测与防御

- 移动端检测：申请 `RECEIVE_SMS`/`READ_SMS`/`SEND_SMS`/`WRITE_SMS` + 注册 `BIND_DEVICE_ADMIN` 的设备管理员 + 隐藏 launcher 的应用组合高度可疑；监控 `setComponentEnabledSetting` 禁用自身入口、`abortBroadcast` 高频使用、`content://sms/inbox` 的查询/删除；MDM/EDR 可查设备管理员列表与短信权限授予。
- 用户侧：不点击短信中的陌生链接、不安装未知 APK；检查「设置 → 安全 → 设备管理器」中陌生应用并取消激活；发现图标消失的应用可在应用列表/设备管理器中排查。
- 服务端/流量侧：IoC 监测——C2 `http://wap.dzf10086.com/kk/ch.php`（仿 10086 域名）、包名 `iuxkikw.zkjaksj.jhyvu`、控制号码（AES 解密值）、AES key `AE920882F4F5818501AB6256F91691D5`；对「POST 单参数 x + 含 IMEI/手机号/中文伪装分隔符」的流量做规则。
- 处置：取消设备管理器后卸载、更换短信验证码相关账户密码、检查是否被短信指令控制（话费/业务办理记录）。
