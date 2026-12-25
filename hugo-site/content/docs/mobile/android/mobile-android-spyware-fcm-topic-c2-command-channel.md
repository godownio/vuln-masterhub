---
id: mobile-android-spyware-fcm-topic-c2-command-channel
title: Android 间谍软件用 Firebase Cloud Messaging 作 C2 指令通道：设备注册带 topic/regId，FCM 推送下发窃密命令并按命令回传
type: scenario
domain: mobile
path: mobile/android
technique: android-spyware-fcm-topic-c2-command-channel
tags:
- mobile
- android
- malware
- spyware
- fcm
- firebase
- c2
- push-command
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:56:45+08:00'
  notes: 已对照原文 14 张图核对：图03 设备注册字段表（regId、topic=hizaxy_tv、clipboard、login/password、gps、ip_local/ip_wifi、google_play_services 等）、图06 getSMS content://sms/inbox、图07/08 getContactsList Phone.CONTENT_URI、图09 getCallsLogList CallLog.Calls.CONTENT_URI、图11 ServiceUploadUserInfos 中 FirebaseAuth.getInstance() 与 upload_server_url/file_type/folder_path 读取、图02 XML is_firebase_upload=true 均一致；FCM 为中心推断部分已标 confidence medium。dedup 复查仅同家族卡 related，无重复。domain==path 首段（mobile）；恶意样本无受影响版本；无 CVE；未执行 PoC。
url: /docs/mobile/android/mobile-android-spyware-fcm-topic-c2-command-channel/
draft: false
kb_aliases:
- FCM C2 通道
- Firebase 推送 C2
- FCM topic 指令下发
- Firebase Cloud Messaging 间谍软件
- MobSTSPY
---

## 一句话结论

Android 间谍软件（MOBSTSPY 家族）把 Firebase Cloud Messaging（FCM）当作 C2 指令通道：应用启动后先向 C&C 上报设备信息完成注册（上报字段含 Firebase 的 regId 与订阅的 topic，如 `hizaxy_tv`），此后不在应用内轮询，而是等待 C&C 通过 FCM 推送下发的命令，收到后按命令窃取短信会话、联系人、通话记录、文件，再经 upload_server_url 或 Firebase 上传回传（配置项 `is_firebase_upload` 控制是否走 Firebase）。

## 原理

- FCM 是 Android 上经 Google Play Services 的标准推送通道：客户端取得 regId/token，可 `subscribeToTopic(topic)`；持有该 Firebase 项目服务端凭据的 C&C 可随时向这个 topic/token 推数据消息，应用的 `FirebaseMessagingService.onMessageReceived` 被唤醒。
- 样本先收集设备/用户信息并上报注册：`user_email`、`regId`、`app_package_name`、`app_version_name/code`、`user_device_manufacturer/name/model/os_version`、`user_random_id`、`topic`（如 `hizaxy_tv`）、`clipboard`、`wifi/wifi_ssid`、`gps`、`ip_local/ip_wifi`、`location`、`google_play_services` 等——topic 与 regId 一并上报，等于把“C2 向哪推”告诉服务器。
- 之后 C&C 通过 FCM 推送命令（原文：恶意软件“等待并执行通过 FCM 技术从 C&C 服务器接收到的命令”），样本按命令类型执行 getSMS（`content://sms/inbox`）、getContactsList（`ContactsContract$CommonDataKinds$Phone.CONTENT_URI`）、getCallsLogList（`CallLog$Calls.CONTENT_URI`）或目录文件收集/上传。
- 为什么攻击者用 FCM：命令通道借道 Google 的推送基础设施，不需要自建长连接或轮询，流量混在正常应用推送里；代价是设备需有 Google Play Services（样本把 `google_play_services` 也作为 collected 字段上报）。
- 配置 XML 中 `<is_firebase_upload>true</is_firebase_upload>` 与 `is_users_infos_upload` / `is_users_files_upload` 等开关决定哪些数据走 Firebase 上传、哪些 POST 到 `upload_server_url`；反编译代码里出现 `FirebaseAuth.getInstance()`（Firebase 上传路径）。
- 成立条件：设备能收到 FCM（有 Google Play Services 并可出网）；样本注册了 Firebase Messaging Service 并订阅 topic；C&C 持有 Firebase 服务端凭据。

## 触发条件

- 样本 Manifest 声明 Firebase Messaging Service/Receiver，代码含 `FirebaseMessagingService` 子类、`subscribeToTopic`、`FirebaseAuth`/`FirebaseApp` 初始化或 `google-services.json`。
- 设备已装 Google Play Services 且可联网（FCM 可达）。
- C&C 持有 Firebase 凭据（server key / service account）可向 topic/token 推消息。
- 应用已被授予 SMS / 联系人 / 通话记录 / 存储权限（命令到达后即触发窃取）。

## 利用步骤

（分析/取证视角）

1. jadx 反编译样本；在 `AndroidManifest.xml` 查 `com.google.firebase.messaging` 相关 Service/Receiver 与 `google-services.json`。
2. 全局搜 `FirebaseMessagingService`、`onMessageReceived`、`subscribeToTopic`、`FirebaseAuth.getInstance`、`FirebaseApp.initializeApp`；提取 topic 字符串（如 `hizaxy_tv`）。
3. 读 `onMessageReceived` 的命令分派：命令名 → getSMS（`content://sms/inbox`）/ getContactsList / getCallsLogList / 文件上传。
4. 对照设备注册上报表（含 regId、topic、user_random_id 等字段），确认上行注册与 FCM topic 绑定。
5. 看 XML 配置解析代码里的 is_firebase_upload / upload_server_url 等开关，判断数据走 FCM 还是 HTTP 上传。

## PoC

无 PoC（原文为威胁报告，无样本/代码包）。静态定位命令：

```bash
jadx -d out app.apk
grep -rn "FirebaseMessagingService\|onMessageReceived\|subscribeToTopic\|FirebaseAuth\|FirebaseApp" out/sources | head
grep -rn "google-services\|firebase" out/AndroidManifest.xml out/resources | head
```

## 变体与关联

- 关联：[[mobile-android-spyware-remote-xml-config-file-exfil]]（同家族远程 XML 配置驱动窃密）、[[mobile-android-spyware-inapp-fake-facebook-google-login-phishing]]（同家族应用内仿登录页钓鱼）、[[mobile-android-spyware-clouddisk-contact-sms-photo-exfil]]（同类 ContentResolver 窃取通讯录/短信/相册）。
- 变体：推送式 C2 还常见于 Telegram Bot API、WebSocket、MQTT、自建长连接；FCM 尤其出现在 Google Play 上架的间谍软件里——借助系统推送可免去常驻后台/自建轮询。
- 真实案例：2018 年 MobSTSPY 在 Google Play 以 Flappy Bird/手电筒等伪装应用分发，用户遍布 196 个国家、部分应用下载超 10 万次。

## 检测与防御

- 检测：应用同时持有 READ_SMS / READ_CALL_LOG / READ_CONTACTS 等高风险权限 + 含 `FirebaseMessagingService` 子类并订阅非业务 topic；设备注册请求里带 regId/topic/剪贴板等字段；FCM 下行数据消息触发敏感 API（短信/联系人查询、目录遍历）。
- 防御：应用商店/EDR 对“敏感权限组合 + 推送命令分派 + 批量数据读取”审计；用户最小授权；企业侧限制未知应用；账号启用 2FA。
- 响应：提取 topic、regId、C&C 域名、upload_server_url，通知 Google 下架并与 Firebase 侧处置。
