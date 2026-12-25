---
id: mobile-android-sharedprefs-plaintext-pii-drozer-adb-pull
title: Android App SharedPreferences 明文存储敏感信息：drozer 定位 /data/data 数据目录 + adb pull 拖库读 shared_prefs XML
type: scenario
domain: mobile
path: mobile/android
technique: android-sharedprefs-plaintext-pii-drozer-adb-pull
tags:
- android
- sharedprefs
- plaintext-storage
- information-disclosure
- pii
- adb
- drozer
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1355
  verified_at: '2026-12-17T10:09:04+08:00'
  notes: 已对照原文全文与 5 张图片核对：夜神模拟器 root、drozer app.package.list/app.package.info -a 定位 /data/data/<包名>、adb pull 拉取数据目录、shared_prefs 下 data_server.xml 明文（图 04 myc_city=杭州、图 05 user_address265765210=…5-0-502）均与原文一致；cve 为空、affected_versions 未设正确（原文目标 App 打码且无版本/CVE）；dedup 复跑仅 ContentProvider 路径穿越卡 related，非同链，dedup_review 成立；无 CTF/比赛名、无 sources/URL/作者/文章 ID；domain=mobile 与 path mobile/android 首段一致。未验证点：卡内 adb forward/adb root/debuggable run-as 等为标准操作补充，未在本机复现。
url: /docs/mobile/android/mobile-android-sharedprefs-plaintext-pii-drozer-adb-pull/
draft: false
kb_aliases:
- Android 本地明文存储敏感信息
- SharedPreferences 明文泄露
- shared_prefs 明文 收货地址 手机号
- adb pull 拖库 /data/data
- drozer app.package.info 数据目录
- 本地信息储存方式不当
- Android 隐私信息明文落盘
---

## 一句话结论

Android 应用把用户敏感信息（收货手机号、收货地址、省市等 PII）以明文写进 `/data/data/<包名>/shared_prefs/*.xml`：在带 root 的模拟器/设备上，用 drozer `run app.package.list`、`run app.package.info -a <包名>` 定位包名与数据目录，再 `adb pull /data/data/<包名> <本地目录>` 把整个目录拖出，打开 `shared_prefs/` 下的 XML 即可直接读到明文敏感字段。

## 原理

- `SharedPreferences` 以普通 XML（`<map><string name="key">value</string>…`）存放在应用私有目录 `/data/data/<package>/shared_prefs/<name>.xml`（新系统上 `/data/data` 指向 `/data/user/0`），**默认不加密**。开发者把收货地址、手机号等信息直接存进去，落盘就是明文。
- Android 沙箱用 UID 隔离应用私有目录，普通第三方应用读不到别人 `/data/data`；但以下持有设备/特权的场景能读：已 root 的设备或自带 root 的安卓模拟器（如夜神默认 `adb root`）、已授权 USB 调试的调试环境、或设备遗失后被提权。因此该问题本质是「敏感数据明文落盘 + 数据目录可被读取」的组合：设备被他人接触（丢失/借用）、恶意软件拿到 root、或调试/模拟器环境即可拖库。
- 原文也指出：普通用户（非 root）若能直接拉取该目录，严重性会进一步上升；大厂通常会对这些字段加密存储（打开 shared_prefs 只有密文/编码串），此类问题多见于小厂或对本地信息不敏感的 App。

## 触发条件

- 目标 App 把敏感信息（如收货地址、电话、账号相关字段）明文写入 `SharedPreferences`（`shared_prefs/*.xml`），未做加密；
- 攻击者可读取 `/data/data/<包名>`：root 设备/带 root 模拟器（`adb root`）、或已授权 USB 调试的可调试环境；非 root 的普通 adb shell 不能直接读（除非 App `debuggable` 且 `run-as` 可用）；
- 已知或可枚举出目标包名（drozer `run app.package.list`）。

## 利用步骤

1. 连接设备/模拟器，确认 adb 可用（模拟器可 `adb root` 提权到 root）。
2. 启动 drozer agent（或等价 `adb shell pm list packages`），建立会话后在 drozer 控制台里定位包名与数据目录：
   - `run app.package.list` 列出应用包名；
   - `run app.package.info -a <apkName>` 查看应用信息，数据目录一般为 `/data/data/<apkName>`。
3. 在 App 内触发敏感信息落盘（例如填写并保存一条收货地址）。
4. 用 adb 把整个应用数据目录拖到本地：`adb pull /data/data/<apkName> <本地路径>`（原文以 root 用户拉取；可先尝试 `adb root`）。
5. 进入拉下来的 `shared_prefs/` 目录，查看 XML（原文示例文件为 `data_server.xml`），即可看到明文键值：如 `<string name="myc_city">杭州</string>`、`<string name="user_address265765210">……街道 ……小区5-0-502</string>`。
6. 同目录的 `databases/` SQLite 文件也常为明文，可一并读取扩线。

## PoC

```bash
# 模拟器/root 设备（以夜神等自带 root 的模拟器为例）
adb devices && adb root
adb forward tcp:31415 tcp:31415
drozer console connect

# drozer 控制台
dz> run app.package.list
dz> run app.package.info -a com.example.shop

# 拖库并查看
adb pull /data/data/com.example.shop ./dump_shop
ls ./dump_shop/shared_prefs/
cat ./dump_shop/shared_prefs/data_server.xml

# 输出示例（原文截图）：
# <string name="myc_city">杭州</string>
# <string name="user_address265765210">……街道 ……小区5-0-502</string>
```

## 变体与关联

- 不 root 的替代读取路径：`allowBackup=true` 时 `adb backup` 导出应用数据（[[mobile-android-allowbackup-adb-backup-restore-account-takeover]]）；Content Provider 目录遍历/任意文件读取私有数据库（[[mobile-android-content-provider-path-traversal-file-read-db-download]]）；WebView file:// 通用访问读私有目录（[[mobile-android-webview-file-universal-access-local-read]]）。
- 同类本地明文泄露：logcat 打印请求报文（[[mobile-android-logcat-request-plaintext-credential-leak]]）。
- 变体：存放位置换成 SQLite（`databases/*.db` 明文）、`files/` 下自定义文件，方法同为 `adb pull` 后直接查看；若目标 App 提供 `run app.package.attacksurface` 可先看导出的组件面。
- 修复方向：PII 不落盘，或使用 AndroidX `EncryptedSharedPreferences`/Android Keystore 派生密钥加密后再存；同时 `android:allowBackup="false"`（或用 `fullBackupContent`/`dataExtractionRules` 排除）、release 包禁止 `debuggable`、避免生产设备 `adb root`。

## 检测与防御

- 检测：设备侧确认目标 App 的 `shared_prefs/*.xml` 是否含明文敏感字段（adb pull / `run-as` / drozer）；代码审计搜索 `getSharedPreferences`、`edit().putString(` 写入的键是否含地址、手机号、证件号等；在敏感页面操作后观察对应 XML 内容是否变化。
- 防御：敏感信息不落地；必须落地时用 Keystore/EncryptedSharedPreferences 加密；`allowBackup=false`；限制 `debuggable`；生产环境关闭 root/限制 adb 调试；对 root 环境做加固与检测。
