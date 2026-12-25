---
id: mobile-android-logcat-request-plaintext-credential-leak
title: 调试日志把请求报文写进 Logcat：adb logcat 按 TAG 抓账号密码明文
type: scenario
domain: mobile
path: mobile/android
technique: android-logcat-request-plaintext-credential-leak
tags:
- android
- logcat
- logging
- information-disclosure
- credential-leak
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1050
  verified_at: '2026-12-10T18:51:40+08:00'
  notes: 已对照原文全文与图06核对：Log.i固定TAG打印请求json、adb logcat按TAG过滤的方法与原文一致；卡内已如实注明原文称加密前明文而截图打印加密后字符串的差异；dedup仅new非同链；未复跑
url: /docs/mobile/android/mobile-android-logcat-request-plaintext-credential-leak/
draft: false
kb_aliases:
- logcat 日志泄露
- Log.i 打印请求体
- adb logcat 过滤 TAG
- 数据包明文泄露
- 客户端日志泄露凭据
---

## 一句话结论

应用在请求组包处用固定 TAG 的 `Log.i` 把请求报文打印到 Logcat，且 release 包未移除该日志；在测试设备上执行 `adb logcat` 按该 TAG 过滤即可旁路看到每次请求的敏感内容（原文称加密前明文，含用户名与密码），具备日志读取能力的本地恶意应用同样可借此窃取凭据。

## 原理

- `android.util.Log` 的输出写入系统 Logcat 环形缓冲区；通过 adb 连接设备即可读取日志流，按 TAG（或包名相关关键字）过滤就能拿到目标应用每条日志，不需要应用自身授权。
- 开发者为调试方便，直接把请求 JSON（含用户名、密码等字段）拼接进 `Log.i` 消息。本例代码在组包处执行形如 `Log.i("zc****", "json=" + <请求体>)` 的输出；原文称该 TAG 下能看到每次数据包加密前的内容，截图显示该处打印的是加密后的 json 字符串——说明不同版本/不同打印点的位置可能在加密前或加密后，但同 TAG 过滤的方法不变。
- 为什么危险：日志是绕过 TLS 与应用层加密的旁路通道，数据以明文形式落到系统缓冲区；设备上的恶意应用（旧系统持 `READ_LOGS`、root 环境）或取得调试通道者可实时读取，导致账号口令等凭据泄露。
- 该问题被厂商以“未直接危害服务器”拒收，但其本质是客户端凭据泄露面：泄露数据可直接用于登录、撞库或社工。

## 触发条件

- release 包保留打印请求数据/凭据的日志调用（`Log.i/d/e/w` 等），且未按 `BuildConfig.DEBUG` 关闭。
- 攻击者能 adb 连接设备，或本地恶意应用运行在可读取应用日志的 Android 版本/root 环境。
- 登录、查询等业务会在应用中产生含敏感字段的请求。

## 利用步骤

1. adb 连接目标设备，安装并启动应用。
2. 在应用内触发登录、数据查询等业务操作。
3. 按已知 TAG 过滤日志：
   ```bash
   adb logcat -s zc****
   # 或
   adb logcat | grep -i "zc"
   ```
4. 观察打印出的请求 JSON，对照抓包与接口返回确认敏感字段（用户名、密码、证件号等）。
5. 用正式渠道包复核该日志是否持续存在，评估泄露范围。

## PoC

```bash
# 原文通过固定 TAG（zc 开头）在 adb logcat 中观察每次数据包内容
adb logcat -s zc****
```

说明：原文称日志输出的是加密前的数据包明文（含用户名+密码）；截图中对应代码为 `Log.i("zc****", "json=" + encrypt)`。本库未复跑，TAG 与字段名原文已打码。

## 变体与关联

- 变体：`Log.d/e/w/println` 均可泄露；内容可能是请求体、响应体、URL、WebView console 输出；日志还可能同时写入本地文件或外部存储。
- 关联：[[mobile-android-smali-log-instrumentation-register-logcat]]（相反方向：测试者主动插桩写日志做动态观察）、[[mobile-android-allowbackup-adb-backup-restore-account-takeover]]（同属客户端凭据暴露面）。
- 边界：Android 4.1+ 第三方应用读取他人日志需系统权限/root，未 root 的现代设备上主要威胁来自 adb 调试通道与自有应用日志；release 移除日志调用后链路失效。

## 检测与防御

- 检测：静态搜索参数涉及请求体/凭据的 `Log.*` 调用；动态执行 `adb logcat` 观察登录过程是否出现敏感字段；灰盒扫描工具通常会把 Log 使用标为风险。
- 防御：release 构建移除或混淆日志调用（proguard 规则/R8 去日志），禁止打印凭据、令牌与完整请求体；如需线上诊断，使用脱敏日志并按开关控制。
