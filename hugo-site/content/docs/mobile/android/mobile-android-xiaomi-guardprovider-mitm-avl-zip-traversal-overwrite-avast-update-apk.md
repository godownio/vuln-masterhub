---
id: mobile-android-xiaomi-guardprovider-mitm-avl-zip-traversal-overwrite-avast-update-apk
title: 预装安全 App（小米安全中心 Guard Provider）多 SDK 共享沙箱组合链：HTTP MITM 改 AVL 更新 conf + ZIP 解压路径遍历覆写 Avast 更新 APK 执行
type: scenario
domain: mobile
path: mobile/android
technique: multisdk-sandbox-http-mitm-avl-zip-traversal-overwrite-avast-update-apk
tags:
- android
- mobile
- mitm
- path-traversal
- zip-slip
- sdk
- update
- apk
- preinstall
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1337
  verified_at: '2026-12-16T23:36:11+08:00'
  notes: 已对照原文全文与 6 张截图核对：图01 预装 Security 图标、图02 app_dex/vps_update_20190205-124933.apk（1619451 字节，2019-02-05 11:49）、图03 Avast 更新流量（vps_v4_info.vpx 200 109b；HEAD apk 1.88s；GET apk 1.56m）、图04 原始 AVL conf（real_update_url=.../total_48E9F26A.zip、file_size=2798304、md5 329AB30317D52BC086EA6A689C90877E）、图05 篡改 conf（crafted_update.zip、2842262、273F0FF246A2FF070DD07DFE579C2EE1）、图06 crafted_update.zip 条目 ../../app_dex/vps_update_20190205-124933.apk（2842262 字节 2019-02-05 13:22）均一致；原文未给 CVE 与受影响版本号，未设 affected_versions；dedup 仅 self duplicate，related 候选非同链；未独立复现。
url: /docs/mobile/android/mobile-android-xiaomi-guardprovider-mitm-avl-zip-traversal-overwrite-avast-update-apk/
draft: false
kb_aliases:
- Xiaomi Guard Provider 漏洞
- 小米安全中心 漏洞分析
- 多 SDK 共享沙箱
- AVL 更新路径遍历
- Avast vps_update APK 覆写
- vps_v4_info.vpx
- app_dex vps_update
- 预装应用 MITM 组合攻击
---

## 一句话结论

小米预装的「安全中心」Guard Provider（com.miui.guardprovider）把 Avast / AVL / 腾讯三套反病毒 SDK 放进同一个 App 沙箱且更新全走明文 HTTP：同 WiFi 的 MITM 攻击者监听 Avast 的 HTTP 更新流量（vps_v4_info.vpx + avast-android-vps-v4-release.apk）预测下一个更新文件名 `vps_update_<timestamp>.apk`、对 vps_v4_info.vpx 回 404 阻断后续 Avast 更新逼用户切到 AVL 引擎；再篡改 AVL 的明文更新配置 conf（is_new=0、real_update_url 指向恶意 zip），借 AVL 解压时的 ZIP 路径遍历（条目 `../../app_dex/vps_update_<timestamp>.apk`）覆写 Avast 的更新 APK；Avast SDK 恢复后加载并执行该 APK（加载前不验签），完成以安全 App 权限运行的任意恶意代码注入。

## 原理

- **多 SDK 共享同一沙箱**：三种反病毒引擎以第三方 SDK 形式内嵌在同一 App（com.miui.guardprovider），共享 App 环境、权限和私有目录（/data/data/com.miui.guardprovider/...）；SDK 间私有存储互不隔离——一个 SDK 的漏洞（AVL 解压路径遍历）可以写另一个 SDK（Avast）的更新文件，威胁会从单个 SDK 扩散到所有 SDK 防护。
- **更新链路全是明文 HTTP**：Avast 更新下载与 AVL 更新配置/签名库都走 HTTP 无 TLS，同局域网/WiFi 的攻击者可对流量做 MITM，查看并篡改响应。
- **Stage 1 — Avast 更新与文件名预测**：
  - Avast SDK 周期性从 `http://au.ff.avast.sec.miui.com/android/avast-android-vps-v4-release.apk` 下载更新，保存为 `/data/data/com.miui.guardprovider/app_dex/vps_update_<timestamp>.apk`（例：`vps_update_20190205-124933.apk`）；下载完成后 Avast SDK 会加载并执行该 APK。
  - 攻击者 MITM 可看到请求序列：`GET http://au.ff.avast.sec.miui.com/android/vps_v4_info.vpx` → `HEAD .../android/avast-android-vps-v4-release.apk` → `GET .../android/avast-android-vps-v4-release.apk`，并据时间戳预测下一次下载的更新文件名（预测出的文件名用于 Stage 2 的覆写目标）。
  - 攻击者对 `http://au.ff.avast.sec.miui.com/android/vps_v4_info.vpx` 回 `404 error`，阻止后续 Avast 更新；随后用户改选另一个反病毒引擎（本例 AVL）。
- **Stage 2 — 篡改 AVL 更新 conf + ZIP 解压路径遍历覆写**：
  - AVL 成为默认引擎后立刻更新病毒库：先请求明文配置（例 `http://update.avlyun.sec.miui.com/avl_antiy/miuistd/siglib/20180704.cj.conf`），字段为 `is_new`、`version`、`real_update_url`、`update_msg`、`file_type`、`file_size`、`file_md5` 等。
  - 攻击者 MITM 修改 conf：`is_new=0`（正文称“使用 is_new=0 来表明新更新的存在”）、`real_update_url` 改为 `http://update.avlyun.sec.miui.com/crafted_update.zip`，`file_size` / `file_md5` 改成与伪造 zip 一致（2842262 / 273F0FF246A2FF070DD07DFE579C2EE1）。
  - AVL 下载该 ZIP 并解压；解压过程存在路径遍历漏洞，zip 条目名 `../../app_dex/vps_update_20190205-124933.apk`（2842262 字节）会写出解压目录、落到 `app_dex/` 覆盖 Stage 1 预测到的 Avast 更新 APK（各 SDK 用同一沙箱，故可跨 SDK 覆写）。
- **Stage 3 — Avast 加载执行被覆写的 APK**：
  - 攻击者恢复 Avast 通信并继续拦截 AVL 通信，等待/引导用户重新选择 Avast 作为默认反病毒引擎；Avast SDK 会加载之前下载位置的更新 APK。
  - 原文指出：Avast 更新文件在加载之前不验证签名（安全中心 App 只在文件刚下载时验证过签名）；而该文件已被 AVL 解压路径遍历覆写，绕过了下载时的签名校验路径，于是伪造的恶意 APK 被 Avast SDK 加载执行 → 可关闭恶意软件保护并注入恶意代码窃取数据、植入勒索软件/追踪软件或安装其他任意恶意软件。
- **修复**：通报小米后官方已发布补丁。

## 触发条件

- 目标为预装小米安全中心 Guard Provider（com.miui.guardprovider）的机型，App 通过明文 HTTP 下载 Avast/AVL 更新，且 AVL SDK 的 ZIP 解压在 2019 年初版本存在路径遍历（原文未写具体 App 版本号，仅说明已修补）。
- 攻击者与受害者处于同一 WiFi/局域网，可对该 HTTP 流量做 MITM（原文未限定具体劫持手段）。
- 默认引擎为 Avast（或可等待/诱导用户从 Avast 切到 AVL 再切回）。
- 各 SDK 共享同一 App 沙箱与私有目录（多引擎 SDK 共存而未做存储隔离）。

## 利用步骤

1. 在受害者同 WiFi 对 `au.ff.avast.sec.miui.com`、`update.avlyun.sec.miui.com` 的 HTTP 流量做 MITM。
2. 拦截 Avast 更新请求（`GET .../vps_v4_info.vpx`、`HEAD`/`GET .../avast-android-vps-v4-release.apk`），从时间戳预测下一次更新文件名 `vps_update_<YYYYMMDD-HHMMSS>.apk`（例 vps_update_20190205-124933.apk）。
3. 对 `.../android/vps_v4_info.vpx` 返回 404，阻断后续 Avast 更新；用户将默认反病毒引擎切换为 AVL。
4. 拦截 AVL 的 conf 响应（`.../avl_antiy/miuistd/siglib/<date>.cj.conf`），把 `is_new` 改为 0、`real_update_url` 改为伪造 zip 的 URL、`file_size`/`file_md5` 改为与该 zip 一致。
5. 制作 `crafted_update.zip`：内放恶意 APK，条目名为 `../../app_dex/vps_update_<预测文件名>.apk`（约 2.8MB，例 2842262 字节）。
6. 放行 AVL 下载并解压该 zip，路径遍历覆写 `app_dex/vps_update_20190205-124933.apk`。
7. 恢复 Avast 通信、拦截 AVL 通信直到用户再次选中 Avast；Avast SDK 加载并执行被覆写的 APK → 恶意代码以安全 App 权限运行。
8. 替换恶意 APK 的载荷即可关闭恶意软件防护、窃取数据、植入勒索/追踪或任意恶意软件。

## PoC

原文为 Check Point 研究文章的翻译，未给完整脚本；以下为原文截图中的关键流量/文件/配置/zip 条目：

```text
; MITM 看到的 Avast 更新请求序列（原文截图）
GET  http://au.ff.avast.sec.miui.com/android/vps_v4_info.vpx
     -> 200 application/octet-stream 109b 843ms
HEAD http://au.ff.avast.sec.miui.com/android/avast-android-vps-v4-release.apk
     -> 200 application/octet-stream [no content] 1.88s
GET  http://au.ff.avast.sec.miui.com/android/avast-android-vps-v4-release.apk
     -> 200 application/octet-stream 1.56m 46.7s

; 下载落盘（adb shell ls）
/data/data/com.miui.guardprovider/app_dex/vps_update_20190205-124933.apk   (1619451 bytes, 2019-02-05 11:49)

; 篡改后的 AVL 更新配置（原文伪造 conf）
is_new=0
version=20180704.cj
real_update_url=http://update.avlyun.sec.miui.com/crafted_update.zip
update_msg=
file_type=total
file_size=2842262
file_md5=273F0FF246A2FF070DD07DFE579C2EE1

; 伪造 zip 的条目列表
Archive:  crafted_update.zip
  Length      Date    Time    Name
---------  ---------- -----   ----
  2842262   2019-02-05 13:22   ../../app_dex/vps_update_20190205-124933.apk
```

## 变体与关联

- ZIP 解压路径遍历的同类案例：[[web-generic-file-inclusion-node-archiver-bookids-zip-traversal]]（node-archiver 的 zip 路径遍历）、[[code-analysis-vuln-discovery-default-insecure-archive-extract-api]]（默认不安全的解压 API 模式）、[[ai-security-supply-chain-ollama-zip-slip-ld-preload-rce]]（zip slip → ld.so.preload RCE）。
- 同类「更新通道明文/不验签」面：可对照安卓应用内更新/热更新被中间人替换的通用问题；本卡的特殊点在于**多 SDK 共享沙箱**让一个 SDK 的路径遍历去覆写另一个 SDK 的更新包，再利用后者 SDK 加载时的不验签。
- 边界：更新全走 HTTPS 且做证书校验/固定、更新包在加载前验签、各 SDK 使用独立沙箱（独立进程/用户/目录）、或用户不切换引擎时，该链不成立。
- 关键设计缺陷总结：同一 App 内多个 SDK 共享环境与权限 + SDK 私有存储不隔离 + 明文 HTTP 更新 + 加载时不验签 + 解压路径遍历，五者叠加。

## 检测与防御

- 检测：抓包/代理监控明文 HTTP 的更新流量（`vps_v4_info.vpx`、`*.cj.conf` 等）；检查 conf 中 `real_update_url` 是否属于预期域名、`file_size`/`file_md5` 是否与官方一致；检测质量不明的局域网 ARP 欺骗/劫持；校验 `app_dex/vps_update_*.apk` 的大小/签名/哈希是否与下载时记录一致；在解压组件中监控含 `../` 或绝对路径的 zip 条目。
- 防御（厂商/开发）：更新全程 HTTPS + 证书校验/固定；每个 SDK 下载后与加载前各自验签，不依赖「下载时验过一次」；SDK 间隔离存储/权限/进程；避免多 SDK 共用同一私有目录与更新目录；及时发布并推送补丁；解压做路径规范化校验（拒绝 `../`、绝对路径、符号链接）。
