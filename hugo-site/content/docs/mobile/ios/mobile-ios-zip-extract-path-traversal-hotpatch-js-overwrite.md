---
id: mobile-ios-zip-extract-path-traversal-hotpatch-js-overwrite
title: iOS App 解压路径穿越（ZipperDown）：SSZipArchive/ZipArchive 未过滤 ../ 条目，中间人替换下载 zip 后覆盖容器内 hotpatch JS 脚本 → 加载执行代码
type: scenario
domain: mobile
path: mobile/ios
technique: ios-zip-extract-traversal-hotpatch-js-overwrite
tags:
- ios
- mobile
- zip-slip
- path-traversal
- hotpatch
- jspatch
- mitm
- file-overwrite
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1458
  verified_at: '2026-12-21T05:57:04+08:00'
  notes: 已对照原文及 6 张截图核对：SSZipArchive/ZipArchive 解压未校验 ../、中间人替换 zip 覆盖 Library/Caches/hotpatch/patch.js 触发代码执行，攻击链与 demo 弹窗描述一致；原文未给 CVE/PoC/受影响版本；未含厂商/作者名。
url: /docs/mobile/ios/mobile-ios-zip-extract-path-traversal-hotpatch-js-overwrite/
draft: false
kb_aliases:
- ZipperDown
- iOS zip 目录穿越
- SSZipArchive 路径穿越
- ZipArchive 解压穿越
- iOS hotpatch 覆盖 代码执行
- JSPatch 脚本覆盖
- zip slip iOS
---

## 一句话结论

iOS 无官方 unzip API，应用普遍用第三方库 SSZipArchive/ZipArchive 解压 zip，而这类库解压时不校验条目名中的 `../`：当应用通过未加密 HTTP 下载 zip 并用该库解压时，攻击者经 DNS 劫持/中间人把正常 zip 换成恶意 zip，即可把文件写到 app container 内任意路径（ZipperDown）；覆盖 hotpatch 的 JS 脚本（如 `Library/Caches/hotpatch/patch.js`）后，应用下次加载并执行该脚本即代码执行；覆盖其它关键文件则导致崩溃。

## 原理

- iOS 没有官方 unzip API，现有 iOS app 基本都用 SSZipArchive 或 ZipArchive 两个第三方库解压；它们在解压时直接把 zip 条目名拼到目标目录，未做 `../` 归一化/校验 → 条目名如 `../../hotpatch/patch.js` 可逃出解压目录，形成目录穿越（Zip Slip）。
- 攻击链：应用下载 zip（原文 demo 走未加密 HTTP）→ 攻击者在同一网络做 DNS 劫持/中间人，把正常 zip 替换为恶意 zip → 应用用 SSZipArchive 解压到 download 目录，但恶意条目把 patch.js 写到 `Library/Caches/download/../hotpatch/patch.js`，覆盖正常 hotpatch → 应用（或用户触发）加载该 JS 并由热更新引擎执行 → 攻击者 JS 执行。
- 执行条件（原文引热更新引擎作者的说法）：1) APP 用了 ZipArchive 类库；2) 下发的 zip 传输过程没加密、zip 包也没加密；3) APP 使用 JSPatch 或其他 JS 执行引擎，且本地脚本未加密、无完整性校验；4) 用户连上第三方 Wi-Fi（可做中间人/DNS 劫持）。
- 影响：app container 内任意文件覆盖——覆盖重要文件会造成应用崩溃（DoS），覆盖 hotpatch 文件则代码执行。原文称约 10% 的 iOS 应用可能受此漏洞影响，但满足全部执行条件的 App 较少。

## 触发条件

- 应用使用未修复 `../` 检查的 SSZipArchive/ZipArchive 解压外部来源 zip；
- 应用下载 zip 的传输未加密（或 zip 未加密/未签名），攻击者可替换包；
- 应用使用 JS 热更新引擎（JSPatch 类）且本地脚本明文保存、无完整性校验（代码执行前提）；
- 用户网络路径可控（公共 Wi-Fi 等）。

## 利用步骤

1. 构造恶意 zip：在正常 zip 基础上加入条目名含 `../` 的条目（如 `../../hotpatch/patch.js`），内容为攻击者 JS。
2. 在目标用户所在网络做 DNS 劫持/中间人，把应用下载的 zip 换成恶意 zip。
3. 应用解压 → 文件写到 `Library/Caches/download/../hotpatch/patch.js`，覆盖正常脚本。
4. 应用下次加载 hotpatch 时执行攻击者 JS → 代码执行。

## PoC

无公开 PoC（原文称很多 App 尚未修复，未公布 POC）。

恶意 zip 结构示意（目录穿越条目）：

```text
test.zip
├── normal.txt
└── ../../hotpatch/patch.js      # 解压时写到解压目录之外，覆盖真正 patch.js
```

原文 demo：应用点 “Run Hotpatch” 加载 `Library/Caches/hotpatch/patch.js`（弹窗 “I am using hotpatch”）；点 “Download and Unzip” 下载并解压 zip 后，`hotpatch/patch.js` 被替换（目录里出现 anythingwewant 与 patch.js），再运行即弹 “Your app is pwned!”。

## 变体与关联

- 变体：任何解压不校验条目名的场景（通用 Zip Slip）见 [[web-generic-file-upload-zip-slip-webshell-write]]；Java 侧同类 [[web-java-component-spring-integration-zip-cve-2018-1261-unziptransformer-zipslip]]。
- 关联：Android 侧“更新包 zip 穿越覆写”卡 [[mobile-android-xiaomi-guardprovider-mitm-avl-zip-traversal-overwrite-avast-update-apk]]；本卡是 iOS 第三方解压库 + hotpatch 覆盖。
- 边界：zip 走加密传输/签名、解压库已过滤 `../`、或本地脚本加密并做完整性校验时失效。

## 检测与防御

- **修补解压库**：在解压函数（原文列出的 SSZipArchive `unzipFileAtPath:toDestination:preserveAttributes:overwrite:nestedZipLevel:password:error:delegate:progressHandler:completionHandler:` 系列）对最终解压路径 strPath 检测 `../`，出现即拦截。
- **hotpatch 保护**：传输过程加密，本地加密保存，运行前做完整性校验（原文建议）。
- **检测**：zip 条目名含 `../` 或绝对路径；解压后脚本文件哈希变化；应用以明文 HTTP 下载 zip。
