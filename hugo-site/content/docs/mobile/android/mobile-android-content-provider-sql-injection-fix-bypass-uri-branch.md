---
id: mobile-android-content-provider-sql-injection-fix-bypass-uri-branch
title: Content Provider SQL 注入修复绕过：setProjectionMap 白名单只作用于 ROOT_DIRECTORY 分支，改用 /file/ URI 路径继续 projection 注入
type: scenario
domain: mobile
path: mobile/android
technique: android-provider-projection-injection-uri-branch-fix-bypass
tags:
- android
- content-provider
- sqli
- drozer
- bypass
- patched-version
- nextcloud
- mobile
cve:
- CVE-2019-5454
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
affected_versions: Nextcloud Android 2.0.0.00199（原文漏洞版）；3.0.0.00001（原文修复版，本绕过仍有效）
verification:
  verified_by: V1096
  verified_at: '2026-12-12T23:05:21+08:00'
  notes: 已通读全文并核对图23-30：FileContentProvider exported=true、query将projection/selection直传SQLiteQueryBuilder、漏洞版content://org.nextcloud/可注入SQLITE_MASTER、修复PR仅在ROOT_DIRECTORY且projectionArray非空时setProjectionMap并对空selectionArgs置(?)、修复版换content://org.nextcloud/file/分支仍返回表名列表，与卡片一致；已按原文明确版本设置affected_versions为2.0.0.00199与3.0.0.00001；dedup与Sieve全量注入卡为related非同链，dedup_review成立；无比赛名无来源字段；未复跑drozer。
url: /docs/mobile/android/mobile-android-content-provider-sql-injection-fix-bypass-uri-branch/
draft: false
kb_aliases:
- CVE-2019-5454
- Nextcloud FileContentProvider 注入
- setProjectionMap 绕过
- projection 注入绕过修复
- Drozer provider 注入
- content://org.nextcloud/file/
---

## 一句话结论

导出的 Content Provider 把 `query()` 的 projection/selection 原样传给 `SQLiteQueryBuilder.query` 造成 SQL 注入；官方修复只在 `mUriMatcher.match(uri) == ROOT_DIRECTORY` 的分支里调用 `setProjectionMap()` 做列白名单、并对空 `selectionArgs` 走 `(?)`，但其它 URI 分支仍用原始 projection 拼 SQL——攻击者把查询 URI 从 `content://org.nextcloud/` 换成 `content://org.nextcloud/file/` 即可绕过修复，继续用 `name FROM SQLITE_MASTER WHERE type='table';--` 枚举库表。

## 原理

- **漏洞根因**：`FileContentProvider`（Manifest 中 `exported="true"`）的 `query()` 把外部传入的 `projection`、`selection` 直接交给 `SQLiteQueryBuilder.query(db, projection, selection, ...)`，`projection` 会被拼在 `SELECT` 与 `FROM` 之间；注入 `* FROM SQLITE_MASTER WHERE type='table';--` 可改写整条 SELECT，读取 schema 或其它表。
- **修复方式**：上游 PR 在 `ROOT_DIRECTORY` 分支调用 `SQLiteQueryBuilder.setProjectionMap()` 把合法列名映射成白名单，非法 projection 会报 `Invalid column name`；同时当 `selectionArgs == null` 时把 `selection` 固定为 `(?)`，避免 selection 拼接。
- **绕过点**：白名单只在 `uriMatcher.match(uri) == ROOT_DIRECTORY` 这一条分支设置。Provider 还注册了其它 URI 模式（如 `/file/`、`/file/*` 等），这些分支最终仍调用同一个 `sqQuery.query(db, projection, selection, ...)`，却没有 `setProjectionMap`，因此 projection 注入原样可用。
- **为什么 URI 决定分支**：`UriMatcher` 按 authority/path 前缀匹配；`content://org.nextcloud/` 命中 ROOT_DIRECTORY，`content://org.nextcloud/file/` 命中文件子路径分支。攻击者只需在 authority 后加一段 path，即可从“已修复分支”切到“未修复分支”。
- **影响**：绕过修复后可继续读取 `SQLITE_MASTER` 枚举表、再按表名读取用户数据（文件列表、分享记录、账号等）；该问题对应 CVE-2019-5454 的官方修复不完整。

## 触发条件

- 目标 App 的 Content Provider `exported="true"`，且 query 使用 projection/selection 拼接 SQL（`SQLiteQueryBuilder` 无白名单或白名单覆盖不全）。
- 目标为“已打修复补丁但仍存在未加白名单的 URI 分支”的版本（原文漏洞版 2.0.0.00199，修复版 3.0.0.00001 可被本方法绕过）。
- 测试端具备 Drozer/adb 或可在设备上执行 `content query`（或安装一个调用该 Provider 的 App）。
- Provider 未对调用方做签名/权限校验。

## 利用步骤

1. 反编译目标 APK，确认 `FileContentProvider` 导出、authority 字符串（如 `org.nextcloud`）、`UriMatcher` 注册的各 path 分支，以及哪些分支调用 `setProjectionMap`。
2. 在漏洞版本上验证注入：`run app.provider.query content://org.nextcloud/ --projection "name FROM SQLITE_MASTER WHERE type='table';-- "` 返回表名列表。
3. 在修复版本上复测同一请求，应报 `Invalid column name ...`（白名单生效）。
4. 把 URI 换成未加白名单的分支（如 `content://org.nextcloud/file/`），再次发送同样的 projection 注入；若仍返回表名列表即绕过成功。
5. 按 `SQLITE_MASTER` 返回的表名（`filelist`、`ocshares`、`capabilities` 等）构造查询读取敏感数据。
6. 记录版本、URI、projection 与返回差异，作为“修复不完整”的证据。

## PoC

```text
# Drozer 连接后
run scanner.provider.injection -a com.nextcloud.client

# 漏洞版本：ROOT URI 投影注入
run app.provider.query content://org.nextcloud/ --projection "name FROM SQLITE_MASTER WHERE type='table';-- "

# 修复版本：同一请求被列白名单拦截
# Exception occurred: Invalid column name FROM SQLITE_MASTER WHERE type='table';--

# 绕过：换用未设置 setProjectionMap 的分支
run app.provider.query content://org.nextcloud/file/ --projection "name FROM SQLITE_MASTER WHERE type='table';-- "
```

## 变体与关联

- **同类注入面**：`selection` 未参数化时同样可注入；修复代码对空 `selectionArgs` 用 `(?)` 只是堵住无参场景，带自定义 args 的路径仍需检查。
- **通用内容 Provider projection 注入**见 [[mobile-android-content-provider-projection-sql-injection-sqlite-master]]（另一应用的全量注入与 SQLITE_MASTER 枚举；本卡的独立点是“官方修复分支覆盖不全的绕过”）。
- **其它绕过思路**：大小写/别名/函数包裹的列名、`sortOrder` 注入、`query` 之外的 `insert/update/delete` 拼接、URI 编码差异命中不同 matcher。
- **边界**：修复版本若在所有分支统一设置 projection map 且在 SQLiteQueryBuilder 层绑定参数，本绕过不成立；Provider 未导出时需先获得调用途径。

## 检测与防御

- **检测**：对 Provider 全 URI 分支做注入回归（不止 ROOT）；单元测试覆盖 `setProjectionMap` 在每条分支都生效；代码审计检查 `SQLiteQueryBuilder.query` 的所有调用点。
- **防御**：在进入任何分支前统一校验 projection（白名单）与 selection（绑定参数）；`exported="false"` 或加 signature 权限；升级到已完整修复的版本并回归测试。
