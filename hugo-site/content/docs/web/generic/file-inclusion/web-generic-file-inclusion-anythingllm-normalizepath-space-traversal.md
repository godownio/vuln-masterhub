---
id: web-generic-file-inclusion-anythingllm-normalizepath-space-traversal
title: AnythingLLM normalizePath 空格穿插绕过：../ ../anythingllm.db 经 /api/system/logo 读库文件、remove-logo 删除文件（CVE-2024-5211）
type: scenario
domain: web
path: web/generic/file-inclusion
technique: anythingllm-normalizepath-space-traversal
tags:
- anythingllm
- path-traversal
- file-read
- file-delete
- normalizePath
- ai-app
- cve-2024-5211
cve:
- CVE-2024-5211
severity: high
confidence: low
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:11:41+08:00'
  notes: 已对照原文与图10核对：CVE-2024-5211，normalizePath 对连续 ../../../../to/path 剥离为 to/path，空格穿插 ../ ../anythingllm.db 返回 ../anythingllm.db；/api/system/logo 的 logo_filename 经 determineLogoFilepath 以 /app/server/storage/assets 为 basePath 解析读取 anythingllm.db，/api/system/remove-logo 删除文件；图10 修复为 normalize 前 replace(/\s/g,-)。核对时修正了 PoC 中空格 URL 编码位置：原文 payload 的空格在 ../ 斜杠之后，应为 ../%20../anythingllm.db（原写 ..%20/..%20/ 会变成名为 ..空格 的普通目录段无法穿越），knowledge 与 staging 两处均已改。原文未给请求/响应截图且接口鉴权边界未明，confidence=low 合理；未标版本故未设 affected_versions。
url: /docs/web/generic/file-inclusion/web-generic-file-inclusion-anythingllm-normalizepath-space-traversal/
draft: false
kb_aliases:
- AnythingLLM CVE-2024-5211
- normalizePath 绕过
- logo_filename 路径遍历
- 空格穿插 ../
- /api/system/logo 任意文件读取
- /api/system/remove-logo 任意文件删除
---

## 一句话结论

AnythingLLM 的 `normalizePath()` 试图通过剥离 `../` 防御路径遍历：对 `../../../../to/path` 这类连续前缀会全部剥离成 `to/path`，但在 `../` 序列之间插入空格（如 `../ ../anythingllm.db`）后只剥离部分前缀，函数返回仍含 `../` 的路径；把该值作为 `logo_filename` 传给 `/api/system/logo`，`determineLogoFilepath()` 以 `/app/server/storage/assets` 为 basePath 解析后落到 `/app/server/storage/anythingllm.db`，响应即返回 SQLite 数据库内容；同一参数经 `/api/system/remove-logo` 可删除目标文件（CVE-2024-5211）。

## 原理

- **normalizePath 的防御假设**：函数按 `/` 切分路径段、丢弃 `..` 段并重新拼接，使结果不能逃出约定目录；面对全由 `../` 组成的前缀时，所有 `..` 都被丢弃，得到看似安全的相对路径。
- **空格的绕过**：路径段匹配是字面量判断，`" .."`（带空格）不等于 `".."`，不会被当作回溯段剥离，于是部分 `../`（含空格版本）保留在结果里；拼接回字符串后仍具备向上跳目录的能力，绕过了“已净化”的假设。
- **落地到文件接口**：`determineLogoFilepath()` 以 `/app/server/storage/assets` 为 basePath，把用户可控的 `logo_filename` 拼上并解析；`/api/system/logo` 通过 `fetchLogo` 返回该路径文件内容，因此请求可以把 `logo_filename` 设成指向 `anythingllm.db` 的相对路径，读回整个数据库（内含内部通信密钥、用户与配置数据）。
- **删除/覆盖**：`/api/system/remove-logo` 使用同一路径解析逻辑执行删除（及可能的覆盖写），可删除 `anythingllm.db`、`storage` 下 `.env`/通信密钥等关键文件，导致应用被接管或拒绝服务。
- **为什么有效**：净化函数被当作唯一安全边界，但其实现只做一次字符串级处理，未在解析后校验“最终路径仍在 basePath 之下”（realpath 前缀校验）；攻击面是任何接受文件名/路径并按 basePath 拼接的接口。
- **边界**：原文对绕过 payload 的文字表述为 `../ ../to/path`（`../` 与 `../` 之间含空格），与常见排版可能不一致；仓库版本未标注，原文未给出请求/响应截图验证。

## 触发条件

- 目标为存在 CVE-2024-5211 的 AnythingLLM 部署，且 `storage` 目录下存在 `anythingllm.db`、`.env`、内部通信密钥等敏感文件。
- 攻击者能访问 `/api/system/logo` 与 `/api/system/remove-logo`（原文表述为具备相应接口访问权限/管理员场景；接口鉴权边界需按版本确认）。
- 净化函数仍沿用有缺陷的 `normalizePath()` 实现，未加 realpath 前缀校验。
- 需要读取或删除的路径可通过相对路径从 basePath 逃逸一层或多层到达。

## 利用步骤

1. 确认目标 AnythingLLM 版本与接口：访问 `/api/system/logo`，观察是否按 `logo_filename` 返回文件内容。
2. 构造绕过路径：在 `../` 序列之间插入空格（原文示例 `../ ../anythingllm.db`，空格紧跟前一个 `../` 的斜杠之后），必要时 URL 编码空格（`%20`）；先以不存在的文件名验证返回差异。
3. 将 `logo_filename` 指向 `anythingllm.db`（或在 `../` 后继续拼接 `.env`、storage 下密钥文件名），发送 GET `/api/system/logo`，从响应体读取文件内容（SQLite 文件头 `SQLite format 3` 可确认）。
4. 删除验证：对 `/api/system/remove-logo` 传入同一路径参数，观察目标文件消失/应用报错；只读评估时避免执行删除。
5. 记录绕过 payload、响应差异与可读取的文件清单，评估数据库中的凭证/密钥泄露面。

## PoC

无完整可执行 PoC（原文未给请求/响应样例）。攻击路径示意（路径写法按原文文字整理，空格需 URL 编码为 `%20`）：

```text
GET /api/system/logo?logo_filename=../%20../anythingllm.db HTTP/1.1
Host: <target>

basePath = /app/server/storage/assets
解析结果 ≈ /app/server/storage/anythingllm.db  → 响应返回数据库内容

GET /api/system/remove-logo?logo_filename=../%20../<file>   → 删除目标文件
```

说明：payload 按原文“`../ ../anythingllm.db`”整理——空格紧跟前一个 `../` 的斜杠之后（即 `../%20../`）；若把空格错放在斜杠前（`..%20/`），会变成名为 “.. ” 的普通目录段而不再穿越。原文未展示可直接复现的请求；使用前需按目标版本核对接口方法与参数名。

## 变体与关联

- 变体：其他“按 basePath 拼接文件名”的接口（下载、预览、删除、上传落盘）都可能复用同类 `..` 变体；绕过字符可换成重复斜杠、`.`/空格混合、Unicode 变体等。
- 关联：`[[web-generic-file-inclusion-baijiacms-file-delete-path-traversal-unlink]]`、`[[web-python-framework-h3blog-download-path-traversal-file-read-delete]]`（同为路径遍历读/删文件，但本卡核心是 normalizePath 空格绕过）；`[[ai-security-agent-security-deepchat-mermaid-xss-ipc-filepresenter-path-traversal]]`（AI 应用内路径处理缺陷的同类案例）。
- 边界：原文为组件漏洞摘要，未给出 PoC 与验证截图；接口是否需要认证及成功率需按具体版本确认；修复版本未在原文标注。

## 检测与防御

- 检测：请求参数中出现含空格/编码空格的 `..` 序列、`%20..%20`、重复 `../`；`/api/system/logo` 请求返回非图片内容（`SQLite format 3`、`.env` 键值等）。
- 防御：净化后对最终路径做 `realpath`/`resolve` 并校验仍位于 basePath 之下；拒绝文件名中的路径分隔符或改用 `basename`；接口强制鉴权与最小权限；升级到修复版本。
- 响应：发现异常后轮换数据库内/`.env` 中的密钥、恢复被删文件、审计日志中 `logo_filename` 参数记录，排查应用是否被接管。
