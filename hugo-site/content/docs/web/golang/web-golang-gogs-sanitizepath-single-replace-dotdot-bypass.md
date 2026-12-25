---
id: web-golang-gogs-sanitizepath-single-replace-dotdot-bypass
title: Gogs 上传文件名 SanitizePath 单次 strings.Replace 绕过：非递归删一次 ../ 与 ..\ 后，....//、..././ 之类嵌套序列仍还原出 ../ 继续目录穿越（CVE-2018-20303 首次修复绕过）
type: scenario
domain: web
path: web/golang
technique: gogs-sanitizepath-single-replace-dotdot-bypass
tags:
- gogs
- gitea
- golang
- file-upload
- path-traversal
- filter-bypass
- cve-2018-20303
cve:
- CVE-2018-20303
severity: high
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1380
  verified_at: '2026-12-18T21:48:25+08:00'
  notes: 已对照原文及图02/10核对：SanitizePath=TrimLeft('/')+两次 strings.Replace 删除 ../ 与 ..\、gogs 修复 commit 内容、Go playground 演示与'进行组合就能绕过'均与原文一致；....// 等具体 payload 为卡内按 Go strings.Replace 语义推导并已如实标注原文未贴 payload；原文未给版本号；dedup new，非重复卡。
url: /docs/web/golang/web-golang-gogs-sanitizepath-single-replace-dotdot-bypass/
draft: false
kb_aliases:
- Gogs SanitizePath 绕过
- '....// 绕过 ../'
- strings.Replace 单次替换绕过
- CVE-2018-20303 bypass
- 上传文件名穿越绕过
- Gogs 修复绕过
---

## 一句话结论

Gogs 给 CVE-2018-20303 的首个修复在 `NewUpload` 里对上传文件名调用 `tool.SanitizePath(name)`：`strings.TrimLeft(path, "/")` 后依次 `strings.Replace(path, "../", "", -1)`、`strings.Replace(path, "..\\", "", -1)`。Go 的 `strings.Replace` 只做一次非递归删除：`....//`（删掉中间一个 `../` 后剩下 `../`）或 `..././` 这类嵌套序列经过滤后仍会重新拼出 `../`，上传文件名依旧能穿越；原文称“进行组合就能绕过”并给出 Go playground 演示。

## 原理

- 修复代码（pkg/tool/path.go）：
  ```go
  func SanitizePath(path string) string {
      path = strings.TrimLeft(path, "/")
      path = strings.Replace(path, "../", "", -1)
      path = strings.Replace(path, "..\\", "", -1)
      return path
  }
  ```
- `strings.Replace(s, old, new, -1)` 从左到右扫描、删除匹配后从删除点之后继续，不会回头检查拼接后是否又出现 `../`。
- `....//`：字符为 `. . . . / /`，位置 2–4 是 `../`，删掉后剩下 `. . /`，正好还原成 `../`；`..././` 同理（删掉位置 1 起的 `../` 后剩 `../`）；反斜杠分支 `....\\` 同理。
- 组合两段：`....//....//data` → 每段各还原一个 `../` → `../../data`（三段 `....//....//....//` → `../../../`），于是被过滤的文件名仍能在 `path.Join(dirPath, upload.Name)` 处越出 `dirPath`，回到 CVE-2018-20303 的任意文件写（覆盖 session / 写 hook）。
- 原文只给出修复 commit 对比（`name` → `tool.SanitizePath(name)`、新增 `..\` 替换）、Go playground 链接与“进行组合就能绕过”一句，未贴具体 payload；上面的具体序列按源码与 Go `strings.Replace` 语义推导。

## 触发条件

- 已打上 CVE-2018-20303 首次修复（使用 `SanitizePath`）但未再做规范化后前缀校验的 Gogs/Gitea 版本。
- 攻击者能上传文件并控制上传文件名（`upload.Name` 会被 `SanitizePath` 处理）。
- 与 CVE-2018-20303 相同：可写仓库 + 目标路径对 Web 进程可写。

## 利用步骤

1. 确认目标已含 `SanitizePath`（直接 `../` 被过滤，需换嵌套序列）。
2. 构造嵌套序列文件名：`....//....//<path>`（过滤后 → `../../<path>`）或 `..././..././<path>`；要更深的路径就多叠几段 `....//`。
3. 上传并以该文件名提交变更；`SanitizePath` 输出仍是 `../...`，`path.Join(dirPath, upload.Name)` 照样越出 `dirPath`。
4. 其余步骤同 CVE-2018-20303（覆盖 data/sessions 下自身 session 文件提权 / 写 git hook）。

## PoC

```text
# 修复后 SanitizePath 对嵌套序列的输出（单次 Replace）
"....//....//data/sessions/x"   ->  "../../data/sessions/x"
"....//....//....//"            ->  "../../../"
"..././..././foo"               ->  "../../foo"
```

随后由 `targetPath := path.Join(dirPath, upload.Name)` 拼接 → `com.Copy(tmpPath, targetPath)` 越界写入。

## 变体与关联

- 主漏洞（未修复时的直达利用）：`web-golang-gitea-gogs-cve-2018-20303-upload-repofiles-name-traversal`。
- 单次 replace 绕过的通用原理卡：`web-generic-file-upload-single-replace-dotdot-bypass`、`web-generic-file-inclusion-go-newreplacer-dotdot-doublewrite-bypass`、`web-generic-file-inclusion-singlepass-dotdot-replace-doublewrite-deldir`。
- 变体：`..././`；`....\\`（走 `..\` 替换分支）；URL 编码形式随入口解码时机而定。

## 检测与防御

- 修复：不要用单次字符串替换做路径清理；用 `filepath.Clean` 规范化后校验结果仍在 `dirPath` 前缀内，或直接限制文件名只允许安全字符/`filepath.Base`。
- 检测：上传文件名含 `....//`、`..././`、`....\\` 等嵌套序列；`_upload` 提交后目标路径越出仓库目录。
