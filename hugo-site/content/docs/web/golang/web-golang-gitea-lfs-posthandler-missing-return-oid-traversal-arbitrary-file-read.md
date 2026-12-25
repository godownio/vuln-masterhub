---
id: web-golang-gitea-lfs-posthandler-missing-return-oid-traversal-arbitrary-file-read
title: Gitea 1.4.0 LFS 未授权任意文件读取：PostHandler 调 requireAuth 后漏写 return 致匿名可为任意仓库创建 LFS 对象，oid 用 4 个点（....custom/conf/app.ini）经 transformKey 的 filepath.Join 路径穿越读 app.ini 拿 LFS_JWT_SECRET
type: scenario
domain: web
path: web/golang
technique: gitea-lfs-posthandler-missing-return-oid-four-dot-path-traversal-file-read
tags:
- gitea
- golang
- lfs
- path-traversal
- missing-return
- auth-bypass
- arbitrary-file-read
- app-ini
- jwt-secret
- git
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: Gitea 1.4.0（原文标题标注）
verification:
  verified_by: verifier-V1452
  verified_at: '2026-12-21T03:16:05+08:00'
  notes: 已对照原文与截图核对：PostHandler 缺 return、transformKey 4 点 oid 穿越读 app.ini 原理与原文一致；affected_versions 取原文标题标注 Gitea 1.4.0；PoC 请求形态按原文代码整理（原文 PoC 为脚本）。
url: /docs/web/golang/web-golang-gitea-lfs-posthandler-missing-return-oid-traversal-arbitrary-file-read/
draft: false
kb_aliases:
- Gitea 1.4.0 LFS 未授权文件读取
- LFS PostHandler 缺少 return
- Gitea LFS 路径穿越
- transformKey 路径穿越
- '....custom/conf/app.ini'
- LFS_JWT_SECRET 泄露
- Gitea LFS oid 4点穿越
---

## 一句话结论

Gitea 1.4.0 的 LFS（Large File Storage）接口有两处缺陷可串成未授权任意文件读取：上传对象接口的 `PostHandler` 在 `authenticate(...)` 失败后只调了 `requireAuth(ctx)` 却漏写 `return`，函数继续走到 `models.NewLFSMetaObject(...)`，匿名用户即可为任意仓库创建任意 oid 的 LFS 元对象；之后按 oid 取内容的 `getContentHandler` 用 `filepath.Join(s.BasePath, transformKey(oid))` 拼路径，而 `transformKey` 把 oid 前 4 个字符拆成两级目录且不过滤 `..`——把 oid 写成 `....custom/conf/app.ini` 时路径变成 `data/lfs/../../custom/conf/app.ini`，读出服务器上的 app.ini，拿到签发 LFS JWT 的 `LFS_JWT_SECRET`（后续写会话文件→管理员→RCE 的前提）。

## 原理

- **LFS 元对象与 PostHandler**：LFS 协议以 oid 标识对象；`PostHandler` 负责创建 LFS 元对象（`models.NewLFSMetaObject(&models.LFSMetaObject{Oid: rv.Oid, Size: rv.Size, RepositoryID: repository.ID})`），成功返回 202，若对象已存在且内容存在则 200。
- **漏写 return 的鉴权绕过**：`PostHandler` 的权限检查写作 `if !authenticate(ctx, repository, rv.Authorization, true) { requireAuth(ctx) }`——`requireAuth` 只是设置 `WWW-Authenticate` 头和 401 状态，不会中止函数；没有 `return`，即使 `authenticate` 返回 false，代码也会继续执行到创建 LFS 对象。结果是匿名用户可以给任意仓库创建任意 oid 的 LFS 元对象。
- **getContentHandler 取内容的路径**：按 oid 读对象内容的 `getContentHandler` 先检查当前用户能否读该仓库（`authenticate(..., false)`，公开仓库匿名即可读），再调用 `ContentStore.Get(meta)`：`path := filepath.Join(s.BasePath, transformKey(meta.Oid))` 后直接 `os.Open(path)` 返回内容——没有「路径必须在存储目录内」的检查。
- **transformKey 拆分**：`transformKey(key)`：`len(key) < 5` 时原样返回，否则 `filepath.Join(key[0:2], key[2:4], key[4:])`（如 `abcdefgh` → `ab/cd/efgh`）；它只做拆分，不清理 `..`。
- **「4 点」oid 穿越**：oid 取 `....custom/conf/app.ini`：`key[0:2]`=`..`、`key[2:4]`=`..`、`key[4:]`=`custom/conf/app.ini`，`transformKey` 得 `../../custom/conf/app.ini`，与 BasePath（`gitea/data/lfs`）拼接后是 `gitea/data/lfs/../../custom/conf/app.ini`，即 `gitea/custom/conf/app.ini`（原文写作 `gitea\data\lfs\..\..\custom\conf\app.ini`）。
- **为什么读得到**：走到 `ContentStore.Get` 需要该 oid 在仓库里存在 LFS 元对象；正好用上一步漏 return 的漏洞，匿名先 PUT 出 `....custom/conf/app.ini` 这个 oid 的元对象，再 GET 同 oid 的内容，就能打开并读回 app.ini。
- **LFS_JWT_SECRET**：app.ini 的 `[security]` 段保存 `LFS_JWT_SECRET`（原文示例还列出 `INTERNAL_TOKEN`、`SECRET_KEY` 等）；LFS 请求的 `Authorization: Bearer <JWT>` 用它签名校验。知道 secret 后就能自签任意 oid、任意仓库的 LFS JWT，为「用任意 oid 写任意文件」铺路（见下一卡）。

## 触发条件

- Gitea 1.4.0，且 LFS 已开启（`setting.LFS.StartServer` 为真）。
- 目标有一个匿名可读的公开仓库（getContentHandler 的读权限检查 `authenticate(..., false)` 对公开仓库放行）；不需要任何账号凭据。
- app.ini 位于 Gitea 根目录的 `custom/conf/app.ini`（默认布局）；原文按 Windows 路径描述，Linux 下 `..` 语义相同。

## 利用步骤

1. 匿名向目标仓库的 LFS 对象接口发 PUT，oid 设为 `....custom/conf/app.ini`：`PUT /{owner}/{repo}.git/info/lfs/objects/....custom%2fconf%2fapp.ini`；命中 `PostHandler` 的漏 return 分支，为仓库创建该 oid 的 LFS 元对象。
2. 对同一 oid 发 GET：`GET /{owner}/{repo}.git/info/lfs/objects/....custom%2fconf%2fapp.ini` → `getContentHandler` → `ContentStore.Get` → `os.Open("gitea/data/lfs/../../custom/conf/app.ini")`，响应即 app.ini 全文。
3. 读 `[security]` 段的 `LFS_JWT_SECRET`，进入下一阶段（伪造 JWT 写会话文件 → 竞争条件 → 管理员 → git hook RCE）。
4. 原文 PoC 脚本（`gitea_lfs_rce.py`）完成了从读 app.ini 到 RCE 的全流程。

## PoC

原文未贴出这两步的完整请求文本（PoC 为脚本），按原文代码与截图整理的关键请求形态：

```http
PUT /root/test.git/info/lfs/objects/....custom%2fconf%2fapp.ini HTTP/1.1
Host: localhost:3000
Accept: application/vnd.git-lfs
Content-Type: application/vnd.git-lfs
Content-Length: 0

```

```http
GET /root/test.git/info/lfs/objects/....custom%2fconf%2fapp.ini HTTP/1.1
Host: localhost:3000
Accept: application/vnd.git-lfs

```

预期响应为 `gitea\data\lfs\..\..\custom\conf\app.ini` 的内容（原文示例含 `APP_NAME`、`RUN_USER`、`[security]` 的 `INTERNAL_TOKEN`/`INSTALL_LOCK`/`SECRET_KEY`、`[database]` 的 `DB_TYPE`/`PATH` 等；`LFS_JWT_SECRET` 同样在配置文件中）。

## 变体与关联

- 关联：[[web-golang-gitea-lfs-put-tmp-content-length-race-session-forgery-hook-rce]]——同文下一段：用本卡拿到的 LFS_JWT_SECRET 伪造 JWT，经 LFS 写 sessions 目录 + Content-Length 竞争条件伪造管理员会话，建仓设 update git hook 执行命令。
- 关联：[[web-golang-gogs-gitea-go-macaron-session-filepath-traversal-release-attachment-session-forgery-rce]]——同一组件（Gitea go-macaron session）另一条「拿到会话文件→管理员→git hooks」链（CVE-2018-18925/18926：release 附件 + cookie 路径穿越）。
- 关联：[[web-golang-gitea-gogs-cve-2018-20303-upload-repofiles-name-traversal]]——另一条 Gitea/Gogs 上传文件名目录穿越覆盖 session 文件→管理员→git hook RCE。
- 关联：[[web-golang-filepath-join-clean-traversal-misconception]]——filepath.Join/Clean 对 `..` 的清理语义（本卡 transformKey 与 BasePath 拼接依赖它）。
- 变体：同一 4 点手法可读 Gitea 根目录下的其他文件（如其他配置、sessions 文件）；取内容是否成功取决于 getContentHandler 的公开仓库读权限检查。

## 检测与防御

- 检测：LFS 对象 URL 里的 oid 出现 `....`、`..`、`%2e`、`%2f`/`\` 等异常；同一 oid 先 PUT 创建元对象后立即 GET 取内容，且响应体积/类型不像 LFS 对象（如 ini 文本）；oid 不是 64 位 sha256 十六进制（正常 LFS oid 是内容 sha256）。
- 检测：匿名请求对私有/不存在的仓库也在 PostHandler 得到 202 响应；app.ini 被读取之后出现带 `Authorization: Bearer` 的 LFS 写请求（伪造 JWT 的迹象）。
- 防御：升级到修复后的 Gitea 版本（PostHandler 补 return、LFS oid 校验与路径越界检查）；oid 必须匹配 `^[0-9a-f]{64}$`；transformKey 结果用 filepath.Rel/前缀校验确保仍在存储目录内；匿名 LFS 请求不应能创建元对象；保护 app.ini 权限并在泄露后轮换 LFS_JWT_SECRET。
