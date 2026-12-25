---
id: web-golang-gitea-lfs-put-tmp-content-length-race-session-forgery-hook-rce
title: Gitea 1.4.0 LFS 竞争条件伪造管理员会话到 RCE：用 LFS_JWT_SECRET 伪造 JWT，oid 指向 data/sessions 目录让 LFS Put 写出 .tmp 会话文件，Content-Length 虚报 150000 卡住 Put 使 defer 未删、i_like_gitea cookie 读到伪造管理员会话，建仓设 update git hook 执行命令
type: scenario
domain: web
path: web/golang
technique: gitea-lfs-put-tmp-content-length-race-session-file-forgery-git-hook-rce
tags:
- gitea
- golang
- lfs
- jwt-forgery
- session-forgery
- race-condition
- content-length
- arbitrary-file-write
- git-hooks
- rce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: Gitea 1.4.0（原文标题标注）
verification:
  verified_by: verifier-V1452
  verified_at: '2026-12-21T03:16:10+08:00'
  notes: 已对照原文与全部截图核对：Content-Length 150000 竞争条件使 defer 未删 .tmp 会话文件、git hook 执行路径与原文一致；affected_versions 取原文标题标注 Gitea 1.4.0；伪造会话序列化格式原文未展开（卡内已注明）。
url: /docs/web/golang/web-golang-gitea-lfs-put-tmp-content-length-race-session-forgery-hook-rce/
draft: false
kb_aliases:
- Gitea LFS 竞争条件
- Gitea 会话文件伪造
- Gitea LFS 写任意文件
- LFS_JWT_SECRET 伪造 JWT
- i_like_gitea
- Gitea Content-Length 竞争
- Gitea git hook RCE
- Gitea 1.4.0 未授权 RCE
---

## 一句话结论

拿到 app.ini 里的 `LFS_JWT_SECRET` 后，可以自签 LFS 的 Bearer JWT，把 LFS 对象 oid 写成 `....data/sessions/<sid[0]>/<sid[1]>/<sid>` 让 `ContentStore.Put` 的路径穿越到 `data/sessions` 目录、把伪造的管理员会话内容写成 `<sid>.tmp`（LFS 保存文件与读取文件的路径算法相同，仅多 `.tmp` 后缀，正好是会话读取的文件名）；由于 Put 的 `defer` 在函数返回时会立刻删掉该文件，攻击者把请求头 `Content-Length` 虚报成远大于实际发送的字节数（截图 150000，只发十几字节如 `test_session`），服务端写完已收数据后就阻塞在「收满 Content-Length」的读请求体上，Put 不返回、.tmp 文件多存活几秒；窗口内带 `Cookie: i_like_gitea=<sid>` 发请求，服务器读该会话文件把攻击者当成管理员；随后管理员新建仓库、在 Settings → Git Hooks 把 `update` hook 改成执行命令，再 `git push` 触发 hook 即完成远程代码执行。

## 原理

- **伪造 LFS JWT**：LFS 请求的 `Authorization: Bearer <JWT>` 用 app.ini `[security]` 里的 `LFS_JWT_SECRET` 签名（截图 JWT 头 `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`，即 HS256）。知道 secret 后就能签发服务器认可的 JWT，从而「随心所欲地使用任意 oid 将任意文件发送到任意存储库」。
- **Put 与 Get 同路径、只多 .tmp**：`ContentStore.Put(meta, r)` 和 `Get` 一样用 `path := filepath.Join(s.BasePath, transformKey(meta.Oid))` 计算路径，但写入的文件名是 `tmpPath := path + ".tmp"`（并 `os.MkdirAll(dir, 0750)`）。所以 oid 写成 `....data/sessions/1/1/11customsession`（4 点 + `data/sessions/<sid[0]>/<sid[1]>/<sid>`）时，Put 目标即 `gitea/data/lfs/../../data/sessions/1/1/11customsession.tmp` = `gitea/data/sessions/1/1/11customsession.tmp`。
- **会话文件就是 .tmp**：Gitea 的会话 cookie 名为 `i_like_gitea`；服务器按 cookie 值到 sessions 目录找会话文件、读取其中保存的当前用户信息。LFS Put 写出的 `.tmp` 文件（oid 指向的 sid 会话文件）在磁盘上存在期间，就能被会话读取当作登录态——原文的解释是：保存文件的函数与下载文件的函数工作原理完全相同，只有一个不同点，正在创建的文件名会加上 `.tmp`。
- **defer 删除**：Put 用 `defer` 在函数返回时把创建的文件删掉（原文用 defer.go 的 hello/world 示例说明 defer 在函数返回后才执行）。正常传完内容，.tmp 立刻消失，所以不能靠普通上传直接写会话。
- **Content-Length 竞争条件**：`Content-Length` 头告诉服务器打算传多少数据；服务器收到数据就立即写入文件，但读请求体的函数会等到已收字节数等于 Content-Length 才返回。把 Content-Length 设成很大的数（截图 150000）而只发少量数据（`test_session`），服务端写完这些字节后会阻塞等待剩余部分——Put 不返回、defer 不删文件，.tmp 在磁盘上多存活几秒；这点时间已够用 `Cookie: i_like_gitea=<sid>` 发请求，让服务器把它读成管理员会话。
- **管理员 → git hook RCE**：只有管理员才有权修改仓库的 Git Hooks。以管理员会话新建仓库，进 Settings → Git Hooks，把 `update` hook 设为 `#!/bin/sh` + `whoami > objects/info/exploit`；向该仓库 `git push` 任意改动时 Git 执行 update hook，命令输出写进仓库的 `objects/info/exploit`，再访问 `http://<host>/<owner>/<repo>/objects/info/exploit` 下载结果。原文总结：没有登录名和密码，照样能在远程服务器上执行代码。

## 触发条件

- Gitea 1.4.0 且 LFS 开启；
- 已通过上一卡（LFS 缺 return + oid 4 点路径穿越）从 app.ini 拿到 `LFS_JWT_SECRET`；
- 能发「声明大 Content-Length、只发少量数据并保持连接」的 HTTP 请求（原文用 Burp 或脚本）；
- 自选会话 sid 并使其与 oid 的分层目录匹配（如 sid `11customsession` → `sessions/1/1/11customsession`）；准备好 Gitea 能解析的伪造管理员会话内容（会话序列化格式原文未展开，见关联卡 go-macaron gob 会话）。

## 利用步骤

1. 用 `LFS_JWT_SECRET` 签发 HS256 JWT，作为 `Authorization: Bearer <token>`。
2. 选定 sid（如 `11customsession`），构造 oid：`....data/sessions/1/1/11customsession`。
3. 发 PUT：`PUT /{owner}/{repo}.git/info/lfs/objects/....data%2fsessions%2f1%2f1%2f11customsession`，头带 `Content-Type: application/vnd.git-lfs`、`Authorization: Bearer <token>`、`Content-Length: 150000`，请求体只放伪造会话内容（十几字节，原文示例 `test_session`）——服务端写盘后阻塞等剩余数据，连接保持不结束。
4. 窗口内带 `Cookie: i_like_gitea=11customsession` 访问站点：服务器读取 `data/sessions/1/1/11customsession.tmp` 作为会话，请求身份变为伪造的管理员。
5. 以管理员身份新建仓库，进 Settings → Git Hooks，把 `update` hook 设为 `#!/bin/sh` + `whoami > objects/info/exploit`。
6. 本地向该仓库 `git push` 新提交（如添加一个文件），Git 在服务端执行 update hook。
7. 访问 `http://localhost:3000/root/test/objects/info/exploit` 读取命令输出（原文用 `whoami` 演示）；把命令换成任意指令即 RCE。

## PoC

原文截图中的关键请求（Burp）：

```http
PUT /root/test.git/info/lfs/objects/....data%2fsessions%2f1%2f1%2f1session HTTP/1.1
Host: localhost:3000
Pragma: no-cache
Cache-Control: no-cache
Accept: application/vnd.git-lfs
Content-Type: application/vnd.git-lfs
Authorization: Bearer <用 LFS_JWT_SECRET 签的 HS256 JWT>
Accept-Language: pl-PL,pl;q=0.9,en-US;q=0.8,en;q=0.7
Connection: close
Content-Length: 150000

test_session
```

- `Content-Length: 150000` 是虚报；实际 body 只有 `test_session` 等十几字节，连接保持不关，服务端会卡在等剩余数据。
- 同一时间用 `Cookie: i_like_gitea=<sid>` 发请求即可命中伪造会话。

update hook（Gitea 仓库 Settings → Git Hooks 的 `update`）：

```sh
#!/bin/sh
whoami > objects/info/exploit
```

之后 `git push` 触发，访问 `http://localhost:3000/root/test/objects/info/exploit` 查看输出。

## 变体与关联

- 关联：[[web-golang-gitea-lfs-posthandler-missing-return-oid-traversal-arbitrary-file-read]]——同文前一卡：PostHandler 缺 return 匿名建 LFS 对象 + 4 点 oid 穿越读 app.ini 拿 LFS_JWT_SECRET，是本卡的前提。
- 关联：[[web-golang-gogs-gitea-go-macaron-session-filepath-traversal-release-attachment-session-forgery-rce]]——同组件的会话伪造卡（CVE-2018-18925/18926）：release 附件上传 gob 会话 + cookie 路径穿越，给出 gob 会话内容（uid/uname）的构造方法，可与本卡 LFS 写会话互补。
- 关联：[[web-golang-gitea-gogs-cve-2018-20303-upload-repofiles-name-traversal]]——上传文件名目录穿越覆盖自身 session 文件→管理员→git hook RCE（另一条拿会话文件的路径）。
- 关联：[[web-golang-gitea-cve-2019-11229-mirror-address-crlf-git-config-sshcommand-rce]]——同为 Gitea 仓库配置滥用（.git/config core.sshCommand）到 RCE 的路线。
- 变体：Content-Length 虚报拉长 defer 删除窗口的竞争条件不限于 LFS——任何「先写临时文件、defer 清理、按 Content-Length 阻塞读 body」的 Go 处理函数都有同类窗口。
- 边界：本卡依赖上一卡拿到 LFS_JWT_SECRET；原文未展开伪造会话文件的具体序列化格式（Gitea 1.4.0 的 go-macaron 文件会话为 gob 编码）；原文示例用 `localhost:3000` 与 `/root/test` 仓库演示。

## 检测与防御

- 检测：LFS 请求的 oid 含 `..`/`%2e`/`%2f` 或指向 `data/sessions` 等非对象路径；oid 不是 64 位 sha256 hex；请求 `Content-Length` 远大于实际发送并长时间挂起（慢速 PUT/POST）；带 `Authorization: Bearer` 的 LFS 写请求紧跟在 app.ini 读取之后。
- 检测：`i_like_gitea` cookie 对应的会话文件名与 LFS 上传 oid 路径重合；sessions 目录出现非正常来源的 .tmp 写入（结合 HTTP 访问日志定位）。
- 检测：仓库 Settings 的 Git Hooks 被修改（update/pre-receive/post-receive 内容变化）；新建仓库后紧跟 git push 与 hook 执行；关注 gitea 进程派生 `sh`/`git` 等子进程（如 `whoami > objects/info/exploit`）。
- 防御：升级到修复后的 Gitea 版本（PostHandler 补 return、oid 校验为 sha256、路径越界检查）；限制/轮换 LFS_JWT_SECRET；对 LFS 上传设置请求体读取超时与大小限制（压缩慢速请求窗口）；及时更新 Gitea。
