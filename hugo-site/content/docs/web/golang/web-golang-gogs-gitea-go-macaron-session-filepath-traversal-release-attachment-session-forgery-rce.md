---
id: web-golang-gogs-gitea-go-macaron-session-filepath-traversal-release-attachment-session-forgery-rce
title: CVE-2018-18925/18926 Gogs/Gitea 会话路径穿越：go-macaron FileProvider 按 sessionid 分段 path.Join 拼文件路径不过滤 ../，release 附件上传伪造 gob session 并在 i_like_gogits cookie 中穿越即登录任意用户（含管理员），可经 git hooks 执行命令
type: scenario
domain: web
path: web/golang
technique: gogs-gitea-go-macaron-session-filepath-traversal-release-upload-session-forgery
tags:
- web
- golang
- gogs
- gitea
- go-macaron
- session
- path-traversal
- session-forgery
- gob
- file-upload
- auth-bypass
- rce
- git-hooks
cve:
- CVE-2018-18925
- CVE-2018-18926
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1402
  verified_at: '2026-12-20T02:44:28+08:00'
  notes: 已对照原文与图01-05核对：go-macaron FileProvider.filepath 与 Read 源码、release 附件 attachments/fid[0]/fid[1]/fid 与 sessions/sid[0]/sid[1]/sid 同处 data 下、../attachments/1/7/<uuid> 穿越、cookie i_like_gogits、Gob session 生成代码（_old_uid/uid/uname）、sockls 登录 Public Profile 截图均与原文一致；git hooks 命令执行原文仅一句带过，卡内已如实注明未展开；原文未给受影响版本区间，未设 affected_versions。
url: /docs/web/golang/web-golang-gogs-gitea-go-macaron-session-filepath-traversal-release-attachment-session-forgery-rce/
draft: false
kb_aliases:
- CVE-2018-18925
- CVE-2018-18926
- Gogs 任意代码执行
- Gitea 任意代码执行
- go-macaron session 路径穿越
- i_like_gogits 伪造
- release 附件 伪造 session
- Gogs sessionid 路径穿越
- FileProvider path.Join sid
- sessionid 任意文件作为 session
---

## 一句话结论

Gogs/Gitea 使用的 go-macaron session 插件对 cookie 里的 sessionid 不做任何过滤，文件型存储 `FileProvider.filepath(sid) = path.Join(rootPath, sid[0], sid[1], sid)` 可被 `../` 穿越到任意文件；由于普通用户可通过仓库 release 功能上传任意内容可控的附件（存放在与 sessions 同级的 `data/attachments/fid[0]/fid[1]/fid`），攻击者用 Go 生成 Gob 编码的伪造 session（`_old_uid`/`uid`/`uname`）上传后，把会话 cookie（Gogs 为 `i_like_gogits`）改成 `../attachments/<fid[0]>/<fid[1]>/<fid>`，服务端即把上传文件当 session 解码并登录任意用户（含管理员），进一步可经仓库 git hooks 执行命令（CVE-2018-18925 / CVE-2018-18926）。

## 原理

- **组件与默认配置**：Gogs 与 Gitea 均使用 go-macaron 作为 Web 框架及其 session 插件；插件的 `Manager.Read(sid string)` 直接 `m.provider.Read(sid)`，对 cookie 传入的 session ID 不做过滤；两者默认配置都用文件保存 session。
- **根因（FileProvider 路径拼接）**：
  - `func (p *FileProvider) filepath(sid string) string { return path.Join(p.rootPath, string(sid[0]), string(sid[1]), sid) }`——用 sid 的前两个字符做两级子目录，再拼上 sid 本身；
  - `Read(sid)` 中 `filename := p.filepath(sid)`，`os.MkdirAll(path.Dir(filename), 0700)`，文件存在则 `os.OpenFile(filename, os.O_RDONLY, 0600)` 否则 `os.Create(filename)`，读全文件内容，非空则 `DecodeGob(data)` 得到 `map[interface{}]interface{}` 并 `NewFileStore(p, sid, kv)`。
  - 因为没有任何 `../`、`/` 过滤，且 `path.Join` 会做路径清理（消除 `.` 并把 `..` 向上解析）：当 sid = `../attachments/1/7/17f4120b-...` 时，`sid[0]='.'`、`sid[1]='.'`，`path.Join(rootPath, ".", ".", "../attachments/...")` 结果为 `rootPath/../attachments/...`；相对 sessions 目录看即 `sessions/././../attachments/1/7/17f4120b-...`，等价于 `data/attachments/1/7/17f4120b-...`——指向攻击者上传的文件。
- **为什么有可控文件可指**：默认配置下 release 附件存放于 `attachments/fid[0]/fid[1]/fid`（fid 是上传生成的 UUID 文件名），session 存放于 `sessions/sid[0]/sid[1]/sid`，而 `sessions` 与 `attachments` 都在同一个 `data` 目录下；每个用户都能创建仓库，并经 release 功能上传任意内容可控的文件（上传后页面 HTML 中 `<a href="/attachments/<uuid>">` 直接暴露附件路径）。
- **伪造 session 内容**：session 文件是 Gob 编码的 `map[interface{}]interface{}`（`DecodeGob`）。用 Go 对 map 的每个 value 先 `gob.Register(v)`，再 `gob.NewEncoder(buf).Encode(obj)`，构造 `{"_old_uid":"1","uid":int64(<uid>),"uname":"<username>"}` 写入文件即可（原文借鉴公开的 Go session 生成代码）。所需的 uid、username 可从目标用户资料页取得：explore 能找到用户仓库，进入用户资料页后 DevTools 网络请求中可见 username（文档名）与 uid（资源文件名）。
- **登录任意账号**：把会话 cookie（Gogs 默认名 `i_like_gogits`）改为 `../attachments/1/7/<fid>`，服务端 `Read(sid)` 按上述路径解析到上传的伪造 session 文件 → `DecodeGob` → 请求身份即为目标用户。原文实测：以普通账号上传伪造 session（测试用户 sockls，uid 由资料页得到）后，改 `i_like_gogits=../attachments/1/7/17f4120b-1a0d-416a-b0b0-def4342ded5b`，即成功以 sockls 登录（Settings → Public Profile 页面可见）。
- **到 RCE**：原文指出“如果通过 explore 找到的用户刚好为管理员用户，则可以使用管理员面板”；并且“通过仓库的 git hook 也可以完成命令执行”——登录管理员后可在仓库设置中配置 git hooks 执行任意命令（原文仅一句带过，未展开具体 hook 设置步骤；该步为 Gogs/Gitea 管理员面板的常见后利用方式）。
- **影响面**：原文 P.S. 指出该影响可扩展到“使用了 go-macaron 框架且存在文件上传的任何一个 Web 应用”，只要其 session 插件为未过滤的 FileProvider 且上传文件与 session 目录存在可穿越的相对路径。

## 触发条件

- 目标为使用 go-macaron session 插件的 Gogs/Gitea（文件型 session 存储的默认配置，未修复 CVE-2018-18925/18926）；
- 攻击者能注册普通账号（可创建仓库并用 release 上传附件），或存在其他能落盘且路径可预测/可知的内容可控上传点；
- 目标用户的 uid/username 可知（explore/用户资料页可查）；
- 能修改会话 cookie（Gogs `i_like_gogits`）为带 `../` 的穿越路径。

## 利用步骤

1. 通过 explore 浏览实例上用户的公开仓库，进入目标用户资料页，从页面/DevTools 网络请求读取 username 与 uid（原文 img/01：红字标注 username 指向文档名 sockls，uid 指向资源文件名）。
2. 用 Go 生成伪造 session：gob 编码 `map[interface{}]interface{}{"_old_uid":"1","uid":int64(<uid>),"uname":"<username>"}`，写入文件（原文 `test.png`）。
3. 以普通账号创建仓库的 release，把该文件作为附件上传（New Release 表单，原文 img/02：0.1 KB test.png）。
4. 在页面 HTML 中取得上传后的附件链接 `<a href="/attachments/17f4120b-1a0d-416a-b0b0-def4342ded5b" ...>`（原文 img/03），得到附件 UUID 文件名。
5. 构造 sessionid：`../attachments/<fid[0]>/<fid[1]>/<fid>`，例如 `../attachments/1/7/17f4120b-1a0d-416a-b0b0-def4342ded5b`（release 附件在 `data/attachments/fid[0]/fid[1]/fid`，session 在 `data/sessions/sid[0]/sid[1]/sid`，两者同处 data 下；sid 前两字符 `..` 使 filepath 解析为 `sessions/././../attachments/1/7/<fid>`）。
6. 修改 cookie `i_like_gogits=../attachments/1/7/17f4120b-1a0d-416a-b0b0-def4342ded5b`（原文 img/04）并访问站点 → 服务端 Read 该文件解码 Gob，按伪造身份登录目标用户（原文 img/05：已登录 sockls 的 Public Profile）。
7. 若目标为管理员：进入管理员面板；在仓库的 git hooks 中写入命令执行（原文仅说明“通过仓库的 git hook 也可以完成命令执行”，未给具体配置细节）。

## PoC

Go 生成 gob 编码的伪造 session（原文代码，字段按目标用户替换）：

```go
package main

import (
    "bytes"
    "encoding/gob"
    "encoding/hex"
    "fmt"
    "io/ioutil"
)

func EncodeGob(obj map[interface{}]interface{}) ([]byte, error) {
    for _, v := range obj {
        gob.Register(v)
    }
    buf := bytes.NewBuffer(nil)
    err := gob.NewEncoder(buf).Encode(obj)
    return buf.Bytes(), err
}

func main() {
    var uid int64 = 1
    obj := map[interface{}]interface{}{"_old_uid": "1", "uid": uid, "uname": "sockls"}
    data, err := EncodeGob(obj)
    if err != nil {
        fmt.Println(err)
    }
    err = ioutil.WriteFile("test.png", data, 0755)
    if err != nil {
        fmt.Println(err)
    }
    edata := hex.EncodeToString(data)
    fmt.Println(edata)
}
```

上传 test.png 到某仓库 release 后，带穿越 session 的请求：

```text
Cookie: i_like_gogits=../attachments/1/7/17f4120b-1a0d-416a-b0b0-def4342ded5b
```

（attachment UUID 来自 release 上传后页面 `/attachments/<uuid>` 链接；uid/uname 来自目标用户资料页。）

## 变体与关联

- **同族已入库卡**：[[web-golang-gob-session-file-forgery-avatar-upload-sessionid-traversal]]（Go 应用 gob 文件 session + sessionid `../` 穿越 + 头像上传伪造 session 的 CTF 变体，session 字段 username/UID、cookie 名 sessionid）；本卡为该类漏洞的真实产品 CVE-2018-18925/18926：go-macaron `FileProvider.filepath` 具体实现（sid[0]/sid[1] 分段 + path.Join）、release 附件上传点、`i_like_gogits` cookie、`_old_uid`/`uid`/`uname` 字段与 git hooks RCE 延伸。
- **其他 Gitea/Gogs 漏洞**：[[web-golang-gitea-cve-2019-11229-mirror-address-crlf-git-config-sshcommand-rce]]、[[web-golang-gitea-gogs-cve-2018-20303-upload-repofiles-name-traversal]]、[[web-golang-gogs-cve-2022-0415-upload-file-tree-path-git-config-sshcommand-rce]]、[[web-golang-gitea-authenticated-rce-cve-2026-60004]]。
- **变体**：上传点可换成其他能落盘且路径可预测的功能；Gitea 的会话 cookie 名与 Gogs 不同；go-macaron session 若配置为内存/cookie 存储则不受影响；若 sid 长度不足 2 或以 `.` 开头时 filepath 的其他解析结果也可按 `path.Join` 规则推算。
- **边界**：需要文件型 session 存储（默认配置）且目标用户 uid/uname 可知；服务端升级修复（校验/过滤 sessionid、只接受服务端生成的随机 ID）后失效。

## 检测与防御

- **检测**：会话 cookie 值含 `../`、`..%2f`、`/` 或不是服务端随机 ID 格式；请求携带形如 `../attachments/...` 的 sessionid；上传附件后紧接的请求把 cookie 指向 `/attachments` 内文件；session 目录外文件被当作 session 读取；审计 release 附件上传中的非图片/非文档二进制（gob 内容）。
- **防御**：升级到修复 CVE-2018-18925/18926 的最新版本；sessionid 只接受服务端生成的随机 ID 并在服务端查表，绝不以用户输入拼路径/文件名；session 存储与上传目录相互隔离（且存储目录不可由上传路径到达）；上传内容做魔数/重编码校验；管理员账号与 git hooks 变更审计。
