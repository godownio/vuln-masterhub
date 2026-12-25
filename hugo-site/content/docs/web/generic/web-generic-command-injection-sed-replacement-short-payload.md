---
id: web-generic-command-injection-sed-replacement-short-payload
title: sed 双引号替换中的命令注入：<6 字符限制下用 $HOME、短反引号命令与 bash $(<file) 读文件
type: scenario
domain: web
path: web/generic
technique: sed-replacement-interpolation-command-injection-short-payload
tags:
- web
- command-injection
- sed
- bash
- command-substitution
- short-payload
- go
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1165
  verified_at: '2026-12-13T15:05:05+08:00'
  notes: 已对照原文及全部 34 张图片核对：图 30/31/33 显示 HOME 变量、反引号 env、反引号 ls 均随 ctf.sh 的 echo 回显，图 34 显示 5 字符反引号读文件 payload 读出带 PAM 符号的 ELF 二进制；修正原卡机制表述——变量展开不会对值再次做命令替换，实际为 sed 把 payload 写进 ctf.sh 后第二阶段 bash 执行，已按两段式写入到执行改写原理与触发条件并同步 staging 卡文件；payload 均不超过 5 字符符合长度小于 6 限制；已确认卡内无出处/活动名称残留；PoC 未本机复跑
url: /docs/web/generic/web-generic-command-injection-sed-replacement-short-payload/
draft: false
kb_aliases:
- sed 替换命令注入
- 5 字符命令注入
- 短 payload 命令注入
- bash $(<file) 读文件
- 双引号内反引号注入
- 参数长度限制绕过
---

## 一句话结论

Go 服务把用户参数作为参数传给 bash 脚本，脚本用 `sed -i "s/.../hello, $name!/"` 把 `$name` 展开进 sed 替换文本、写进随后由 `bash` 执行的 `ctf.sh`——变量展开本身不执行命令，但写入脚本的原始 payload 会在第二阶段随脚本执行被 bash 解析；当入口限制参数长度 `<6` 时，仍可用 `$HOME`（5 字符）、`` `env` ``（5 字符）、`` `ls` ``（4 字符）等短 payload 泄露环境与目录，还可用 `` `<$_` `` 借 bash 的 `$(<file)` 式重定向命令替换在 5 字符内读取 `$_` 指向文件的内容（本例读出一个 ELF 二进制）。

## 原理

- **两段式「写入→执行」**：入口把 `name` 作为独立 argv 传给 `bash ops.sh`，第一步没有 shell 解析；`ops.sh` 的 `sed -i "s/hello.*!/hello, $name!/" "$conf_file"` 只做变量展开——bash 不会对展开结果再做命令替换，反引号、`$()`、`$HOME` 都作为字面文本被 sed 写进 `ctf.sh` 的 echo 行。随后 Go 服务执行 `bash ctf.sh`，写入的 payload 在这一阶段才被 bash 解析执行，输出随 echo 回显到 HTTP 响应。关键前提是「用户输入被写进一个随后会被执行的脚本」，而不是 sed 的双引号本身。
- **长度限制只约束字节数**：入口 `len(username) < 6` 只为短输入执行脚本，但 3–5 个字符足以构成 shell 原语：`$HOME` 直接泄露环境变量值（5 字符）；`` `env` `` 执行 env（5 字符）；`` `ls` `` 执行 ls（4 字符）；`` `id` ``（4 字符）等。
- **`$(<file)` 扩展**：bash 对"只含重定向的命令替换"有特殊优化，`$(<file)` 等价于读取该文件内容（类似 `cat file`），无需调用外部命令。配合 `$_`（bash 中上一条命令的最后一个参数；脚本启动早期为解释器/脚本路径，取值随调用方式而变，本例实测读到一个链接 PAM 的 ELF 二进制），`` `<$_` `` 仅 5 字符就能把 `$_` 指向的文件内容读入 sed 替换文本，最终随脚本回显输出——相当于一个 5 字符的文件读取原语（具体读到的文件需按目标环境的 `$_` 取值实测）。
- **输出外带路径**：payload 原样写进 `ctf.sh` 的 echo 文本，脚本随后执行 `echo hello, <payload>!`，注入命令的输出随 echo 进入 HTTP 响应。

## 触发条件

- 应用把用户输入作为参数传给 shell 脚本，脚本把该值经双引号变量展开写进另一个随后会被执行的脚本/文件（本例 `sed -i` 改写 `ctf.sh`，Go 服务随后 `bash ctf.sh`），payload 在第二阶段脚本执行时才被解析；
- 入口存在长度上限（本例 `<6`），且限制在注入点之前只做长度判断、不做字符白名单；
- 脚本执行后其结果会被回显（本例 sed 修改 ctf.sh，随后执行并返回 stdout）；
- 目标为 bash 时 `$(<file)`、`$_` 可用；其他 shell 需换等长短 payload。

## 利用步骤

1. 参数少而不超过限制即可测：`name=$HOME` → 响应回显 `/home/ctf`，确认变量展开进入 sed 文本。
2. 验证命令替换：`name=`env``、`name=`ls``、`name=`id``（均 ≤5 字符）→ 响应回显 env/目录/身份信息。
3. 读文件：`name=`<$_``（5 字符）→ 响应中带回 `$_` 所指文件的原始内容（本例为一个带 ELF 头与 PAM 符号的二进制；`$_` 的具体取值依赖 bash 启动方式，需按环境实测）。
4. 结合 sed 替换文本的位置，也可注入 `';` 等闭合上下文后拼接更长的第二段（若长度限制放宽或存在二次写入点）。

## PoC

```http
POST /update HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=$HOME
```

```http
POST /update HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=`env`
```

```http
POST /update HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name=`<$_`
```

```text
响应分别回显：hello, /home/ctf!
hello, SHELL=/bin/sh HOSTNAME=... PATH=...!
hello, <ELF 原始字节...>
```

## 变体与关联

- 同类"过滤/长度受限下的命令注入"思路：黑名单用 `$IFS` 与十进制 IP 拼 wget 管道见 [[web-generic-command-injection-longtask-name-blacklist-ifs-decimal-ip-wget-pipe]]；受限字符用 emoji 字典/可打印字符绕过见 [[web-generic-command-injection-emoji-dictionary-printable-filter-bypass]]。
- `$(<file)` 也可用于无回显场景配合重定向写到 Web 目录；`$_` 的具体取值依赖调用方式（bash 参数列表），不同脚本路径需实测调整。
- 若 sed 替换分隔符在注入输出中出现会被截断/报错，此时可换 `$HOME`（无分隔符）或先把内容写到文件再读取。

## 检测与防御

- 不要把用户输入插入 shell 字符串；Go 侧直接构造参数化调用（避免经过 `bash -c`/脚本），文件编辑改用参数化的 sed `-e` 或以程序逻辑替换文本。
- 长度限制不能当安全措施：在入口对参数做字符白名单（禁止反引号、`$()`、`$`、`{}`、`;`、`|` 等），脚本内用 `"$name"` 也不够——插值到 sed 模式/替换文本前必须转义或用 `sed` 的安全拼接方式。
- 日志与检测：参数中出现反引号、`$(`、`$_`、`${` 等 shell 元字符；短参数请求频率异常；脚本执行后回显内容含 env/目录列表/二进制头。
