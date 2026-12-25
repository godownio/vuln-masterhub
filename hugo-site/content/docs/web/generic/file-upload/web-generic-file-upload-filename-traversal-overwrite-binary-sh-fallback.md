---
id: web-generic-file-upload-filename-traversal-overwrite-binary-sh-fallback
title: 上传文件名路径遍历覆写系统可执行文件：保留执行位 + sh 对非 ELF 文本的回退解释执行（应用 shell 按命令名调用时触发）
type: scenario
domain: web
path: web/generic/file-upload
technique: upload-filename-traversal-overwrite-binary-sh-enoexec-fallback
tags:
- file-upload
- path-traversal
- arbitrary-file-write
- filename
- binary-overwrite
- shell
- enoexec
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1108
  verified_at: '2026-12-13T02:45:39+08:00'
  notes: 已对照原文臭皮的网站源码与图03/04/05核对；filename穿越../../bin/ls覆写保留执行位、shell=True按名调用触发ENOEXEC文本回退，dir /后/list返回根目录列表与截图一致；前置路径遍历与MAC种子PRNG以引用形式保留，未复现
url: /docs/web/generic/file-upload/web-generic-file-upload-filename-traversal-overwrite-binary-sh-fallback/
draft: false
kb_aliases:
- filename 穿越覆盖 /bin/ls
- 覆盖系统命令 RCE
- sh ENOEXEC 回退解释
- 上传覆盖可执行文件
- 保留权限位覆写命令
---

## 一句话结论

当上传接口把客户端文件名直接拼到上传目录之后（`open('./static/' + filename,'wb')`）且不清理 `../` 时，可用形如 `../../../../../../bin/ls` 的文件名把任意已有文件覆写；对已存在的可执行文件用 `open(...,'wb')` 覆写只截断内容、不改变 inode 与权限位（保留 0755），把内容写成不带 shebang 的 shell 命令；当应用随后用 `subprocess.run("ls ...", shell=True)` 之类按命令名调用该程序时，`execve` 因文本格式返回 `ENOEXEC`，POSIX shell 会回退为按 shell 脚本解释执行该文件，从而以 Web 进程权限执行上传内容。

## 原理

- **文件名参与路径拼接**：multipart 每个 part 的 `filename` 完全由客户端控制，服务端若直接 `'./static/' + file.filename` 拼接并 `open(...,'wb')`，`../` 序列不会被清理，可实现目录穿越写入任意绝对路径。
- **覆写已存在文件保留权限位**：以写模式打开已存在的文件只是截断其内容，inode 与 mode 不变；因此覆盖 `/bin/ls` 这类 0755 的已有可执行文件后，文件仍是可执行位。若目标文件不存在，新建文件按 umask 得到 0644，不能执行——本手法因此必须选“已存在且会被执行的”文件。
- **shell 的非 ELF 回退**：`subprocess.run(cmd, shell=True)` 实际执行 `/bin/sh -c cmd`；shell 按 `PATH` 解析出命令路径后 `execve`。若文件是纯文本（无 shebang、非 ELF），`execve` 返回 `ENOEXEC`；POSIX shell（dash/bash）此时会把该文件当作 shell 脚本解释执行，而不是报错退出。于是覆写内容直接成为命令（本例内容 `dir /`，等价列出根目录）。
- **为什么应用会“自触发”**：同一应用后续功能以命令名调用该程序（如 `/list` 路由执行 `ls ./static`），覆盖后无需重启或诱导管理员操作，访问该路由即执行。
- **完整前置链示例**：本例先通过静态路由路径遍历（aiohttp `add_static(follow_symlinks=True)`）读源码与 `/sys/class/net/eth0/address`，用 `uuid.getnode()`（MAC）作 `random.seed` 预测随机生成的管理员密码登录；之后才有上传权限。此部分可换成任意获取到的管理员会话。
- **为什么比普通“上传 webshell”更隐蔽**：落点不是 Web 目录里的新文件，而是系统已有可执行文件；从文件列表/扩展名白名单看没有可疑新 webshell，直到该命令被再次调用。

## 触发条件

- 上传保存路径 = 上传目录 + 客户端文件名直接拼接，未过滤 `../`（或可用编码/双写绕过）。
- 应用进程对目标系统可执行文件有写权限（容器内以 root 运行 Web 服务时常见；非 root 进程通常只能覆写自己拥有的文件）。
- 应用在后续请求中用 shell 方式（`shell=True`、`system()`、反引号等）按命令名调用该文件；直接 `execve` 或 `subprocess` 列表参数形式不经过 shell，不触发本回退。
- 目标文件已存在且带执行位。

## 利用步骤

1. 读源码/黑盒确认上传落盘逻辑：`'./static/' + filename` 直接拼接、无 `basename`/`..` 过滤，且落盘目录之外可写。
2. 取得可走上传功能的前提（本例用路径遍历读源码与 MAC、预测 PRNG 口令登录；或用其他方式拿到会话）。
3. 选定“应用后续会按命令名调用”的已有可执行文件（如 `/bin/ls`、`/usr/bin/dir`），确认进程有写权限。
4. 构造 multipart 上传：`filename="../../../../../../bin/ls"`，内容为不带 shebang 的 shell 命令（如 `dir /`；也可用编译出的 ELF 覆盖，更不依赖回退行为）。
5. 访问应用调用该命令的功能（如 `/list`），输出即证明命令已以 Web 用户身份执行；如需回显数据，命令可重定向到可读路径（如 `cat /flag > /tmp/o`）。
6. 需要持久化时，把目标换成应用启动脚本/定时任务脚本（若可写），或用命令直接反弹 shell。

## PoC

```http
POST /upload HTTP/1.1
Host: target
Cookie: <admin session>

------WebKitFormBoundaryX
Content-Disposition: form-data; name="file"; filename="../../../../../../bin/ls"
Content-Type: application/octet-stream

dir /
------WebKitFormBoundaryX--
```

```text
# 访问 GET /list（应用执行 subprocess.run("ls ./static", shell=True)）
# 返回 static目录下存在文件
# <目录列表实际为 / 的根目录内容>  -> 覆写生效、命令执行
```

## 变体与关联

- 目标变体：覆盖 `/usr/bin/dir`、`/bin/ps`、监控脚本、cron 脚本或应用自己的启动/包装脚本；只要同一进程后续会经 shell 调用它即可。
- 回退变体：Linux 上 dash/bash 均对 `ENOEXEC` 文本回退解释；Windows 下不存在该回退，但可用 `filename` 遍历覆盖 `.bat`/启动脚本。
- 内容变体：上传编译好的 ELF（C 程序）覆盖，不依赖解释器回退，但文件仍必须是已存在且可执行的覆写目标。
- 关联：路径遍历读取为本链提供源码与种子，见 [[web-python-framework-aiohttp-add-static-follow-symlinks-path-traversal]]；MAC 种子预测见 [[web-python-framework-flask-secret-key-getnode-prng-predict]]。
- 与 [[web-generic-file-upload-gestioip-upload-cgi-filename-overwrite-webshell]] 的区别：该卡落盘名不允许 `/`、覆盖的是 Web 目录内会被 CGI 解释的脚本；本卡靠 `../` 穿越到系统目录、覆盖已有可执行文件并依赖 shell 的 ENOEXEC 回退，触发面在应用后续命令调用。
- 与 [[web-generic-file-upload-shishuocms-getcontenttype-original-filename-tomcat-bin]] 的区别：该卡只写到工作目录 bin、RCE 为未验证推断；本卡是已验证的任意路径覆写+执行。
- 同一 ENOEXEC 回退机制在 sudo 提权场景的另一种利用（授权程序输出覆盖 + 相对路径命令）见 [[pentest-privilege-escalation-sudo-output-overwrite-enoexec-relative-command]]：本卡是 Web 上传任意写 + 按名调用系统命令，二者触达路径不同。
- 边界：文件系统只读（容器 `ro` 挂载、immutable 属性）、Web 进程非 root/无写权限、`noexec` 挂载、或应用调用不经 shell 时失效。

## 检测与防御

- 上传落盘文件名由服务端生成（随机 UUID + 固定扩展名），绝不使用客户端 `filename` 参与路径拼接；保存前做 `basename` 并拒绝含 `/`、`\`、`..` 的文件名。
- 上传目录使用绝对路径并置于 Web 根/系统目录之外；应用进程以非 root 运行，系统目录只读挂载（`/bin`、`/usr/bin`、`/etc` 只读）。
- 避免 `shell=True`/`system()` 按名调用命令；用绝对路径+参数列表形式执行，并在启动时校验二进制 hash。
- 检测：上传请求的 `filename`/`Content-Disposition` 中出现 `../`、绝对路径、系统命令名（`ls`、`dir`、`ps`）；系统可执行文件 mtime/hash 变化（如 /bin/ls 被修改）；文件完整性监控告警；应用访问日志中上传后紧跟对命令调用路由的请求。
