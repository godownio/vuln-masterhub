---
id: iot-wd-pr4100-login-mgr-cgi-preauth-stack-overflow-rce
title: Western Digital My Cloud Pro PR4100 login_mgr.cgi 认证前栈溢出 RCE：base64decode 越界写使 NUL 终止符后移到缓冲区外，传播到 check_login 的 strcpy 溢出，借 lea rsp/call system 复合 gadget 栈迁移执行命令
type: scenario
domain: iot
path: iot
technique: base64-oob-nul-migration-strcpy-stack-overflow-stack-pivot-system
tags:
- iot
- nas
- western-digital
- stack-overflow
- strcpy
- base64
- null-terminator
- stack-pivot
- rop
- x86-64
- pre-auth
- rce
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
affected_versions: '>= 2.31.204，< 5.04.114（5.04.114 修复）'
verification:
  verified_by: verifier-V946
  verified_at: '2026-11-18T02:54:45+08:00'
  notes: 已对照原文与栈布局图(img/01)核对：base64decode 越界写+NUL 后移→check_login strcpy 溢出→0x4039B7 复合 gadget(lea rdi,[rsp];call system;lea rsp,[rsp+0x108];retn)栈迁移链与原文一致；affected_versions 原文明确(2.31.204 起、5.04.114 修复)；medium 合理——作者无固件未调试，利用偏移未实测，PoC 仅请求骨架；原文无 CVE，cve 留空正确。
url: /docs/iot/iot-wd-pr4100-login-mgr-cgi-preauth-stack-overflow-rce/
draft: false
kb_aliases:
- WD My Cloud PR4100 RCE
- My Cloud Pro 认证前 RCE
- login_mgr.cgi 栈溢出
- cgi_api.php 鉴权分发
- base64decode 越界写
- NUL 终止符后移
- 栈迁移 system
---

## 一句话结论

Western Digital My Cloud Pro 系列 PR4100 NAS 的 Apache `mod_rewrite` 规则把外部 `xx.cgi` 请求交给 `cgi_api.php` 做鉴权分发，而认证前放行的 `login_mgr.cgi` 在 `cmd=wd_login` 分支中先用 `base64decode` 把最多 256 字节的 `pwd` 解码进仅 64 字节的 `pwd_decoded` 栈缓冲区（越界写，最多 192 字节），又不保证在 64 字节内补 NUL；`pwd_decoded` 随后作为 C 字符串传给 `check_login` 里的 `strcpy(password_copy_input, pwd_decoded)`，字符串实际长度超过 `password_copy_input` 到返回地址的 120 字节，一次 `strcpy` 即覆盖 `check_login` 的返回地址。64 位非 PIE 程序受 `strcpy` 的 NUL 截断限制只能写一个 gadget 地址，但 `lea rdi,[rsp]; call system; lea rsp,[rsp+0x108]; retn` 复合 gadget 可把栈迁移到 `wd_login` 栈上完全受控（base64 解码输出不受 NUL 限制）的 `pwd_decoded` 缓冲区，第二次跳转时以 `rdi` 指向攻击者命令字符串调用 `system`，实现认证前 root RCE。

## 原理

- **攻击面定位**：固件 Web 服务为 Apache。`alias.conf` 中 `ScriptAlias /cgi-bin/ /var/www/cgi-bin/` 把 URL 的 `/cgi-bin/` 映射到真实目录；`rewrite.conf` 在 `<Directory "/var/www/cgi-bin/">` 内配置 `RewriteCond %{REMOTE_ADDR} !^127\.0\.0\.1$` + `RewriteRule ^(\w*).cgi$ /web/cgi_api.php?cgi_name=$1&%{QUERY_STRING} [L]`——外部（非 localhost）访问任意 `xx.cgi` 都会被转给 `/web/cgi_api.php` 按 `cgi_name` 鉴权分发，未通过鉴权不能直达 CGI。认证前可放行的 CGI 只有 `webpipe.cgi`（内部另有过鉴权）与 `login_mgr.cgi`，因此后者是 pre-auth 主入口。
- **请求入口**：`POST /cgi-bin/login_mgr.cgi`，表单 `cmd=wd_login&username=admin&pwd=YWRtaW4%3D&port=`（`pwd` 为密码的 Base64）。`cgiMain` 读 `cmd` 分发到 `wd_login()`。
- **第一层缺陷（越界写但不立即致命）**：`wd_login` 中 `cgiFormString("username", username, 32)`、`cgiFormString("pwd", pwd_b64, 256)`；随后 `base64decode(pwd_decoded, pwd_b64, 256)` 把结果写进 `pwd_decoded[64]`。Base64 解码输出最多为输入的 3/4，即 192 字节，且解码函数不按目标缓冲大小截断、不保证在 64 字节内补 `\0`。栈布局中 `pwd_b64[256]` 紧随 `pwd_decoded` 之后（更高地址），越界数据落进 `pwd_b64` 的前 128 字节；由于 `pwd_b64` 在解码后不再使用，这一层越界本身不破坏控制流。
- **缺陷传播（NUL 终止符后移）**：`pwd_b64` 在解码前被整体清零，解码写入 192 字节后，其后的字节仍为 0。于是 `pwd_decoded` 作为 C 字符串，终止符位于越界写入区之后——字符串长度可达 192，而不是数组容量 64。这是本漏洞的核心模式：越界写本身无害，但把 NUL 终止符"推"到了数组边界之外，等到该缓冲区被当字符串使用时才在下游爆发。
- **第二层缺陷（下游 strcpy 栈溢出）**：`wd_login` 调 `check_login(username, pwd_decoded)`。`check_login` 逐行 `fgetpwent("/etc/shadow")`，`strcmp(pw_name, username)` 命中后执行 `strcpy(password_copy_shadow, pw_passwd)`（80 字节）与 `strcpy(password_copy_input, pwd_decoded)`；`password_copy_input` 声明 88 字节，从它到返回地址共 120 字节（IDA 栈布局），而 `pwd_decoded` 字符串最长 192 字节，`strcpy` 无长度校验直接覆盖保存的返回地址。
- **为什么能触发**：`is_username_allowed` 只把用户名转小写后与 root、anonymous 等系统账户名比对（这些是 `/etc/shadow` 里的系统用户，不允许走登录路径），因此攻击者需要提供一个真实存在的非系统用户名（设备默认 `admin`），密码内容不被校验——溢出发生在密码比对之前。
- **利用限制（NUL 截断）**：目标是 64 位非 PIE ELF（基址 0x400000），gadget 地址形如 `0x000000000040xxxx`，`p64` 后的高 4 字节为 `\x00`。`strcpy` 复制到第一个 `\x00` 即停止并补终止符，所以溢出最多覆盖返回地址为一个地址的低 4 字节，无法在返回地址之后连续铺 ROP 链。
- **栈迁移绕过**：挑选形如 `lea rsp, [rsp+?]; retn` 的抬栈 gadget，把 `rsp` 迁到 `wd_login` 栈帧上的 `pwd_decoded` 缓冲区——那里保存着 Base64 解码输出的原始字节，是任意二进制（不受 `strcpy` 的 NUL 截断影响），可铺完整 ROP 数据。实例中 `0x4039B7` 是复合 gadget：`lea rdi,[rsp]; call _system; xor eax,eax; lea rsp,[rsp+0x108]; retn`，同时提供"调 system"与"抬栈 0x108"两种能力。
- **两次跳转**：溢出后第一次进入 `0x4039B7` 时 `rsp` 位于 `check_login` 返回地址之后，`call system` 执行一条无效命令（无关紧要）；`lea rsp,[rsp+0x108]` 后 `rsp` 指向 `wd_login` 栈上 `pwd_decoded` 中的 `p64(0x4039B7)` 槽位；`retn` 弹出该地址第二次跳入 `0x4039B7`，此时 `rsp` 指向紧随其后的命令字符串，`lea rdi,[rsp]` 使 `system` 参数为任意命令（如反弹 shell），执行成功。
- **补丁**：官方在 5.04.114 修复该路径（漏洞自 2.31.204 起存在）。

## 触发条件

- 目标是运行受影响固件（>= 2.31.204、< 5.04.114）的 WD My Cloud Pro 系列 PR4100 NAS，Web 服务（80/443）网络可达。
- `login_mgr.cgi` 在 `cgi_api.php` 的鉴权白名单中，可认证前访问（本文路径成立的前提）。
- 攻击者知道至少一个真实存在的非系统用户名（设备默认 `admin` 即可）；密码任意（溢出先于口令校验发生）。
- 目标二进制无 canary 拦截该 `strcpy`（从可利用结论反推；该固件此路径未启用栈保护），且非 PIE、存在可用的 `lea rsp,[rsp+?]; retn` 类抬栈 gadget 与 `call system` 组合。
- 需要按目标固件的实际栈布局校准 `rsp+0x108` 与 `pwd_decoded` 中 `p64(0x4039B7)` 槽位的对齐关系。

## 利用步骤

1. **确认版本与入口**：核对固件版本处于受影响区间；向 `/cgi-bin/login_mgr.cgi` 发送 `cmd=wd_login&username=admin&pwd=YWRtaW4%3D` 观察响应，确认 pre-auth 可达与登录接口行为。
2. **构造解码后 payload**：Base64 解码输出（写入 `pwd_decoded` 的原始字节）需同时满足两个用途：前 120 字节为填充（覆盖 `password_copy_input` 到 `check_login` 返回地址），偏移 120 处放 `p64(0x4039B7)`，其后紧跟要执行的命令字符串。
3. **铺第二段数据**：`pwd_decoded` 中 `p64(0x4039B7)` 的位置需与 `check_login` 返回地址 + 8 + 0x108 的抬栈结果对齐，使第二次 `retn` 从该槽位弹出 `0x4039B7`、`rsp` 指向命令串；偏移随具体固件栈帧布局调整。
4. **发送请求**：`pwd` 参数填上述解码内容的 Base64，`username` 填已存在用户（如 `admin`），POST 到 `/cgi-bin/login_mgr.cgi`，`cmd=wd_login`。
5. **获取命令执行**：`strcpy` 溢出 → 返回地址被改为 `0x4039B7` → 复合 gadget 两次跳转让 `system(cmd_str)` 执行，攻击机监听反弹 shell 端口。国内版本响应可能因崩溃中断，但命令已执行。

## PoC

无完整可运行 PoC（该分析未在实机/仿真上完成调试，偏移未对齐）。请求骨架：

```http
POST /cgi-bin/login_mgr.cgi HTTP/1.1
Host: TARGET
Content-Type: application/x-www-form-urlencoded
Cookie: local_login=1

cmd=wd_login&username=admin&pwd=<base64(A*120 + p64(0x4039B7) + cmd_str)>&port=
```

解码后栈上布局示意（偏移需按固件实际调试校准）：

```text
wd_login 栈上 pwd_decoded（base64 解码输出，任意字节）：
  A * 120            覆盖 check_login 的 password_copy_input[88] 至返回地址
  p64(0x4039B7)      被 strcpy 复制时在低 3 字节后遇 \x00 截断，恰覆盖返回地址
  cmd_str            栈迁移后由 rdi=[rsp] 传入 system 执行（如反弹 shell 命令）

复合 gadget 0x4039B7：
  lea rdi, [rsp]        ; 第一次指向无效串，第二次指向 cmd_str
  call _system
  xor  eax, eax
  lea  rsp, [rsp+108h]  ; 抬栈到 wd_login 栈上的 pwd_decoded
  retn
```

## 变体与关联

- **变体（无复合 gadget）**：若目标固件中找不到 `call system` 与抬栈在同一段内的 gadget，可分两步：先用 `lea rsp,[rsp+?]; retn` 抬栈到 `pwd_decoded`，再用常规 `pop rdi; ret` + `system` 链，效果等价。
- **变体（其他溢出入口）**：`pwd_decoded` 依赖 Base64 解码输出的 NUL 位置；任何"定长解码/拷贝不补终止符，随后当字符串再复制"的路径都可用同一思路（如 Base64/hex 解码后交给 `strcpy`、`strcat`）。
- **关联**：[[binary-pwn-stack-strcpy-nul-truncated-partial-rip-call-rsp]]（同为 64 位 `strcpy` NUL 截断只能覆盖低 4 字节返回地址，但彼为跳 shellcode，本卡为栈迁移调 `system`）、[[iot-cisco-rv110w-guest-logout-cgi-sscanf-stack-overflow-rce]]（IoT CGI 未认证栈溢出 RCE 同类）、[[iot-netgear-r7000-mtenfwupload-httpd-stack-overflow-rce]]、[[iot-tplink-ac1750-tdpserver-onemesh-sync-server-stack-overflow-rce]]（固件栈溢出覆写返回地址的同类利用链）。
- **边界**：目标升级到 5.04.114+ 后该 `login_mgr.cgi` 路径已修复；用户名不存在或不合法时 `check_login` 不执行 `strcpy`；修复前若有 WAF 限制 `pwd` 长度为 Base64 字符集与常规长度，可阻断超长解码输出。

## 检测与防御

- **修复**：升级到 5.04.114 或更高固件。
- **检测**：`login_mgr.cgi` 的 `pwd` 参数 Base64 解码后长度超过 64 字节即异常；同一来源反复以已存在用户（如 `admin`）提交超长 `pwd` 且伴随 httpd 子进程崩溃/重启日志；HTTP 请求中出现超长 Base64 与随后设备外连反弹 shell 端口。
- **防御配置**：限制 Web 管理面仅内网访问（不要暴露公网）；在反向代理层对表单字段长度做上限（`pwd` 解码后 <= 64 字节）。
- **代码层**：解码函数必须携带目标缓冲区大小（`base64decode(dst, dstlen, src)`），解码后显式 `dst[n-1] = '\0'`；下游使用 `strlcpy`/`snprintf` 并校验长度；为 CGI 程序启用 canary/PIE/FORTIFY。

