---
id: iot-tplink-tl-r600vpn-httpd-fs-mimetype-backward-scan-stack-overflow-rce
title: TP-Link TL-R600VPN httpd 的 httpGetMimeTypeByFileName 对无扩展名 /fs/ 页面反向扫「.」越界到邻接堆数据，经 toUpper 拷入栈缓冲区溢出 $ra 的认证后 RCE
type: scenario
domain: iot
path: iot
technique: tplink-r600vpn-httpd-fs-mimetype-backward-scan-stack-overflow
tags:
- iot
- router
- tplink
- mips
- lexra
- httpd
- stack-overflow
- mime
- rce
- firmware
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
affected_versions: TL-R600VPN 固件 < 1.3.0（原文：TP-Link 在 1.3.0 版本修补了这三个漏洞）
verification:
  verified_by: V1375
  verified_at: '2026-12-18T19:29:49+08:00'
  notes: 已对照原文（/fs/ 无扩展名页面、httpGetMimeTypeByFileName 反向扫 0x2e、toUpper+sb 写栈缓冲、尾声恢复 $ra/$s0-$s4、GDB 0x41414141、maps 中 httpd 0x400000 与 libuClibc 0x2aaee000、gadget 绝对地址 0x2ab1dc84/0x2ab035b0/0x2ab052fc、memcpy stub 0x2AB01E20）核对；affected_versions 依原文 1.3.0 修补写为 <1.3.0 保留；dedup 仅自身重复
url: /docs/iot/iot-tplink-tl-r600vpn-httpd-fs-mimetype-backward-scan-stack-overflow-rce/
draft: false
kb_aliases:
- TP-Link TL-R600VPN 栈溢出
- httpGetMimeTypeByFileName 栈溢出
- /fs/help 栈溢出
- MIME 扩展名解析栈溢出
- TL-R600VPN RCE
- 无扩展名 URI 反向扫描溢出
---

## 一句话结论

TP-Link TL-R600VPN（Realtek RTL8198，Lexra MIPS-1 核）的 httpd 在响应 `/fs/help`、`/fs/images`、`/fs/frames`、`/fs/dynaform`、`/fs/localiztion` 这些**没有文件扩展名**的页面时，`httpGetMimeTypeByFileName` 用 `strlen` 走到 URI 串末尾后**向回**逐字节找 `.`(0x2e) 提取扩展名；URI 内找不到 `.` 就继续越过串首，在相邻堆内存里读更早存放的原始 GET 请求数据，直到命中请求头里的某个 `.`。于是「扩展名」变成由攻击者控制停止位置与长度的超长字符串，逐字节经 `toUpper()` 后 `sb` 写入固定大小的栈缓冲区造成栈溢出，覆盖保存的 `$ra`/`$s0-$s4`，在 httpd 进程上下文以已认证身份远程执行代码；还需配套的 toUpper 过滤绕过、uClibc gadget 链与无空字节 shellcode 才能完成完整利用。

## 原理

- **正常路径**：`httpGetMimeTypeByFileName` 先 `strlen(uri)` 到堆分配字符串的末尾，再从末尾向前 `lbu` 逐字节找 `.`（0x2e），找到后把后面那段当作扩展名交给 MIME 表匹配；正常页面如 `/web/dynaform/css_main.css` 能解析出扩展名 `css`。
- **无扩展名路由让反向扫描越界**：`/fs/` 下这几个页面（`/fs/help`、`/fs/images`、`/fs/frames`、`/fs/dynaform`、`/fs/localiztion`，最后一个是源码里的拼写）解析出的 URI（如 `/web/help`）不含 `.`，向前扫描在字符串内找不到句点，就继续穿过同一堆块里更早的数据——原始 GET 请求文本（GDB 快照中 `/fs/help` 请求的原始数据里还留着完整请求头与攻击者的长串填充）。只要请求头中有任意一个 `.`（如 `User-Agent: .../5.0`、`Accept-Language: en-US,en;q=0.5`），扫描就在那里停下。
- **越界拷贝**：`loc_425D20` 从命中位置开始对每个字符 `jalr toUpper`，再 `sb $v0, 0($s2)` 写入位于栈帧 `$sp+0x18` 的缓冲区；`loc_425D34` 每轮重新 `strlen` 剩余长度循环。拷贝长度等于「命中 `.` 的位置 → 字符串末尾」的距离，攻击者把 `.` 放在请求头靠前处即可让长度达到数千字节，覆盖保存的 `$ra`、`$s4`、`$s3`、`$s2`、`$s1`、`$s0`。
- **控制流劫持**：函数尾声 `lw $ra, 0x38+var_4($sp)` … `lw $s0, 0x38+var_18($sp)`、`jr $ra; addiu $sp, 0x38` 从栈上恢复这些寄存器；文中用 'a' 填充验证 `$s0-$s4`、`$ra` 全为 `0x41414141`。把 `$ra` 换成 gadget 地址即可劫持执行流。
- **需要认证**：文中明确「设备允许经过身份验证的攻击者远程执行设备上的代码」，示例请求带 `Authorization: Basic YWRtaW46YWRtaW4=`（admin:admin）。
- **字符集约束**：复制路径上 `toUpper()` 会把小写 ASCII（0x61-0x7a）改成大写；字符串还要过 `strcmp()`/`strlen`，不能出现 0x00（NUL 会截断）。坏字节为 `0x00`、`0x61-0x7a`。
- **内存布局**：`/proc/<pid>/maps` 显示 `/usr/bin/httpd` 在 0x00400000（r-xp，非 PIE）、`[heap]` 与 `[stack]` 均为 `rwxp`，libuClibc-0.9.30.so 在 0x2aaee000 起（r-xp）——堆/栈可执行、库基址可预测，可用 uClibc gadget 链把执行导向栈上 stub 与原始请求数据里的 shellcode。

## 触发条件

- 目标为 TP-Link TL-R600VPN（Realtek RTL8198，Lexra MIPS-1），固件低于 1.3.0（原文：1.3.0 修补了这三个漏洞）。
- 攻击者持有有效管理员凭据（HTTP Basic，示例 admin:admin）。
- 请求 `/fs/help`、`/fs/images`、`/fs/frames`、`/fs/dynaform`、`/fs/localiztion` 之一，且 URI 串与原始请求所在堆区中能反向扫到 `.`（在请求头里放一个 `.` 即可控制停止位置）。
- 要通过 toUpper 过滤：写入溢出缓冲的字节只能不含 `0x00`、`0x61-0x7a`（见 toUpper 绕过卡）。

## 利用步骤

1. 带认证访问任一 `/fs/` 无扩展名页面确认可达（如 `GET /fs/help`）。
2. 构造超长请求：请求头中放置一个 `.` 作为反向扫描停止点，其后布置超长头字段，把「扩展名」长度撑到覆盖保存的 `$ra`。
3. 用只含允许字节的 MIPS stub 作为栈上第一段代码（stub 调 `memcpy` 把堆上未变形的原始请求数据复制到栈上再跳转），其入口地址由 uClibc gadget 链相对计算得到。
4. 文中链：`lw $ra,0x18($sp); jr $ra; addiu $sp,0x20`（uClibc+0x2fc84）→ `addiu $a1,$sp,0x18; lw $gp,0x10($sp); sltiu $v0,1; lw $ra,0x50($sp); jr $ra; addiu $sp,0x58`（+0x155b0）→ `move $t9,$a1; move $a1,$a2; sw $v0,0x4c($a0); jr $t9; addiu $a0,0x4c`（+0x172fc）。uClibc 基址 0x2aaee000 加偏移得到的绝对地址（0x2ab1dc84 / 0x2ab035b0 / 0x2ab052fc）恰好不含坏字节。
5. 栈上 stub 用 `memcpy` 把原始请求数据（`$s5+0x198`）复制到 `stub+0x12C` 后跳到 `$sp+0x14C` 执行；原始数据中放无空字节 connect-back shellcode（socket 4183 → connect 4170 → dup2 4063 → execve 4011，`syscall 0x40404`），回连攻击者监听端口得到 httpd 上下文的 shell。

## PoC

无完整利用脚本；文中只给出触发示意请求与 GDB 验证（'a' 填充后 `$ra=0x41414141`）：

```http
GET /fs/help HTTP/1.1
Host: 192.168.0.1
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:52.0) Gecko/20100101 Firefox/52.0
Accept-Language: en-US,en;q=0.5
<超长填充行：原文为数百个 'a'，会被 toUpper 变成 0x41>
Authorization: Basic YWRtaW46YWRtaW4=
Connection: keep-alive
Upgrade-Insecure-Requests: 1
Content-Length: 4
```

## 变体与关联

- 同一条链的后续步骤：toUpper 过滤绕过见 [[iot-tplink-tl-r600vpn-httpd-toupper-filter-bypass-memcpy-stub]]；uClibc gadget 链见 [[binary-pwn-rop-mips-uclibc-gadget-stack-address-a1-jump]]；无空字节 Lexra/MIPS connect-back shellcode 见 [[binary-pwn-mips-lexra-null-free-connectback-shellcode]]。
- 同类 MIPS/IoT httpd 栈溢出：[[iot-inkon-login-cgi-goto-chidx-wlanurl-sprintf-overflow-mips-gp-rop]]、[[iot-hisilicon-dvr-uc-httpd-get-path-stack-overflow-arm-shellcode]]、[[iot-dlink-dcs932l-cve-2019-10999-alphapd-wepencryption-stack-overflow-rop]]。
- 变体：理论上也可用「全大写字母/数字」编码器改写 payload，但本文路线是 stub+memcpy 取回未变形原始数据（栈可执行且原始请求仍在堆上）。

## 检测与防御

- 检测：访问 `/fs/` 无扩展名页面后紧跟超长请求头（数 KB 的大写字母填充、异常 `.` 位置）；httpd 进程 SIGSEGV 反复崩溃；设备异常外连；管理凭据泄露或弱口令。
- 防御：升级到 1.3.0 或更高固件（原文：1.3.0 修补了这三个漏洞）；扩展名解析加长度上限与边界校验（找不到 `.` 时用默认 MIME 而不是继续回扫）；编译加固 NX/ASLR/栈 canary；管理接口只对可信网段开放并强口令。
