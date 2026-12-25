---
id: iot-dlink-dir850l-cgibin-hnap-main-soapaction-strcat-stack-overflow
title: D-Link DIR-850L cgibin hnap_main 栈溢出：HTTP_SOAPACTION 头经 getenv 取回后 strcat 进栈缓冲无长度限制，SOAPAction 超 547 字节覆盖 PC（MIPS 无 canary/NX 关闭/无 PIE）
type: scenario
domain: iot
path: iot
technique: dlink-dir850l-hnap-soapaction-strcat-stack-overflow
tags:
- iot
- dlink
- dir850l
- router
- firmware
- cgibin
- hnap
- http
- stack-overflow
- strcat
- mips
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:23:01+08:00'
  notes: 已对照原文全文与截图03/04/06核对：0x414130 getenv HTTP_SOAPACTION 存 s1、0x414a14 strcat(a0=s2,a1=s1)、hnap_main 伪代码 getenv 顺序与 POST 分支 uid 解析、checksec(mips-32-big/无canary/NX disabled/无PIE/RWX)、PoC SOAPAction 恰为547个X+AAAA 均一致；原文未给崩溃回显与完整RCE脚本，confidence=medium 合理。getcfg.php场景已并入既有verified卡 iot-dlink-getcfg-php-cve-2018-7034-account-disclosure，合并跳过成立。未本地复跑。
url: /docs/iot/iot-dlink-dir850l-cgibin-hnap-main-soapaction-strcat-stack-overflow/
draft: false
kb_aliases:
- DIR-850L HNAP1 栈溢出
- hnap_main HTTP_SOAPACTION 溢出
- SOAPAction 栈溢出
- cgibin strcat 溢出
- HNAP_AUTH 拼接溢出
---

## 一句话结论

D-Link DIR-850L 固件 Web 组件 `/htdocs/cgibin` 处理 `POST /HNAP1/` 的 `hnap_main` 先 `getenv("HTTP_SOAPACTION")` 取到请求头 `SOAPAction` 的值存入 `s1`，随后又对栈上缓冲区执行无长度限制的 `strcat(dest, s1)`（该缓冲区先后拼入 `HNAP_AUTH` 等内容）；当 `SOAPAction` 超过 547 字节时溢出覆盖返回地址（PC，原文 PoC 在 547 个 `X` 后紧跟 `AAAA`）。二进制为 mips-32-big、无 canary、NX 关闭、无 PIE 且含 RWX 段，文章按此判定可控制执行流并任意代码执行（原文仅给触发请求与 PC 偏移，未给完整 RCE 利用脚本）。

## 原理

- **保护状态**（`squashfs-root/htdocs/cgibin`）：Arch mips-32-big、RELRO No、Stack No canary found、NX disabled、PIE No (0x400000)、RWX Has RWX segments。
- **危险数据流**：反汇编 0x414130 处 `lw t9, -0x7bf0(gp)` 取 `getenv`，`addiu a0, a0, 0x7dac` 指向字符串 `HTTP_SOAPACTION` 并调用，返回后 `move s1, v0`（注释 `HTTP_SOAPACTION saved to s1`）；0x414a14 处 `move a0, s2`（dest）→ `lw t9, ... strcat` → `move a1, s1`（src）→ `jalr t9`，即 `strcat(dest, s1)`。
- **为什么攻击者可控**：CGI 机制把 HTTP 请求头映射为环境变量（`SOAPAction` → `HTTP_SOAPACTION`），`getenv` 返回的指针直接指向攻击者提交的请求头值，不受长度约束。
- **伪代码**（原文截图 03/04）：`hnap_main(char* __s1_2, char* __src2, char* param2, void* param3)` 开头依次 `getenv("HTTP_AUTHORIZATION")`、`__src1 = getenv("HTTP_SOAPACTION"); __s1 = __src1;`、`getenv("REQUEST_METHOD")`、`getenv("HTTP_HNAP_AUTH")`、`getenv("HTTP_COOKIE")`、`getenv("HTTP_REFERER")`，`memset(&v2, 0, 256)`、`memset(&v3, 0, 256)` 后进入请求方法与鉴权分支：`strcasecmp(..., "POST")` 分支调 `cgibin_parse_request(...)`，失败回 `401 Not Authorized`；else 分支解析 `uid=` Cookie（`strstr/strncpy/strtok/sprintf/strcat`、`find_sentry`、`atoi` 等）。长 `SOAPAction` 值就是在后续拼接中被 `strcat` 复制进固定栈缓冲。
- **溢出与影响**：`strcat` 不检查目标缓冲剩余空间，`SOAPAction` 被拼在 `HNAP_AUTH` 等字段之后，原文称「超过 547 字节后，将覆盖 PC」——即 547 字节填充后写入的 4 字节落在保存的返回地址上（PoC 用 `AAAA` 占位验证 0x41414141）。由于目标无栈 canary、NX disabled、非 PIE 且有 RWX 段，覆写 PC 后可跳向可控代码/ROP 完成任意代码执行；`/HNAP1/` 属 HNAP 协议入口，未认证即可访问。

## 触发条件

- 目标为含该 `htdocs/cgibin` 的 DIR-850L 类固件（原文分析 1.14 REVA 与 2.07 REVB 固件包，漏洞文件 `squashfs-root/htdocs/cgibin`），攻击者能通过 HTTP 访问设备 Web 管理端口。
- 请求含 `SOAPAction` 头（CGI 映射为 `HTTP_SOAPACTION` 环境变量），值长度足够越过栈缓冲到保存的 PC（原文 547 字节偏移）。
- 二进制无 canary / NX 关闭 / 非 PIE（文中固件即如此）。

## 利用步骤

1. `binwalk -Me` 解包固件，定位 `htdocs/cgibin`，checksec 确认保护情况（mips-32-big、无 canary、NX disabled、无 PIE、RWX 段）。
2. 逆 `hnap_main`：跟踪 `getenv("HTTP_SOAPACTION")` 返回值到 `strcat(dest, s1)`（0x414130 取环境变量存 s1；0x414a14 调 `strcat(a0=s2, a1=s1)`）。
3. 构造 `POST /HNAP1/` 请求，在 `SOAPAction:` 头填 `X` 填充定位返回地址偏移（约 547 字节），其余按 `HNAP_AUTH`、`Cookie: uid=`、`Content-Length` 等正常填写。
4. 把 547 字节之后的 4 字节改为目标地址（栈/堆上 shellcode 地址或 ROP 起始；NX 关闭且含 RWX 段），发送请求触发溢出。
5. 原文未继续给最终 ROP/shellcode 与调试回显，偏移需按目标固件版本实机/仿真复核。

## PoC

原文 PoC 触发请求（`SOAPAction` 值为 547 个 `X` 填充 + `AAAA` 覆盖 PC 前 4 字节；此处按其结构重写）：

```http
POST /HNAP1/ HTTP/1.1
Host: 192.168.0.1
User-Agent: Mozilla/5.0 (X11; Fedora; Linux x86_64; rv:49.0) Gecko/20100101 Firefox/49.0
Accept: */*
Accept-Language: en-US,en;q=0.5
Accept-Encoding: gzip, deflate
Content-Type: text/xml; charset=utf-8
SOAPAction: X*547 + AAAA
HNAP_AUTH: BBD0605AF8690024AF8568BE88DD7B8E 1482588069
X-Requested-With: XMLHttpRequest
Referer: http://192.168.0.1/info/Login.html
Content-Length: 306
Cookie: uid=OLnLaWBI8S
Connection: close
```

（`X*547` 表示连续 547 个字节 0x58 的填充，`AAAA` 为覆盖 PC 的 4 字节 0x41414141；原文为实际的多行 X 串。）

## 变体与关联

- **变体**：同类 CGI 常把多个 HTTP 头经 `getenv` 收集后用 `strcat/sprintf` 拼进同一个栈缓冲，凡未限长即可用任一长头触发；`HNAP_AUTH`/`SOAPAction` 等 HNAP 头是同类 HNAP 实现的通用审计入口。
- **关联**：[[iot-dlink-dir850l-hedwig-fatlady-service-traversal-ntp-command-injection-telnetd]]（同型号 DIR-850L 的另外两条链，非本溢出）、[[iot-dlink-dir818lw-dir828-cve-2018-19986-hnap-setroutersettings-remoteport-iptables-cmd-injection]] 与 [[iot-dlink-dir823g-cve-2019-7298-hnap1-echo-system-command-injection]]（同系列 HNAP1 接口的其他注入面）、[[binary-pwn-stack-dir505-my-cgi-content-length-overflow-mipseb-rop]]（D-Link MIPS CGI 栈溢出 ROP 路线可参考）。
- **边界**：偏移 547 与保护情况来自原文对该版本 `cgibin` 的分析；原文没有给最终 RCE 利用脚本与崩溃日志，实际利用需按固件版本重新确认偏移并自备 shellcode/ROP。

## 检测与防御

- **修复**：凡从 `getenv` 读取 HTTP 头后进入固定缓冲的拼接都要改用带长度的接口（`snprintf/strlcat`）并限制头长度；对 `SOAPAction` 等 HNAP 头在入口处做长度校验。
- **缓解**：启用栈 canary、PIE 与 NX；禁用不必要的 HNAP 入口或限制仅本地管理。
- **检测**：日志/流量中 `POST /HNAP1/` 的 `SOAPAction` 头超长（数百字节以上重复字符）；进程崩溃报告中返回地址为 0x41414141 类填充值。
