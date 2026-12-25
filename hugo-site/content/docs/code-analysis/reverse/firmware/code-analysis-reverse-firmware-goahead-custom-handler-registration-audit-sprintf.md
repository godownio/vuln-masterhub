---
id: code-analysis-reverse-firmware-goahead-custom-handler-registration-audit-sprintf
title: GoAhead 固件 Web 自定义回调定位与审计：按 websUrlHandlerDefine/websAspDefine/websFormDefine 注册点找 /goform/<name> 处理函数，websGetVar 取值 + sprintf 入定长缓冲的栈溢出
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: goahead-websformdefine-custom-handler-audit-sprintf
tags:
- goahead
- iot
- firmware
- web-server
- audit
- handler
- sprintf
- stack-overflow
- reverse-engineering
- ida
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1424
  verified_at: '2026-12-20T12:52:54+08:00'
  notes: 已对照原文与图 3/4/5/6/8/10 核对；websUrlHandlerDefine/websAspDefine/websFormDefine 注册点、websGetVar 参数、szParam[20][20] 与 sprintf 顺序、privacy.asp 按钮、Burp POST 与 FORTIFY 回溯均一致；原文为 goahead 2.5 开源 demo，未给受影响版本
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-goahead-custom-handler-registration-audit-sprintf/
draft: false
kb_aliases:
- GoAhead 固件分析
- websFormDefine 注册审计
- websAspDefine aspTest
- websUrlHandlerDefine /goform
- websGetVar 参数审计
- FormPrivacy szParam sprintf 溢出
- GoAhead 自定义 handler 栈溢出
- webs_t wp 结构
---

## 一句话结论

分析基于 GoAhead 的固件 Web 服务时，重点不在 GoAhead 自身（成熟框架），而在其扩展 API 注册的用户回调：`websUrlHandlerDefine(前缀, …, handler, …)` 把 URL 前缀交给处理器（如 `/goform` → `websFormHandler`），`websFormDefine("privacy", FormPrivacy)` 把 `/goform/privacy` 映射到 `FormPrivacy`，`websAspDefine("aspTest", aspTest)` 把 `.asp` 里 `<% aspTest("sss","bbb") %>` 映射到 C 函数；按这些注册点列出所有自定义 handler，再看它们用 `websGetVar(wp, T("参数"), T(""))` 取了哪些请求参数、是否被 `sprintf/%s` 写进定长缓冲——文中的 `FormPrivacy` 用 `char szParam[20][20]` 做 `sprintf(szParam[nIdx++], "-h%s", pszHeight)`，`Height` 传任意长串即栈溢出（前端触发点为 `privacy.asp` 的 `POST /goform/privacy`）。

## 原理

- **GoAhead 的扩展点**：GoAhead 自身实现 Web 服务器基本功能，并向开发者提供 ASP 过程、GoForms、嵌入式 JavaScript、外部 CGI 等扩展接口；分析时应聚焦用户用这些接口写的回调代码。
- **三个注册 API**：
  - `websUrlHandlerDefine(T("/goform"), NULL, 0, websFormHandler, 0)`：把 `/goform` 前缀的请求交给 `websFormHandler`；处理器签名形如 `int websFormHandler(webs_t wp, char_t *urlPrefix, char_t *webDir, int arg, char_t *url, char_t *path, char_t *query)`，其中 `wp` 携带本次请求的全部信息（请求头、请求数据等），开发者通过 `websGetVar(wp, name, default)` 取参数。
  - `websAspDefine(T("aspTest"), aspTest)`：`.asp` 文件中用 `<% aspTest("sss","bbb"); %>` 调用即执行该 C 函数（示例页弹框 `Name: sss, Address bbb`）。
  - `websFormDefine(T("privacy"), FormPrivacy)`：与 `websUrlHandlerDefine` 类似，把 `/goform/privacy` 的请求交给 `FormPrivacy`。
- **注册点在哪**：`initWebs` 里先有 GoAhead 自带的四个 `websUrlHandlerDefine`（`websSecurityHandler`、`websFormHandler`、`websCgiHandler`、`websDefaultHandler`，指向 `/goform`、`/cgi-bin` 等），随后是用户注册：`websAspDefine("aspTest", aspTest)`、`websFormDefine("formTest", …)`、`websFormDefine("osd", FormOSD)`、`websFormDefine("privacy", FormPrivacy)`、`websFormDefine("system", FormSystem)` 等——这些名字就是 URL 的 `/goform/<name>`。
- **`FormPrivacy` 的溢出（图 4/5）**：
  1. `pszOperate = websGetVar(wp, T("Operate"), T(""))`；`get` 走读取分支；
  2. `set` 或 `del` 分支里声明 `char szParam[20][20] = {0};`（20 行、每行 20 字节）；
  3. 用 `websGetVar` 取 `ColorY`、`ColorU`、`ColorV`、`PosX`、`PosY`、`Width`、`Height` 七个参数；
  4. 依次 `sprintf(szParam[nIdx++], "test_privacymask")`、`sprintf(szParam[nIdx++], "-x%s", pszPosX)`、`"-y%s"`、`"-w%s"`、`"-h%s"`（pszHeight）、`"-Y%s"`、`"-U%s"`、`"-V%s"`（`del` 再加 `"-d"`）；
  5. `%s` 不限制长度：任一参数（如 `Height`）超过 19 字节即越过该行 20 字节缓冲写相邻行乃至更远的栈内存——典型 sprintf 栈溢出。
- **如何找到触发页面**：webdir（`./www`）下搜 `*.asp` 中的 `privacy`，`privacy.asp` 有 `ColorY/ColorU/ColorV`（颜色）、`PosX/PosY`、`Width/Height` 输入框与「设置/去除/清空」按钮（`onclick="setPrivacy('set')"` 等），提交到 `/goform/privacy`。
- **触发与调试**：Burp Repeater 发 `POST /goform/privacy?&stamp=…`，body 为 `Operate=set&ColorY=111&ColorU=222&ColorV=333&PosX=44&PosY=55&Width=66&Height=<超长 a 串>`；在 `FormPrivacy` 下断点，gdb `p *wp` 可见 `wp` 的 `path`/`url`/`query`/`postData`（含超长 Height）、`ipaddr`/`ifaddr`、`dir "./www"` 等字段（图 9）。
- **示例结果的含义**：编译使用 `gcc -m32 -Os … -DWITH_NONAMESPACES -DWEBS -DOS="LINUX" -DLINUX -DUSER_MANAGEMENT_SUPPORT -DDIGEST_ACCESS_SUPPORT`，在带 glibc FORTIFY 的构建下触发后报 `*** buffer overflow detected ***`（回溯 `__sprintf_chk → _IO_vfprintf → _IO_default_xsputn → __fortify_fail`，图 10）即终止——这证明数据已越过 szParam 到达 sprintf 写入路径；文章未演示控制流劫持，真实固件多数未开 FORTIFY，同一写法就是经典栈溢出。

## 触发条件

- 目标固件/程序用 GoAhead 做 Web 服务（二进制 `webs`/`goahead`，webdir `./www`，监听 80）。
- 存在通过 `websFormDefine` / `websUrlHandlerDefine` / `websAspDefine` 注册的自定义 handler，且其中用 `websGetVar` 取参后 `sprintf`/`strcpy`/`strcat` 进定长栈缓冲未校验长度。
- 攻击者能向对应端点发 HTTP 请求（如 `POST /goform/privacy`）。

## 利用步骤

1. 取得固件（或源码/二进制）：确认 GoAhead Web 服务与 webdir；源码直接 grep，二进制可搜 `"/goform"` 等字符串并找引用 `websUrlHandlerDefine`/`websFormDefine`/`websAspDefine` 的注册点（`initWebs` 附近）。
2. 列出注册表，排除框架自带的 `websSecurityHandler`/`websFormHandler`/`websCgiHandler`/`websDefaultHandler`，剩下的自定义 handler 即为审计对象（`/goform/privacy` → `FormPrivacy` 等）。
3. 逐个审 handler：`websGetVar(wp, T("参数"), …)` 取到的参数是否流向 `sprintf`/`strcpy`/`strcat` 写定长缓冲（示例 `szParam[20][20]` + `"-h%s"`）。
4. 在 `www` 目录搜 `*.asp` 定位前端页面（`privacy.asp`），拿到参数名与按钮对应的 `Operate` 值。
5. 抓包/Repeater 构造 `POST /goform/privacy`，`Operate=set`，给可疑参数（`Height`）塞超长串。
6. 可在 handler 下断点（gdb `p *wp`）确认 `wp->postData` 等已带入超长值，继续运行观察溢出；真实固件上再按架构确定偏移做 ROP/ret2libc（本文未演示）。

## PoC

```http
POST /goform/privacy HTTP/1.1
Host: <target>
Content-Type: application/x-www-form-urlencoded

Operate=set&ColorY=111&ColorU=222&ColorV=333&PosX=44&PosY=55&Width=66&Height=aaaaaaaaaaaaaaaaaaaaaaaa...(超长)
```

```text
# 示例程序带 FORTIFY 时的预期终端输出（图 10）
*** buffer overflow detected ***: /.../webs terminated
======= Backtrace: =========
/lib/i386-linux-gnu/libc.so.6(__fortify_fail+0x68)
/lib/i386-linux-gnu/libc.so.6(_IO_vfprintf+0x1673)
/lib/i386-linux-gnu/libc.so.6(__vsprintf_chk+0x8d)
/lib/i386-linux-gnu/libc.so.6(__sprintf_chk+0x20)
/.../webs(+0x805804a)
...
```

## 变体与关联

- 关联（固件 Web 审计方法）：[[code-analysis-reverse-firmware-jhttpd-cgi-table-idapython-dump]]（jhttpd 路由表 dump）、[[code-analysis-reverse-firmware-httpd-conf-preauth-cgi-surface]]（httpd 配置推 pre-auth CGI 白名单）、[[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]]（GoAhead 固件 qemu 仿真）。
- 关联（GoAhead 注册点的真实漏洞实例）：[[iot-dlink-dir823g-cve-2019-7297-hnap-getnetworktomographyresult-address-ping-command-injection]]（`websUrlHandlerDefine("/HNAP1", …, websHNAPHandler)` 的真实命令注入）、[[binary-pwn-stack-tenda-ac15-setfirewallcfg-firewallen-strcpy-arm-rop]]（`websFormDefine("SetFirewallCfg", formSetFirewallCfg)` + `websGetVar` + strcpy 的真实栈溢出 ROP）。
- 变体：ASP 回调 `websAspDefine` 同样要审 `<% func(...) %>` 可触达的参数；`websFormDefine` 注册名直接决定 `/goform/<name>` URL；二进制固件里注册调用常以函数指针表/字符串参数形式存在，需按字符串 xref 找。
- 边界：本文在开源 demo 项目（goahead 2.5）上教学，`FormPrivacy` 是演示用漏洞，不是真实固件 CVE；示例构建开了 FORTIFY，溢出被 `__sprintf_chk` 拦下（只证明到溢出这一步），文章未演示控制流劫持；不同 GoAhead 版本 API/结构字段可能有差异。

## 检测与防御

- 检测（审计侧）：对 `websFormDefine`/`websAspDefine`/`websUrlHandlerDefine` 的注册表与 `websGetVar`+`sprintf/strcpy` 交叉检查；网络侧对 `/goform/*` POST 参数做超长/异常长度告警。
- 防御：用 `snprintf` 并限制长度，按 `20 * 20` 之类缓冲实际大小校验每个参数；开启 `-D_FORTIFY_SOURCE`/栈保护（`-fstack-protector`）只是缓解；对 Web 参数做白名单与长度限制；及时升级 GoAhead。
