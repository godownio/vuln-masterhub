---
id: iot-dlink-dir830l-mydlink-api-ccp-api-page-command-injection
title: D-Link DIR-830L /mydlink_api.ccp api_page 命令注入：API 查找失败分支把参数拼进 _system 的 echo 日志命令，闭合引号 + %0a 以 root 执行
type: scenario
domain: iot
path: iot
technique: dlink-dir830l-mydlink-api-page-system-echo-command-injection
tags:
- iot
- dlink
- router
- firmware
- command-injection
- ncc2
- mips
- authenticated
- webshell
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1088
  verified_at: '2026-12-12T20:55:07+08:00'
  notes: 已对照原文与28图逐条核对：callback_ccp_mydlink_api 取 api_page（mydlink/ 前缀+8、goform/common 改取 api_name），查函数表失败进入 _system echo Can't Find API of %s >> /var/tmp/md1Log 分支，原文无过滤，payload 以引号闭合+%0a；Burp 返回 fail、/poc5.html 出现 busybox 输出已证明执行。修正正文 gofrom 拼写为 goform（与反编译图一致）。与 DIR-820L get_set/ping 卡入口参数 sink 均不同，--force 独立成立。
url: /docs/iot/iot-dlink-dir830l-mydlink-api-ccp-api-page-command-injection/
draft: false
kb_aliases:
- mydlink_api.ccp 命令注入
- api_page 注入
- callback_ccp_mydlink_api
- Can't Find API of
- ncc2 mydlink 命令执行
- DIR830LA1_FW100B07
---

## 一句话结论

D-Link DIR-830L 登录后向 `/mydlink_api.ccp` 提交 `api_page`，`ncc2` 的 `callback_ccp_mydlink_api` 在 mydlink/goform/common API 函数表中找不到对应函数时，会把未经任何过滤的参数拼进 `_system("echo \"Can't Find API of %s\" >> /var/tmp/md1Log", api_page)`；用 `;"` 闭合双引号、`%0a` 分隔命令即可注入任意 shell 命令，以 root 身份执行并把文件写入 `/www` 等路径（可落地 webshell/持久化页面）。

## 原理

- **入口**：`mydlink_api.ccp` 由 `ncc2` 统一处理，分发到 `callback_ccp_mydlink_api`。
- **参数处理**：函数取 `api_page`；若以 `mydlink/` 开头则去掉 8 字节前缀，若含 `goform/` 或 `common/` 则改用 `api_name` 参数。随后用 `get_myDlink_func_ptr(&myDlink_fptr, api_page)` 在函数表里查处理函数，命中则调用。
- **注入点**：未命中函数表时走错误日志分支，把 `api_page` 作为 `%s` 交给 `_system` 执行的 `echo` 命令：`echo "Can't Find API of <api_page>" >> /var/tmp/md1Log`。参数无过滤，`_system` 把整串交给 `/bin/sh -c` 解析。
- **为什么 payload 要写成 `;";`**：`%s` 位于一对双引号内部，先用 `"` 闭合 echo 的字符串，再用 `;` 结束 echo 命令，即可接上任意命令；末尾再放 `;%0a` 和 `""` 让残余的 `" >> /var/tmp/md1Log` 成为合法（空字符串）语法，避免解析失败。
- **认证与权限**：请求需带已登录的 `uid` Cookie（原文设备默认 admin/空密码，先登录再打）；`ncc2` 以 root 运行，注入命令继承 root 权限。
- 成立前提：目标为使用 ncc2/jhttpd 的 D-Link 固件（原文 DIR-830L，固件 DIR830LA1_FW100B07），设备上 BusyBox 可用。

## 触发条件

- 目标设备运行含 `callback_ccp_mydlink_api` 的 ncc2 固件（原文 DIR-830L DIR830LA1_FW100B07）。
- 攻击者拥有已登录会话的 Cookie（默认口令或已获取凭据）。
- `api_page` 不以 `mydlink/`、`goform/`、`common/` 开头（或改注入 `api_name`），且不在 myDlink 函数表中，确保落入错误日志分支。
- BusyBox 中所需命令（如重定向、sh）可用，`/www` 可写。

## 利用步骤

1. 以管理员登录设备，取得 `Cookie: uid=...`（原文环境默认 Admin / 空密码）。
2. 向 `/mydlink_api.ccp` 发送 POST，`api_page` 填入闭合引号 + 分隔符 + 目标命令的 payload。
3. 响应返回 `fail` 属正常：注入命令在 echo 日志分支中已执行。
4. 访问写入 web 根目录的文件（如 `/poc5.html`）确认执行结果；可将 `busybox` 输出或任意内容写入 `/www` 下的文件。

## PoC

```http
POST /mydlink_api.ccp HTTP/1.1
Host: 192.168.0.1
Content-Type: application/x-www-form-urlencoded
Cookie: uid=HIVZV0Zk1C

api_page=;";busybox >/www/poc5.html;%0a"";
```

```bash
curl http://192.168.0.1/poc5.html   # 返回 busybox 帮助文本，证明命令以 root 执行
```

原文以 `busybox >/www/poc5.html` 演示；等价可写 `sh -c` 反弹、开启 telnetd 或落地 PHP/CGI webshell（固件是否有对应解释器视设备而定）。仅限授权环境使用。

## 变体与关联

- 变体：`goform/`、`common/` 前缀会改取 `api_name` 参数进入同一 `get_myDlink_func_ptr` 逻辑，错误分支同样拼接 `api_name`，可尝试在同一分支注入。
- 关联：同一 ncc2 里 `/ping.ccp` 的 `ping_addr` 也拼进 `_system`（ping_v4/ping_v6），但过滤了反引号、反斜杠、分号、双引号、竖线，只留 `%0a` 绕过；本入口无任何过滤，必须用引号闭合。见 [[iot-dlink-dir820l-ping-ccp-ping-addr-command-injection]]。
- 关联：ncc2 `_system` 注入家族还有 [[iot-dlink-dir820l-get-set-device-name-command-injection]]、[[iot-dlink-dir615-645-815-service-cgi-event-command-injection]]。
- 边界：需登录会话；`/var/tmp/md1Log` 的 `>>` 追加会把残余内容写入日志，构造 payload 时需保证 shell 语法完整；若固件改为 `execve` 或过滤引号/换行则失效。

## 检测与防御

- 检测：`POST /mydlink_api.ccp` 的 `api_page`/`api_name` 出现引号、分号、`%0a` 等元字符；`ncc2` 派生 `sh`/`busybox` 子进程；`/www` 下出现异常新文件、日志文件 `/var/tmp/md1Log` 突增。
- 防御：升级厂商固件；管理面仅限可信网段并修改默认口令；代码层禁止把请求参数拼进 shell，改用 `execve` argv 并做白名单校验。
