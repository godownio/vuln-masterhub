---
id: iot-dlink-dns320-login-mgr-port-command-injection
title: D-Link DNS-320 login_mgr.cgi 未认证命令注入：登录失败分支把 port 参数拼入 system()（CVE-2019-16057）
type: scenario
domain: iot
path: iot
technique: dlink-dns320-login-mgr-port-command-injection
tags:
- iot
- firmware
- dlink
- nas
- command-injection
- unauth
- cgi
- system
cve:
- CVE-2019-16057
severity: critical
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: 2.05.B10 及以下（原文明确）
verification:
  verified_by: V1226
  verified_at: '2026-12-14T06:53:29+08:00'
  notes: 已对照原文核对：login_mgr.cgi 的 process_login 经 cgiFormString 取参、认证失败 else 分支调用 vuln_func(port)、port 拼入 system(s) 的链路与原文一致；修复版 2.06B01 将 port 转整型；affected_versions 初稿已正确设为 2.05.B10 及以下（原文明确），未改动；成功 PoC 仅存在于未落盘的外链截图，正文骨架表述符合原文；图片为外链未下载，按正文核对
url: /docs/iot/iot-dlink-dns320-login-mgr-port-command-injection/
draft: false
kb_aliases:
- CVE-2019-16057
- D-Link DNS-320 命令注入
- login_mgr.cgi 未授权 RCE
- process_login vuln_func
- port 参数注入
---

## 一句话结论

D-Link DNS-320 NAS 的 `/cgi/login_mgr.cgi` 在登录处理函数 `process_login` 中先校验用户名/密码，认证失败分支会把 POST 参数 `port` 交给 `vuln_func`，后者未经严格过滤就拼接进字符串并调用 `system()`；攻击者无需任何凭据，只要提交错误口令并在 `port` 中注入特殊字符即可最高权限执行任意命令（CVE-2019-16057，影响 2.05.B10 及以下）。

## 原理

- **入口**：CGI 程序 `login_mgr.cgi` 的 `process_login` 用 `cgiFormString` 读取 POST 的多个字段（用户名、密码、port 等）。
- **认证与失败分支**：程序把提交的用户名/密码与 `/etc/shadow` 中的账户比对；攻击者不知道口令时进入认证失败的 `else` 分支，该分支调用 `vuln_func(port)`。
- **注入点**：`vuln_func` 把 `port` 的值拼接到局部字符串 `s` 中并直接传给 `system(s)`，且对 `port` 没有严格检查——命令注入成立。设备 CGI 以高权限运行，命令以最高权限执行。
- **修复方式**：对比修复固件 2.06B01 可见，`port` 在进入后续逻辑前被转换为整型，特殊字符不再能进入 `system()`，注入被消除。这也反证了漏洞点就在 `port` 的字符串拼接。
- **为什么无需认证**：命令执行发生在"认证失败"路径上，凭据错误反而是触发条件；攻击者只需能访问 CGI 接口。

## 触发条件

- 设备为 D-Link DNS-320（固件 2.05.B10 及以下，原文明确）；
- 攻击者可访问 `/cgi/login_mgr.cgi`；
- 提交任意错误的用户名/密码使流程进入失败分支，同时控制 `port` 参数；
- 注入字符未被设备端过滤（原文称需使用"一些绕过字符"，具体字符集需按固件实测）。

## 利用步骤

1. 获取固件：下载 `DNS-320_REVA_FIRMWARE_PATCH_2.05.B10`，`binwalk -e` 解包。
2. 静态定位：IDA 打开 `/cgi/login_mgr.cgi`，检索 `login` 引用找到 `process_login`，确认 `cgiFormString` 取参与失败分支调用 `vuln_func(port)`、`port` 拼入 `system()`。
3. 构造请求：向 `/cgi/login_mgr.cgi` POST 错误的用户名/密码与含 shell 元字符的 `port`。
4. 观察命令执行结果（设备以高权限运行 CGI）。
5. 验证修复：对 2.06B01 固件重复步骤 2，可见 `port` 被转为整型，注入失效。

## PoC

无精确文本 PoC：原文成功 PoC 仅存在于未随文章落盘的截图中，无法核对具体字符绕过方式。请求形态骨架如下（`<injection>` 需按固件实测替换为可绕过过滤的 shell 元字符组合）：

```http
POST /cgi/login_mgr.cgi HTTP/1.1
Host: <device>
Content-Type: application/x-www-form-urlencoded

username=baduser&password=badpass&port=<injection>
```

## 变体与关联

- 变体：同系列 D-Link NAS/路由器 CGI 的未授权命令注入（`system`/`popen` 拼接请求字段）思路一致，可横向检索固件中 `cgiFormString` → `system` 的数据流。
- 关联：[[iot-wd-pr4100-login-mgr-cgi-preauth-stack-overflow-rce]]（同为 NAS 的 login_mgr.cgi 未授权入口，但为栈溢出）；其它 D-Link CGI 命令注入卡可作同类审计参考。
- 边界：升级到 2.06B01 及以上、或设备端对 `port` 做整型校验后链失效。

## 检测与防御

- 检测：`/cgi/login_mgr.cgi` 请求中 `port` 含非数字字符或 shell 元字符（`;`、`|`、`` ` ``、`$()` 等）；认证失败请求伴随异常子进程/外连。
- 防御：升级固件到 2.06B01 及以上；无法升级时在网关/WAF 层限制该 CGI 的访问并对 `port` 做整型白名单校验；将 NAS 管理面隔离在可信网络。
