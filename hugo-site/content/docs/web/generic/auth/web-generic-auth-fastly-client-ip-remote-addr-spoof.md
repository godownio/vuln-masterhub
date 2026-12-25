---
id: web-generic-auth-fastly-client-ip-remote-addr-spoof
title: Fastly-Client-IP 请求头直写 REMOTE_ADDR：伪造 127.0.0.1 绕过仅本机访问的 PHP 脚本限制
type: scenario
domain: web
path: web/generic/auth
technique: fastly-client-ip-header-remote-addr-spoof
tags:
- web
- php
- header-forgery
- ip-spoofing
- auth-bypass
- localhost
- fastly
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1345
  verified_at: '2026-12-17T04:21:18+08:00'
  notes: 已对照原文全文与两张截图核对：common.inc 第70行 HTTP_FASTLY_CLIENT_IP 覆写 REMOTE_ADDR、workdone.php 对 127.0.0.1 的 !strcmp 判断均与原文一致；原文未给出受影响版本，cve 留空正确；dedup 候选均为 related（XFF 白名单等写法不同）；无 sources/URL/作者信息。原文未提供独立 PoC 载荷，卡内请求骨架为合理构造。
url: /docs/web/generic/auth/web-generic-auth-fastly-client-ip-remote-addr-spoof/
draft: false
kb_aliases:
- FASTLY-CLIENT-IP 伪造
- FASTLY_CLIENT_IP 头
- Fastly-Client-IP 绕过 localhost 限制
- REMOTE_ADDR 伪造 127.0.0.1
- 信任 CDN 客户端 IP 头绕过
---

## 一句话结论

当 PHP 应用的公共引导文件里有 `if (isset($_SERVER["HTTP_FASTLY_CLIENT_IP"])) $_SERVER["REMOTE_ADDR"] = $_SERVER["HTTP_FASTLY_CLIENT_IP"];` 这类“CDN 源站还原客户端 IP”的代码，而应用实际上可被直连（或前置代理不覆盖该头）时，攻击者只需发送 `Fastly-Client-IP: 127.0.0.1`，即可把 `$_SERVER['REMOTE_ADDR']` 置为任意值，从而绕过以 `REMOTE_ADDR == "127.0.0.1"` 为唯一条件的本机/内网限制。

## 原理

- 很多部署在 Fastly 等 CDN 后面的 PHP 应用，为了拿真实客户端 IP，会直接信任 CDN 注入的 `Fastly-Client-IP` 请求头，并在 `common.inc` 之类的全局引导文件里执行：
  ```php
  if (isset($_SERVER["HTTP_FASTLY_CLIENT_IP"]))
    $_SERVER["REMOTE_ADDR"] = $_SERVER["HTTP_FASTLY_CLIENT_IP"];
  ```
  这段代码的本意是“Fastly 已经在边缘把客户端伪造的值清掉并写入真实 IP”，但前提是请求一定经过 Fastly 边缘。
- 一旦源站可被直连（如 staging/内网域名、AWS 实例直接暴露），或前置代理不会剥离/覆盖该头，`Fastly-Client-IP` 就完全由客户端控制。由于赋值发生在全局引导阶段，后续所有读取 `$_SERVER['REMOTE_ADDR']` 的鉴权/访问控制（如 `!strcmp($_SERVER['REMOTE_ADDR'], "127.0.0.1")` 的“仅本机可调用”判断）都会被绕过。
- 本题材中的实际落点：WebPageTest 的 `/www/work/workdone.php` 用 `!strcmp($_SERVER['REMOTE_ADDR'], "127.0.0.1")` 限定只有本机 test agent 才能提交结果/上传，而 `www/common.inc` 第 70 行的上述代码让远程攻击者用 `Fastly-Client-IP: 127.0.0.1` 即可通过该判断。
- 根因是把“网络来源”当作身份凭证，同时信任了一个可由客户端直达的请求头来重写网络来源字段；HTTP 头本身没有可信性，只有前置代理实测写入后才可信。

## 触发条件

- PHP 代码（常见于 `common.inc`/`init.php` 等全局引导文件）存在用 `HTTP_FASTLY_CLIENT_IP`（或同类 `HTTP_<CDN>_CLIENT_IP`）覆写 `$_SERVER['REMOTE_ADDR']` 的逻辑；
- 目标可被直接访问，或前置代理/网关不会覆盖或剔除客户端自带的 `Fastly-Client-IP` 头；
- 应用存在以 `REMOTE_ADDR` 判定来源（127.0.0.1 / 内网段 / IP 白名单）的访问控制或敏感接口。

## 利用步骤

1. 审源码或在报错/公开源码中确认全局引导存在 `HTTP_FASTLY_CLIENT_IP → REMOTE_ADDR` 的赋值；确认目标域名可直连。
2. 先不带该头请求受限接口，确认被拒（如明确提示仅本地访问/403）。
3. 加上 `Fastly-Client-IP: 127.0.0.1` 再请求，确认通过仅本机校验（在 WebPageTest 场景中即能远程调用 `workdone.php`）。
4. 结合该受限接口自身的功能继续利用（如 WebPageTest 里 `workdone.php` 的 zip 上传经 SecureDir 竞态拿 RCE）。

## PoC

```http
GET /work/workdone.php HTTP/1.1
Host: wpt.example.com
Fastly-Client-IP: 127.0.0.1
```

（将头值换成 127.0.0.1 或目标白名单内的内网 IP；同类可尝试的头名还包括 X-Forwarded-For、X-Real-IP 等，但本卡针对的是源码显式读取 `HTTP_FASTLY_CLIENT_IP` 并写入 `REMOTE_ADDR` 的写法。）

## 变体与关联

- 关联：`web-generic-auth-xforwarded-for-ip-whitelist-bypass`（应用直接把 X-Forwarded-For 当白名单比对）；本卡是变体——引导代码把 CDN 头写进 `REMOTE_ADDR`，所有基于 `REMOTE_ADDR` 的判断都被整体污染。
- 变体：其他 CDN/负载均衡还原头（`True-Client-IP`、`CF-Connecting-IP`、`X-Real-IP`）若被同样方式无条件写入 `REMOTE_ADDR`，利用方式相同；若 `HTTP_FASTLY_CLIENT_IP` 不存在时才会回落取 `REMOTE_ADDR`，则伪造该头同样生效。
- 关联：与 Host 头 localhost 绕过（`web-generic-auth-host-header-localhost-auth-bypass`）同属“把客户端可控头当成本机/内网信任凭证”的家族。
- 后续利用：WebPageTest `workdone.php` 的 zip 上传 + `SecureDir` 删除竞态 RCE 见 `web-generic-file-upload-webpagetest-workdone-zip-race`。

## 检测与防御

- 只在来自可信 CDN 的请求上接受该类头：在网络层限制源站只允许 CDN 回源 IP 访问，或由边缘节点强制覆盖/清除客户端传入的 `Fastly-Client-IP`。
- 代码层不要用请求头覆盖 `REMOTE_ADDR`；需要真实 IP 时解析可信代理链（如 REMOTE_ADDR 属于可信代理才读取 XFF 并取最右不可信值），并保留原始 `REMOTE_ADDR` 供访问控制使用。
- 对“仅本机/内网可访问”的接口不要只校验 `REMOTE_ADDR`，叠加鉴权令牌或绑定本机监听地址（如只监听 127.0.0.1）。
- 检测：访问日志中出现带 `Fastly-Client-IP` 等 CDN 头却来自非 CDN 回源 IP 的请求；受限脚本接口被外部 IP 访问的记录。
