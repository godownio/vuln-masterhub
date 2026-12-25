---
id: web-python-framework-werkzeug-debug-trusted-hosts-host-bypass
title: Werkzeug 3.0.3+ 调试控制台 trusted_hosts 限制绕过：Host 头改 127.0.0.1/localhost 远程访问 /console
type: scenario
domain: web
path: web/python/framework
technique: werkzeug-debug-trusted-hosts-host-header-bypass
tags:
- werkzeug
- flask
- debug
- host-header
- bypass
- console
- pin
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
affected_versions: Werkzeug >= 3.0.3（trusted_hosts 于 3.0.3 引入，原文实测 3.0.3/3.0.4）
verification:
  verified_by: V1138
  verified_at: '2026-12-13T09:04:21+08:00'
  notes: 已对照原文与图18至27核对；Host改127.0.0.1或localhost绕过trusted_hosts实测一致；版本按图19versionadded设为大于等于3.0.3
url: /docs/web/python/framework/web-python-framework-werkzeug-debug-trusted-hosts-host-bypass/
draft: false
kb_aliases:
- Werkzeug trusted_hosts 绕过
- /console 400 Bad Request
- Host 127.0.0.1 绕过
- Flask debug console 远程访问
- DNS rebinding 防护绕过
- Werkzeug 3.0.3 控制台限制
---

## 一句话结论

Werkzeug 3.0.3 起给调试器加了 `trusted_hosts = [".localhost", "127.0.0.1"]`：请求的 Host 不在白名单时，`/console` 直接返回 400 Bad Request。该限制按请求的 Host 头判定，而开发服务器并不校验 Host 与实际地址的一致性；远程攻击者只要把 `Host` 头改成 `127.0.0.1` 或 `localhost`，即可重新拿到交互式调试控制台页面，再结合 PIN/认证 cookie 执行任意 Python。

## 原理

- Werkzeug 3.0.3 为防 DNS rebinding 引入 `DebuggedApplication.trusted_hosts`（默认 `[".localhost", "127.0.0.1"]`，`.localhost` 指其子域），在进入调试器逻辑前检查请求 Host 是否匹配；不匹配则返回 400，防止攻击者用自己域名解析到受害者内网调试器。
- 这个检查读的是 HTTP `Host` 头（由客户端提供），而不是 TCP 对端地址；Flask/Werkzeug 开发服务器不强制 Host 与监听地址一致，因此直接发包的客户端可以把 Host 伪造成回环域名。
- 校验通过后 `/console` 的页面、资源与 `__debugger__` 接口行为与正常回环访问一致：仍需要正确的 PIN 认证（或伪造认证 cookie）和 `s`、`frm` 参数才能执行代码。
- 该绕过之所以有实际意义：新版本部署在 0.0.0.0 上时，浏览器直接访问会被 400 挡住，容易被误判为“无法远程利用”；抓包改 Host 即可恢复完整攻击面。
- 原文在 3.0.3/3.0.4 环境实测：真实 Host 访问返回 400，Host 改为 127.0.0.1 后返回 200 与 Interactive Console 页面，随后带伪造 cookie 执行命令。

## 触发条件

- Flask 以 debug 模式运行，Werkzeug 版本 >= 3.0.3（存在 trusted_hosts 检查），调试服务可从攻击者网络访问（如 `host="0.0.0.0"`）。
- 攻击者使用可直接控制 Host 头的客户端（curl/Burp/自写脚本）；浏览器通常不能随意改 Host。
- 已知目标调试器 PIN 的计算要素或已能伪造认证 cookie（见关联卡）。
- 目标没有在反向代理层额外校验 Host。

## 利用步骤

1. 用真实 Host 访问 `/console`，确认返回 400 Bad Request（或响应头 Server 为 Werkzeug/3.0.3+）。
2. 保持目标 IP/端口不变，将请求的 `Host` 改为 `127.0.0.1`（或 `localhost`）重发。
3. 页面返回 Interactive Console（200）即绕过成功。
4. 继续收集 PIN 六要素计算 PIN，或直接伪造 `__wzd` 认证 cookie，携带 `__debugger__=yes&cmd=<python>&frm=<frame>&s=<SECRET>` 执行任意代码。

## PoC

```http
GET /console HTTP/1.1
Host: 127.0.0.1
Connection: close
```

对比请求（被拦截）：

```http
GET /console HTTP/1.1
Host: 175.27.x.x:5000
Connection: close
```

前者返回 200 的 `Interactive Console` 页面，后者返回 400 Bad Request。

## 变体与关联

- Host 变体：`localhost`、`127.0.0.1`、`.localhost` 的子域（如 `a.localhost`）均落在默认白名单；若目标自定义了 trusted_hosts，按其允许域构造。
- 版本边界：3.0.3 以下无此检查，远程可直接访问；3.0.3+ 需本绕过后再走 PIN 认证。
- 关联：[[web-python-framework-flask-werkzeug-debug-pin-forgery]]（PIN 六要素计算与 pinauth）；[[web-python-framework-werkzeug-debug-auth-cookie-offline-forge]]（无法读取 Set-Cookie 时手算认证 cookie）。
- 边界：若通过反向代理访问且代理强制改写/校验 Host，或调试器只绑定 127.0.0.1 无法从外部建连，则不成立。

## 检测与防御

- 检测：日志中出现外部来源 IP 请求 `Host: 127.0.0.1`/`localhost` 访问 `/console`；`/console` 先 400 后 200 的重试模式；`__debugger__=yes`、`pinauth`、`frm=` 参数。
- 防御：生产环境关闭 debug；调试器只绑定 127.0.0.1；用 `WERKZEUG_DEBUG_PIN` 固定随机 PIN；升级 Werkzeug 并保持 trusted_hosts 默认配置；在反向代理层校验 Host 并阻断调试路径。
- 加固认知：trusted_hosts 只防浏览器发起的 DNS rebinding，不防能自定义 Host 头的直接客户端；不能把它当作远程访问保护。
