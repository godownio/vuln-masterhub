---
id: web-generic-goahead-websredirect-host-uninitialized-memory-leak
title: GoAhead websRedirect 超长 Host 头：scopy 失败不写栈缓冲区，302 跳转响应泄露内存
type: scenario
domain: web
path: web/generic
technique: goahead-websredirect-host-uninitialized-stack-memory-leak
tags:
- goahead
- embedded-web
- host-header
- uninitialized-memory
- information-disclosure
- stack-leak
- redirect
- scopy
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: GoAhead 4.X - 5.0
verification:
  verified_by: V1238
  verified_at: '2026-12-14T09:10:55+08:00'
  notes: 已对照原文与 2 张图片核对：websRedirect 中 scopy(hostbuf,256,host) 超长时返回 -1 不写入、hostbuf 未初始化，经 Location 头与跳转正文回显栈残留；版本 4.X-5.0 为原文明确表述；原文无 CVE 编号。未实际复现。
url: /docs/web/generic/web-generic-goahead-websredirect-host-uninitialized-memory-leak/
draft: false
kb_aliases:
- GoAhead 内存信息泄漏
- websRedirect hostbuf 未初始化
- 超长 Host 头泄露栈内存
- scopy 返回 -1 未写入导致信息泄露
---

# 一句话结论

GoAhead 4.X 至 5.0 的 `websRedirect` 把 Host 头拷入 256 字节栈缓冲区 `hostbuf` 时，若 Host 长度超过 `ME_GOAHEAD_LIMIT_STRING`(256)，`scopy` 直接返回 -1 且既不拷贝也不补 NUL 结尾，`hostbuf` 保持未初始化的栈残留数据；随后 `makeUri` 用这块残留数据拼接跳转 URI，经 302 响应的 `Location` 头和跳转 HTML 正文回显给客户端，造成远程未认证栈内存信息泄露。

# 原理

- GoAhead 处理重定向路由（route.txt 中配置 `redirect=`）时进入 `http.c` 的 `websRedirect(wp, uri)`。
- 函数内声明栈缓冲区 `char hostbuf[ME_GOAHEAD_LIMIT_STRING]`（该宏值为 256），然后执行 `scopy(hostbuf, sizeof(hostbuf), host)`，`host` 取自请求 Host 头（`wp->host`，缺省回退 `websHostUrl`）。
- `scopy(dest, destMax, src)` 的实现是：`len = slen(src); if (destMax <= len) return -1; strcpy(dest, src);`。当 Host 长度 >= destMax 时函数直接返回 -1，**既没有向 hostbuf 写入任何内容，也没有写字符串终止符**。
- `websRedirect` 未检查 `scopy` 的返回值，`hostbuf` 也未预先清零/初始化，因此其中保留的是该栈帧复用到的历史栈数据（局部变量、返回地址残留、先前调用的字符串等）。
- 后续 `makeUri(scheme, hostbuf, port, uri)` 把 `hostbuf` 当作 C 字符串拼接进跳转 URL，结果同时进入两个出口：`websWriteHeaders(wp, len + 2, uri)` 生成的 `Location` 响应头，以及 `sfmt("<html>... <a href=\"%s\">...", uri)` 生成的跳转页面正文。由于 `strcpy`/字符串处理以第一个 NUL 为界，泄露长度取决于残留数据中的 NUL 位置，通常可得到一段可读的栈字节。
- 危害成立的原因：攻击者无需认证，仅靠一个超长 Host 头即可让服务器把进程栈内存内容回显到 HTTP 响应中；泄露的指针/字符串可用于绕过 ASLR、获取堆栈布局或窥探进程内的敏感数据，为后续利用提供信息。

# 触发条件

- 目标运行 GoAhead 4.X - 5.0。
- 服务端存在会触发重定向的入口：如 route.txt 配置 `route uri=/ auth=form handler=continue redirect=401@/login.html`（访问未授权路径时跳转到登录页），或任意命中 `websRedirect` 的跳转路由。
- 请求的 Host 头长度 >= 256 字节（`ME_GOAHEAD_LIMIT_STRING`），使 `scopy` 走 `destMax <= len` 分支。
- 无认证要求；单个 HTTP 请求即可。

# 利用步骤

1. 确认目标为 GoAhead（指纹、默认页面、`Server` 头等），并找到一个会返回 302 跳转的路径（如访问受保护路由被重定向到 login.html）。
2. 用代理工具（Burp Repeater）或脚本构造请求，把 Host 头替换为 256 字节以上的超长值（例如 256 个 `8` 或其他字符）。
3. 发送请求，观察 302 响应的 `Location` 头与 HTML 正文：本应是 Host 的位置出现乱码/二进制残留，即栈内存泄露。
4. 多次重放可采样不同栈内容（栈布局随请求处理变化），从泄露片段中提取指针、路径、配置字符串等敏感信息。

# PoC

最小请求（Host 需 >= 256 字节）：

```http
GET / HTTP/1.1
Host: 88888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888888
Connection: close
```

（Host 值为 256 个 `8`。）服务端命中重定向路由后返回类似：

```http
HTTP/1.1 302 Redirect
Location: http://<栈残留字节>:8888/login.html

<html><head></head><body>
This document has moved to a new <a href="http://<栈残留字节>:8888/login.html">location</a>.
...
```

原文复现中 Host 位置出现 `0 `!p` 等乱码片段，证明回显的是未初始化的栈内容而非请求数据。无独立脚本 PoC，原文使用 Burp Suite 手工重放。

# 变体与关联

- 同类缺陷模式：拷贝函数"长度超限即静默失败"且调用方不检查返回值、缓冲区不初始化，是嵌入式 Web 服务器中常见的信息泄露根因；任何调用 `scopy` 前未清零 `hostbuf` 的 `websRedirect` 路径都受影响（协议切换分支 `makeUri(scheme, hostbuf, 0, wp->url)` 与相对路径分支同样使用该缓冲区）。
- 与 Host 头处理类问题（Host 头校验绕过、Host 注入影响缓存/密码重置链接）不同，本场景的核心是超长输入触发未初始化内存回显，而非头值被信任。
- 泄露可用于配合后续内存破坏类漏洞绕过 ASLR，或单独作为敏感信息泄露。

# 检测与防御

- 检测：向会触发跳转的路径发送 Host 长度 >= 256 的请求，检查 302 的 `Location` 与正文中是否出现与 Host 无关的字节；对比正常 Host 与超长 Host 两次响应；对嵌入式设备做 GoAhead 版本指纹识别。
- 防御：`websRedirect` 中把 `hostbuf` 清零（memset）并在 `scopy` 返回 -1 时拒绝请求或回退到服务器自身主机名；在反向代理/网关层限制 Host 头长度（如 <= 255）；升级到修复该问题的 GoAhead 版本（原文未给出具体修复版本，仅标注 4.X - 5.0 受影响）。
- 加固：编译期开启栈初始化（如 GCC `-ftrivial-auto-var-init=zero`）可降低此类未初始化栈泄露的收益，但不能替代代码修复。
