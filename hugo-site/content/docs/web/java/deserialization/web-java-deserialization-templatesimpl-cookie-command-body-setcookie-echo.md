---
id: web-java-deserialization-templatesimpl-cookie-command-body-setcookie-echo
title: TemplatesImpl 反序列化回显：从 Cookie 取命令并同时写响应体与 Set-Cookie，规避代理剥头与错 response
type: scenario
domain: web
path: web/java/deserialization
technique: templatesimpl-cookie-command-body-setcookie-echo
tags:
- java
- deserialization
- templatesimpl
- echo
- cookie
- set-cookie
- servlet
- xstream
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V874
  verified_at: '2026-11-16T21:15:09+08:00'
  notes: '已对照原文与全部 5 张图片核对：图04/05 为 POST /xml、/json 带 Cookie bc=1，响应 Set-Cookie: RCE=CVE-2021-39149 与 body 同串回显。已修正两处：①原文删掉的是『p==null 且 o 为 HttpServletResponse 时直接 p=o』的代码（该 response 不是通过当前 request.getResponse() 取得），原卡误写成『避免使用 request.getResponse()』，已改为正确表述；②补充说明原文测试移除了 Runtime 执行部分，写入固定串 CVE-2021-39149，真实命令执行未演示。staging 与 knowledge 已同步。dedup 候选均为不同回显技术（AllEcho 深度反射、SpringEcho 头通道等），Cookie+body/Set-Cookie 双通道与错 response 处理为差异点，force 成立；dup-scan 无本卡 pair；回显卡无组件版本，未设 affected_versions。未复跑'
url: /docs/web/java/deserialization/web-java-deserialization-templatesimpl-cookie-command-body-setcookie-echo/
draft: false
kb_aliases:
- 反序列化回显 Cookie 通道
- Set-Cookie 回显
- TemplatesImpl 回显马
- fnmsd 回显改造
- Cookie 命令通道
- 双通道回显
---

## 一句话结论

在 TemplatesImpl 类反序列化 RCE 中，回显字节码可以把命令参数放在 `Cookie` 而不是自定义 HTTP 头里（代理/网关通常会保留 Host 与 Cookie，却可能剥掉自认为无用的自定义头），并同时把命令输出写入响应 body 和 `Set-Cookie` 响应头；同时要避免从对象图里随手取 `HttpServletResponse`（这不是通过当前请求的 `request.getResponse()` 拿到的，可能写到别的请求的 response），改为按当前请求精确匹配 request/response。原文在自建 XStream `/xml` 与 `/json` 接口上，用该回显字节码分别拿到 body 与 `Set-Cookie` 中的 `CVE-2021-39149`。

## 原理

- **回显需要拿到当前请求的 request/response**：反序列化触发的代码运行在容器处理请求的线程中（TemplatesImpl 字节码在 `getTransletInstance` 时实例化执行），必须通过线程上下文/对象图反射定位本次请求的 `HttpServletRequest` 与 `HttpServletResponse`，才能读取参数并写回结果。
- **命令通道选 Cookie 的原因**：中间代理、WAF、负载均衡常会删除不认识的请求头（如 `cmd:`、`X-Cmd:`），而 `Host`、`Cookie` 属于基础头通常原样透传；把命令放在 `Cookie`（如 `bc=<base64 命令>` 或特定 cookie 名）可提高复杂网络环境下的可达性，也便于与正常业务 Cookie 混在一起。
- **双通道写出**：只写 body 时，若前端有统一错误页、网关缓存或响应被压缩改写，回显可能丢失；同时写 `Set-Cookie: RCE=<输出>` 让攻击者从响应头直接取值，body 作为第二条通道，两者互为兜底。
- **为何删掉 `p == null && HttpServletResponse.isAssignableFrom(o.getClass())` 直接取 response 的代码**：这样从对象图里扫到的 `HttpServletResponse` 不是通过当前请求的 `request.getResponse()` 取得的，可能是容器内其他请求/包装对象，会把回显写到别的 response 导致看不到回显；改造后的逻辑先按 Cookie 中的标记值精确匹配当前 request，再取与其配对的 response。
- **与 AllEcho 的区别**：AllEcho 靠深度反射遍历线程字段自动找 request/response；本卡在其基础上明确了命令通道（Cookie）与输出通道（body + Set-Cookie）的工程化选择，解决代理剥头与错 response 两类实战问题。

## 触发条件

- 目标存在可执行 TemplatesImpl 字节码的 Java 反序列化入口（XStream/Fastjson/Jackson/原生等），且漏洞点能加载攻击者提供的 translet 字节码。
- 运行在 Servlet 容器（Tomcat 等），攻击者能发送 HTTP 请求并读取响应（body 与响应头）。
- 回显字节码可执行（无 SecurityManager 限制反射/setAccessible），且攻击者能控制一个 Cookie 传递命令。
- 命令输出长度适中（Cookie 值有长度限制，过长需改走 body 或分段）。

## 利用步骤

1. 编写回显 translet 类（实现 `AbstractTranslet`），在静态初始化/构造器中定位当前 request/response，读取指定 Cookie 作为命令，执行后把输出写入 response body 与 `Set-Cookie`。
2. 用 ysoserial `Gadgets.createTemplatesImpl` 或等价方式把该类编译后的字节码放入 TemplatesImpl 的 `_bytecodes`，生成反序列化 payload（XStream XML/JSON、Fastjson 等按入口选择）。
3. 发送请求：在 Cookie 中带上命令标记（原文为 `bc=1` 之类），POST payload 到 `/xml` 或 `/json` 接口。
4. 从响应 body 与 `Set-Cookie` 两处读取命令输出；如 body 被改写，仍可用响应头取值。
5. 验证无误后替换为实际命令（whoami、读取文件等），并注意清理/降低请求特征。

## PoC

请求/响应形态（原文截图）：

```http
POST /xml HTTP/1.1
Host: 127.0.0.1:8080
Cookie: bc=1
Content-Type: text/plain

<XStream CVE-2021-39149 payload，bytecode 为回显 translet>
```

```http
HTTP/1.1 200
Set-Cookie: RCE=CVE-2021-39149
Content-Length: 16

CVE-2021-39149
```

（`/json` 接口同样适用；回显字节码本身为自编译类，原文未给出完整源码，核心逻辑为：Cookie 取命令 → 定位当前 request/response → 输出写 body + Set-Cookie。注意原文该测试仅为验证回显可行性，已移除 `java.lang.Runtime` 执行部分，Cookie `bc=1` 用于匹配当前请求，body/Set-Cookie 写入的是固定串 `CVE-2021-39149` 而非真实命令输出，真实命令执行未在原文中演示。）

## 变体与关联

- XStream CVE-2021-39149 的 XML 链见 [[web-java-deserialization-xstream-cve-2021-39149-dynamicproxy-tracing-templatesimpl-rce]]，JSON 变体见 [[web-java-deserialization-xstream-cve-2021-39149-json-jettison]]；本卡是其回显工程化。
- 通用深度反射回显见 [[web-java-deserialization-allecho-depth-reflect-request-response-echo]]；Spring 环境读请求头回显见 [[web-java-framework-spring-requestcontextholder-cmd-header-echo]]。
- Cookie 反序列化 + SpringEcho 的完整案例见 [[web-java-deserialization-cookie-userinfo-cc8-springecho]]。
- 其他容器取 request/response 的路径（Resin/Jetty/JBoss）见各组件回显卡。

## 检测与防御

- 检测：响应中出现异常的 `Set-Cookie`（值像命令输出/包含系统信息），同一接口 body 与响应头同时出现相同随机串；请求 Cookie 中含 base64/命令特征；反序列化异常栈中出现 TemplatesImpl/translet 类。
- 防御：升级反序列化库并启用类型白名单；对不可信输入禁用 TemplatesImpl/动态代理；WAF 同时检查请求 Cookie 与响应 Set-Cookie；限制响应头长度与异常 Cookie 值。
- 加固：以低权限运行容器、开启 SecurityManager（如可用）/模块封装限制反射；对反序列化入口做鉴权与请求体大小限制。
