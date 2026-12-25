---
id: web-java-deser-hessian-solon-application-hessian-content-type-entry
title: Solon REST 接口 application/hessian 请求体自动 Hessian2 反序列化（changeBody→Hessian2Input.readObject）
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: solon-hessian-action-executor-body-readobject
tags:
- java
- solon
- hessian
- deserialization
- entry-point
- content-type
- rest
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1098
  verified_at: '2026-12-13T00:34:37+08:00'
  notes: 已对照原文与图1 changeBody tested后Hessian2Input.readObject核对；已把PoC方法由POST改为原文实测的GET携带请求体，黑名单与overlong绕过描述一致
url: /docs/web/java/deserialization/hessian/web-java-deser-hessian-solon-application-hessian-content-type-entry/
draft: false
kb_aliases:
- Solon Hessian 入口
- HessianActionExecutor.changeBody
- application/hessian Content-Type
- Solon 反序列化
- solon-serialization-hessian
---

## 一句话结论

Solon 框架在启用 Hessian 序列化模块后，凡收到 `Content-Type: application/hessian` 的 REST 请求，都会在 `ActionExecuteHandlerDefault.changeBody`（`HessianActionExecutor`）中把原始请求体直接交给 `Hessian2Input.readObject()`，此时尚未进入业务参数绑定与校验；只要接口可达，攻击者就能向请求体投递任意 Hessian2 gadget 流触发反序列化 RCE。本文环境还在 `changeBody` 里插入了基于 KMP 的字节级类名黑名单 `tested()`，可通过 UTF-8 overlong 编码与黑名单差集继续绕过。

## 原理

- Solon 是国产 Java 应用框架，通过 `solon-serialization-*` 系列模块支持多种请求体序列化。Hessian 模块对应 `org.noear.solon.serialization.hessian`，其 `HessianActionExecutor` 负责把请求体还原为方法参数。
- 关键代码在 `org.noear.solon.core.handle.ActionExecuteHandlerDefault.changeBody`：`byte[] body = ctx.bodyAsBytes(); if (tested(body)) return null; Hessian2Input hi = new Hessian2Input(new ByteArrayInputStream(body)); return hi.readObject();`。反序列化发生在参数映射之前，请求体完全由攻击者控制。
- `Hessian2Input.readObject()` 会按流中的类名通过 `Class.forName` 加载并实例化类，并触发 `readObject`/`equals`/`hashCode`/`toString` 等 gadget 方法；框架层没有默认的类允许列表，安全边界完全取决于是否额外配置了黑/白名单。
- 本文目标的 `tested(body)` 是对原始字节做多模式 KMP 匹配，把危险类名当字节串扫描。这种检测只看原始字节，因此可用 UTF-8 overlong 编码把类名中的 ASCII 字符改写成两字节形式，序列化语义不变而字节匹配失效（见既有卡 `web-java-deser-hessian-utf8-overlong-encoding-bypass`）。
- 目标的自定义 `ClassFactory` 黑名单与标准 hessian-lite DENY_CLASS 存在差集（例如缺少 `sun.print.`），可从差集中选择未被封禁的 sink；本文最终使用 `XString.equals → fastjson JSONObject.toString → UnixPrintServiceLookup.getDefaultPrintService` 的既有链（见 `web-java-deser-hessian-dubbo-cve-2022-39198-xstring-jsonobject-unixprint-getter`）。
- 入口与 gadget 解耦：Solon 入口只负责把不可信字节送进 Hessian；危害由 Hessian gadget 链决定，因此任何在目标 classpath 上可用的 Hessian 链都能直接复用。

## 触发条件

- 目标为 Solon 应用，classpath 含 hessian 序列化模块（如 `solon-serialization-hessian`），并注册了可接收请求体的 REST 接口。
- 攻击者可达该接口，且网关/框架未拒绝 `application/hessian` 请求。
- 未启用严格的类允许列表；或黑名单存在可绕过的字节匹配/差集缺口。
- 目标 classpath 存在可用 gadget 依赖（fastjson、Spring、Groovy 等）或 JDK 原生链可用。

## 利用步骤

1. 指纹识别 Solon：响应头/错误页/默认 JSON 结构、`X-Powered-By` 或静态路径特征；也可从源码或依赖确认 `solon-serialization-hessian`。
2. 枚举 REST 接口（如 `/api/rest/...`），确认哪个接口会把请求体交给框架反序列化（文中为 GET 接口携带请求体，关键是 Content-Type）。
3. 按目标依赖选择 Hessian2 gadget 链，生成序列化字节（`.ser`）；黑名单存在时先做差集分析或 overlong 编码处理。
4. 以 `Content-Type: application/hessian` 把 `.ser` 作为请求体发送，触发 `changeBody` 中的 `readObject()`。
5. 用 DNS/延时/命令副作用验证执行；不出网时改用应用自身业务接口回显（见 `web-java-rce-no-egress-business-api-write-read-echo`）。

## PoC

```bash
# 入口确认/投递：请求体为任意 Hessian2 序列化流（原文实测为 GET 接口携带请求体）
curl -i -X GET "http://<target>/api/rest/book/getBook" \
  -H "Content-Type: application/hessian" \
  --data-binary @payload.ser
```

```text
// 对应框架代码（changeBody）
byte[] body = ctx.bodyAsBytes();
if (tested(body)) return null;                 // 可选的自定义字节黑名单
Hessian2Input hi = new Hessian2Input(new ByteArrayInputStream(body));
return hi.readObject();                        // 反序列化发生在参数绑定之前
```

## 变体与关联

- 变体：其他 Solon 序列化模块（fastjson/jackson/kryo 等）同样在 `changeBody` 阶段处理请求体，若允许攻击者指定 Content-Type，可切换到对应反序列化器寻找入口。
- 变体：`x-application/hessian` 是 HessianServlet 系的 Content-Type，与 Solon 的 `application/hessian` 不同，遇到时按 HessianServlet 协议封装 payload（见 `web-java-deser-hessian-hessianservlet-argument-header-entry`、`web-java-deser-hessian-exporter-servlet-protocol-header-wrap`）。
- 关联：[[web-java-deser-hessian-utf8-overlong-encoding-bypass]]（字节黑名单绕过）、[[web-java-deser-hessian-dubbo-cve-2022-39198-xstring-jsonobject-unixprint-getter]]（本文复用的 XString/UnixPrintServiceLookup 链）、[[web-java-deser-hessian-jsonarray-tostring-solon-datasource-h2-init]]（Solon 场景下另一条 toString 触发链）。
- 边界：服务端未启用 Hessian 模块、网关拒绝该 Content-Type、或配置了严格类允许列表时入口不可用；黑名单若覆盖全部可用 gadget，则需继续寻找差集或改走其他入口。

## 检测与防御

- 修复：不需要 Hessian 序列化的业务不要引入该模块；网关层只放行 `application/json` 等必要 Content-Type，拒绝 `application/hessian`。
- 加固：框架层配置严格类允许列表而非字节黑名单；升级 Solon 与 hessian-lite；对反序列化入口做鉴权与来源限制。
- 检测：访问日志中出现 `Content-Type: application/hessian` 的请求；请求体包含 Hessian 魔术字节/大量类名字符串；同一接口短时间出现异常大 body 或异常类名。
