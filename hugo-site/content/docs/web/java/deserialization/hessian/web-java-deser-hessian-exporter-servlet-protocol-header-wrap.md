---
id: web-java-deser-hessian-exporter-servlet-protocol-header-wrap
title: HessianServiceExporter/HessianServlet 反序列化 payload 协议头封装：H/C/c 三种入口前缀（Hessian2 需追加 C，c 分支用 readHeader 触发 readObject）
type: scenario
domain: web
path: web/java/deserialization/hessian
technique: hessian-exporter-servlet-protocol-header-payload-wrap
tags:
- java
- hessian
- deserialization
- hessian-servlet
- hessian-service-exporter
- spring
- protocol-header
- gadget
- payload-adaptation
- rce
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1021
  verified_at: '2026-12-10T02:40:37+08:00'
  notes: 已对照原文并补读关键图 10/26：07/09 为 HessianExporter.doInvoke 的 H/C/c 分支源码（H 校验 major==0x02、C 分支 reset 后 readCall、c 分支按 major 选择输出流、否则抛 Expected H/C/c），10 为 Version not understood，11 为 readCall 要求 C(0x43)，13 为 readMethod 异常 toString 栈含 LinkedList/UIDefaults/SwingLazyValue gadget-chains（对应触发条件中的链描述），19/20 为 HessianSkeleton.invoke 的 readHeader->readObject 与 HessianInput.readHeader 的 H+两字节长度+parseChar 读名，22/23/25 为 HessianServlet.service 的 POST 检查/pathInfo/id/ejbid 与 HESSIAN_2 分支 readCall 需 C。卡片标题、H/C/c 前缀矩阵、c 分支 H 0x00 0x03abc 假 Header、HessianServlet 无 C 分支等均与原文一致。dedup_review 成立：既有 hessianservlet-argument-header-entry 卡聚焦 home API 手搓业务调用（c 02 00 + m/参数、Header 值 sink），本卡新增 Exporter 三分支矩阵与预生成 gadget payload 适配，c+H 假 Header 有交叠但整体非同链，保留。原文仅给环境版本（图中 spring-web 5.3.28），无受影响区间声明，已 set-versions --clear。其余 16 张为报错面板/配置/访问特征/源码上下文截图，正文与已读图已覆盖，策略性未读。
url: /docs/web/java/deserialization/hessian/web-java-deser-hessian-exporter-servlet-protocol-header-wrap/
draft: false
kb_aliases:
- HessianServiceExporter 反序列化入口
- HessianServlet 协议头
- Hessian2 调用前导 C
- HessianInput readHeader 触发
- gadget 链 payload 协议头封装
- Expected 'H'/'C' (Hessian 2.0) or 'c'
- Version is not understood
---

## 一句话结论

常见 chains 工具生成的 Hessian gadget payload 是针对「直接 `new HessianInput(is).readObject()`」的自封装入口（如 xxl-job）的裸序列化流；打 Spring `HessianServiceExporter` 或 Caucho `HessianServlet` 时，入口会先做协议头分派，必须给 payload 加对应前缀才能进入 `skeleton.invoke` 触发反序列化：Hessian2 用 `H\x02\x00\x43`（`Hessian2Input.readCall()` 还要求下一个字节是 `C`）、仅 `HessianServiceExporter` 支持的 C 分支用单字节 `\x43`、Hessian1 的 c 分支用 `c\x02\x00` 并把 `H\x00\x03abc` 当作假 Header 名，让 `HessianSkeleton` 的 `readHeader()→readObject()` 读掉后续 Hessian1 对象图。

## 原理

- **两个入口都只收 POST**：`HessianServiceExporter.handleRequest` 非 POST 抛 `HttpRequestMethodNotSupportedException`，页面回显 `HessianServiceExporter only supports POST requests`（Whitelabel 405）；`HessianServlet.service` 非 POST 直接输出 `Hessian Requires POST`。两者响应 `Content-Type: x-application/hessian`，POST 后分别进入 `HessianExporter.doInvoke` / `HessianSkeleton.invoke(InputStream,...)` 做协议头分派。
- **HessianServiceExporter（Spring）的 doInvoke 分派**：读首字节 `code`：
  - `'H'`：再读 major、minor，`major` 必须为 `0x02`，否则抛 `Version x.y is not understood`；随后 `new Hessian2Input` 并调用 `in.readCall()`，而 `Hessian2Input.readCall()` 要求下一个字节是 `'C'`（0x43），否则抛 `expected hessian call ('C')`。因此 Hessian2 分支的完整前导是 `H 0x02 0x00 0x43`。
  - `'C'`：`isToUse.reset()` 回滚流后新建 `Hessian2Input` 重新读取——回滚后首字节 `C` 正好被当作 call tag 消费，所以只需在最前面加一个 `\x43`。注释明确该分支 "not handled in HessianServlet"，即 C 只适用于 Exporter。
  - `'c'`：再读 major、minor，新建 `HessianInput`（Hessian 1.0），major≥2 用 `Hessian2Output` 否则 `HessianOutput`；分支本身不校验版本字节，前导为 `c\x02\x00`。
  - 其它首字节：抛 `Expected 'H'/'C' (Hessian 2.0) or 'c' (Hessian 1.0) in hessian input at <code>`。裸 chains payload 首字节不是这三种，直接报该错。
- **HessianServlet（Caucho）的分派**：`service()` 取 `pathInfo` 作 serviceId、`id`/`ejbid` 参数作 objectId，调用 `invoke(is, os, objectId, factory)` → `HessianSkeleton.invoke(InputStream...)` → `HessianInputFactory.readHeader` 直接读 3 个字节：`'c'`（后两字节 major/minor，按 major≥2 选 `CALL_1_REPLY_2`，否则 `CALL_1_REPLY_1`）、`'r'`（REPLY_1）、`'H'`（HESSIAN_2）；没有 `'C'` 分支。`HESSIAN_2` 分支同样 `new Hessian2Input + readCall()`，也需要 `'C'`，所以 H 前导与 Exporter 相同：`H\x02\x00\x43`。
- **反序列化 sink 在 skeleton.invoke(Object, AbstractHessianInput, output)**：先 `in.skipOptionalCall()`，然后 `while ((header = in.readHeader()) != null) { Object value = in.readObject(); context.addHeader(header, value); }`——**Header 值直接反序列化**，之后才 `readMethod()`/`readMethodArgLength()`/反射调用业务方法。因此只要让 `readHeader()` 返回非 null，其后的对象图就会在业务方法执行前被 `readObject`。
- **Hessian1 分支为什么要假 Header**：`HessianInput.readMethod()` 要求 tag 为 `'m'`（方法名按字符读），不像 Hessian2 的 `readCall/readString` 路径能顺带触达 readObject；直接用 chains 工具生成的 Hessian2 对象图喂 Hessian1 输入会在 `readMethod` 处报 `expected hessian method ('m')`。而 `HessianInput.readHeader()` 的逻辑是：首字节必须 `'H'`，随后两字节按 `(高字节<<8)+低字节` 取长度，再读该长度个字符作为 Header 名。构造 `H\x00\x03abc`（长度 3、名称 abc）就让循环进入 `in.readObject()`，把紧随其后的 Hessian1 对象图反序列化——前缀因此是 `c\x02\x00` + `H\x00\x03abc`，`abc` 还能天然充当垃圾填充。
- **为什么普通工具打不通**：原文所述生成器（web-chiasn 等）只输出满足原生 Hessian 反序列化的裸流，没有这两类组件的分派头；错误信息（`Expected 'H'/'C' (Hessian 2.0) or 'c' in hessian input at 31`、`Version 67.48 is not understood`）正是首字节/版本字节被分派逻辑误读的产物。

## 触发条件

- 目标暴露 Spring `HessianServiceExporter`（典型 XML：`<bean name="/HessianService" class="org.springframework.remoting.caucho.HessianServiceExporter">`）或 Caucho `HessianServlet` 派生的 Servlet 端点，POST 可达且无鉴权/网络限制。
- classpath 存在 Hessian 可利用 gadget 链（原文用 `java.util.LinkedList` / `javax.swing.UIDefaults` / `sun.swing.SwingLazyValue` 系链），且未启用 SerializerFactory 类白名单。
- 使用的 Hessian/Spring 版本行为与原文一致（原文环境 spring-web 5.3.28、hessian 4.0.60）；版本升级可能改变分派逻辑，需对照源码。
- gadget 的最终危害（命令执行或 JNDI 出网）取决于链与目标依赖，协议头封装只负责把 payload 送进 readObject。

## 利用步骤

1. 识别入口：POST 探测。405 文案 `HessianServiceExporter only supports POST requests` → Exporter；`Hessian Requires POST` → HessianServlet（注意非 POST 即返回该句）。
2. 先用任意未加协议头的 hessian 链 payload POST，按报错定位卡点：`Expected 'H'/'C'...` → 首字节分派失败；`Version x.y is not understood` → 首字节被判为 H 但版本字节不是 0x02；`expected hessian call ('C')` → 缺 0x43。
3. 生成/复用 Hessian gadget 链 payload（Hessian2 与 Hessian1 编码要匹配分支）。
4. 按组件与分支拼前缀：
   - HessianServiceExporter + Hessian2：`\x48\x02\x00\x43` + payload；
   - HessianServiceExporter + C 分支：`\x43` + payload（仅 Exporter）；
   - Exporter/Servlet + Hessian1 分支：`\x63\x02\x00` + `\x48\x00\x03abc` + Hessian1 对象图；
   - HessianServlet + Hessian2：`\x48\x02\x00\x43` + payload。
5. 发送并观察：HTTP 200、`Content-Type: application/x-hessian`、无协议错误 → 已进入 `skeleton.invoke`，Header/参数 readObject 已触发；配合链验证回连/命令执行。
6. 失败时逐字节对照报错调整：版本报错改 major/minor 字节；call 报错补 `C`；method 报错说明 Hessian1 分支的 payload 结构不对或未加假 Header。

## PoC

```text
# 字节前缀矩阵（hex）
H 分支（Hessian2，Exporter 与 Servlet 通用）: 48 02 00 43 + Hessian2 gadget payload
C 分支（仅 HessianServiceExporter）:          43 + Hessian2 gadget payload
c 分支（Hessian1，Exporter 与 Servlet 通用）: 63 02 00 48 00 03 61 62 63 + Hessian1 gadget payload
                                            ^c ^major ^minor ^H ^len=3  "abc"（假 Header 名，触发 readObject）

POST /HessianbasicService HTTP/1.1
Host: target:8080
Content-Type: x-application/hessian

<对应前缀 + gadget 链 payload 字节>
```

```python
# 组装示例：HessianServiceExporter/HessianServlet 的 Hessian2 分支
body = b'\x48\x02\x00\x43' + gadget_payload      # H + major=2 + minor=0 + 'C'
# Hessian1 分支（假 Header 触发 readHeader->readObject）
body = b'\x63\x02\x00' + b'\x48\x00\x03abc' + hessian1_gadget_payload
```

## 变体与关联

- 与 [[web-java-deser-hessian-hessianservlet-argument-header-entry]]：该卡讲 HessianServlet home API 的手搓业务调用（`c 02 00` + `m` 方法名/参数或 `H` 头名 sink）；本卡聚焦把**预生成的 gadgets 链 payload** 适配两类组件入口的协议头矩阵，新增 `HessianServiceExporter` 的 H/C/c 分派、Hessian2 的 `C` 校验和 c 分支 `H\x00\x03abc` 假 Header 触发。
- 与 [[web-java-deser-hessian2-protocol-error-tostring-trigger]]：Hessian2 的 readMethod/readString 遇到类型不符时，异常拼接会对已反序列化对象调用 toString（原文栈中 obj=LinkedList），与本卡 payload 行为同族。
- 与 [[web-java-deser-hessian-deserialization-entry-map-put]]：readObject 落地后由 MapDeserializer 的 map.put 触发 hashCode/equals 进入 gadget。
- 变体：Hessian1 分支也可直接手搓业务调用结构 `c 02 00 m ...`；HessianServlet 的 3 字节分派同样接受 `c`+假 Header 组合；不同 Spring 版本 `doInvoke` 可能被 `handleRequest` 内联改写，需重新对照源码。
- 边界：目标启用 SerializerFactory 允许列表，前缀正确也会在类名处被拦；C 分支仅 Exporter；Hessian1 对象图不能喂 Hessian2 输入（反之亦然）。

## 检测与防御

- 检测：POST `Content-Type: x-application/hessian`，body 以 `48 02 00 43`、单字节 `43` 或 `63 02 00 48` 开头；响应出现 `x-application/hessian`、`Hessian skeleton invocation failed`、`Expected 'H'/'C' (Hessian 2.0) or 'c'`、`Version x.y is not understood`、`expected hessian call ('C')` 等异常；反序列化异常中携带 gadget 类名。
- 防御：不对外暴露 Hessian 服务端点，必须暴露时加认证与来源限制；启用 SerializerFactory 类允许列表（避免仅黑名单）；升级 hessian/spring-web 并核对分派逻辑；监控向 LDAP/RMI 的出站连接与反序列化异常。
