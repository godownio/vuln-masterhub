---
id: web-java-rmi-registry-method-proxy-jrmp-placeholder-payload-internal-address
title: RMI 注册表代理 + 方法代理双层 MITM：改写 lookup 返回的远程对象引用指向方法代理，在 JRMP 线上以占位符字节替换注入任意序列化 payload，并把内网绑定地址改写到外部同端口
type: scenario
domain: web
path: web/java/rmi
technique: rmi-registry-method-proxy-jrmp-placeholder-payload-internal-address-rewrite
tags:
- java
- rmi
- jrmp
- mitm
- proxy
- deserialization
- payload-injection
- internal-service
- remote-ref
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:14:58+08:00'
  notes: 已对照原文全文核对（该篇无配图）：RMI 注册表/对象服务两连接模型、注册表代理转发 lookup 并在响应中检测远程对象引用后启动方法代理并改写引用、方法代理在 JRMP 线上以占位符字节替换为任意序列化 payload（含 String 固定类型参数场景）、内部绑定地址 127.0.0.1/10.x 改为外部地址同端口（原文 8.8.8.9/10.8.8.9:30001 例已泛化占位）、报错回显 serialVersionUID 迭代对齐后完成 ColdFusion CVE-2018-4939 RCE 均与原文一致；原文未给代理实现代码，卡内 PoC 仅示意客户端调用方式。示例 IP 已匿名化为占位符。未验证点：未实现/复跑代理。
url: /docs/web/java/rmi/web-java-rmi-registry-method-proxy-jrmp-placeholder-payload-internal-address/
draft: false
kb_aliases:
- BaRMIe 方法代理
- BaRMIe 注册表代理
- RMI 方法代理
- RMI 注册表代理
- RMI 中间人注入
- JRMP 占位符替换 payload
- RMI 远程对象引用改写
- RMI 内部绑定服务外部访问
- RMI 内网地址改写
- RMI proxy payload injection
- RemoteRef 改写
---

## 一句话结论

RMI 客户端与目标之间有两条连接（注册表服务 + 对象服务）：让客户端连到攻击者的"注册表代理"（转发到真注册表），代理在 lookup 响应里检测到远程对象引用时启动"方法代理"（转发到真对象服务）并把引用中的 host/port 改写指向方法代理；此后客户端对远程方法的调用都经过方法代理，它在 JRMP 线上流中把占位符参数的序列化字节替换为任意 payload 字节，从而把任意对象送进服务端参数反序列化点（包括声明为 `String` 的固定类型参数），还可把绑定在 127.0.0.1/内网地址上的对象引用改写成"外部地址 + 同端口"来访问。

## 原理

- **RMI 的两条网络服务**：第一是 RMI 注册表（通常 TCP 1099），本质是"名字 → Java 对象引用"的目录，`lookup("Foo")` 的响应里带对象真正所在"RMI 对象服务"的 host 和 port；第二是对象服务，客户端拿到引用后另起连接调用远程方法（如 `obj.someMethod("String Param")`）。lookup 与方法调用在网络上传输的都是 Java 序列化（JRMP）数据。
- **客户端类型限制可被网络层绕过**：远程方法声明 `String` 参数时，普通客户端 stub 只能传 String；但服务端对非基本类型参数都是先 `readObject()`、再在反射调用时使用——只要能在传输层重写方法调用流，就能把该参数位置换成任意对象字节，服务端照样反序列化。
- **注册表代理**：客户端 `LocateRegistry.getRegistry()` 连接的是攻击者代理而非真注册表；代理把请求转发给真注册表，并在响应中检测到返回的远程对象引用时：(A) 启动 RMI 方法代理，把连接转发到真正的对象服务；(B) 修改远程对象引用里的 host/port，指向方法代理。之后客户端调用方法时连接自然走方法代理。
- **方法代理的占位符替换**：客户端按正常方式调用远程方法，但要放 payload 的位置传一个占位符对象；方法代理在出站 JRMP 流中检测表示该占位符对象的字节，并把它替换为表示任意 payload 的字节流（payload 由静态硬编码部分 + 运行时拼出的动态部分（命令字符串及对应长度字段）组成）。这样既能在不依赖完整 payload 生成器的情况下注入任意序列化对象，也能塞进固定类型参数。
- **内部绑定地址**：对象可以被绑定到只在内网/本机可见的地址（如 127.0.0.1 或 10.x）并登记在注册表里；外部攻击者拿到这种引用会因无法访问该地址而失败。但 RMI 对象服务默认绑定所有网络接口，所以同一对象用"目标外部 IP + 同一端口"也可达；注册表代理检测到引用指向内部地址时，把连接目标改写为外部地址同端口即可。
- **serialVersionUID 对齐**：payload 中 gadget 类与目标依赖版本不一致时，服务端响应会提示本地类不兼容并给出服务端类的 serialVersionUID；方法代理据此反复修改 payload 中的 UID 并重发，直到匹配（原文以此最终完成对 ColdFusion 的远程命令执行）。

## 触发条件

- 目标有可通过 lookup 拿到远程对象引用的 RMI 注册表（或已知的对象引用），RMI 对象服务端口可达。
- 攻击者能控制客户端连接的目标地址与端口（把 `LocateRegistry.getRegistry()` 指向自己的代理即可，不需要占据真实网络中间人位置）。
- 服务端存在可用于参数反序列化的 gadget；占位符对象由攻击者选定，能在 JRMP 流中被稳定识别。
- 对固定类型参数场景，目标未启用能拦截该 gadget 的序列化过滤器。

## 利用步骤

1. 启动 RMI 注册表代理，把连接/请求转发到目标的 RMI 注册表。
2. 客户端用 `LocateRegistry.getRegistry("<代理 host>", <代理 port>)` 而不是目标注册表的 host/port。
3. 经注册表代理调用 `Registry.lookup(name)`；代理检测到响应中的远程对象引用后启动方法代理，并把引用改写为指向方法代理（代理再转发到真正的对象服务）。
4. 在返回的远程对象上正常调用目标方法，把要注入的参数位置换成占位符；方法代理在 JRMP 线上把占位符字节替换成 payload 字节流。
5. 若服务端报类不兼容并给出 serialVersionUID，按报错里的服务端 UID 修改 payload 重试，直至两边一致。
6. 若引用的地址是 127.0.0.1 / 内网地址，让注册表代理改写为"目标外部地址 + 同端口"再连。
7. 服务端反序列化方法参数时触发 payload（原文即以此路线完成 ColdFusion CVE-2018-4939 的远程命令执行）。

## PoC

无 PoC（原文未给出代理实现代码，只给出客户端调用方式与五步工作流程）。

```java
// 客户端改连攻击者的注册表代理（而不是真正的注册表）
Registry reg = LocateRegistry.getRegistry("<proxy-host>", <proxy-port>);
SomeClass obj = (SomeClass) reg.lookup("Foo");  // 代理改写引用 -> 后续调用走方法代理
obj.someMethod("placeholder");                   // 方法代理把占位符字节替换为 payload 字节
```

## 变体与关联

- 同一目的（保留原 Method Hash 把 gadget 送进固定类型参数）的客户端侧做法（javaagent/Javassist hook `invokeRemoteMethod`）见 [[web-java-rmi-typed-parameter-gadget-delivery-invoke-hook]]；本卡走网络层代理路线，并额外解决远程对象引用改写、内网绑定地址访问与 serialVersionUID 迭代。
- 参数本身是 `Object` 时不需要代理，直接传 gadget：[[web-java-rmi-remote-method-object-param-deserialization]]。
- serialVersionUID 回显对齐的通用手法：[[web-java-deserialization-serialversionuid-mismatch-error-echo-align-gadget]]。
- 注册表 lookup 的 String 参数字节流改造：[[web-java-rmi-registry-lookup-checkaccess-jrmp-bypass]]。
- ColdFusion 具体场景：[[web-java-component-coldfusion-cve-2018-4939-flex-rmi-dataservicescfproxy-rome-deser-rce]]。

## 检测与防御

- 检测：客户端收到引用的 host/port 与实际网络连接不符；同一目标对象服务端口在注册表访问之后紧接着出现来自同一来源的连接；服务端反复出现 `InvalidClassException ... local class incompatible ... serialVersionUID`（在迭代对齐 UID）；JRMP 方法参数流中的对象类型与接口签名不符（如 `String` 参数位置出现非 String 对象）。
- 防御：RMI 注册表与对象服务只绑定内网/本机接口并做防火墙隔离——注意 RMI 对象服务默认绑定所有网卡，引用写成 127.0.0.1 不代表端口只在本地可达；为 RMI 服务配置 JEP 290 serialization filter；不要向客户端回显反序列化异常细节；收紧 `java.rmi.server.hostname` 与网络出口策略。
