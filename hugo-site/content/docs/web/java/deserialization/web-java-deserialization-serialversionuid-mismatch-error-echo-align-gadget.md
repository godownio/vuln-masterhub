---
id: web-java-deserialization-serialversionuid-mismatch-error-echo-align-gadget
title: 反序列化 gadget 的 serialVersionUID 与目标依赖不一致：用目标自带的 jar 重编译 ysoserial payload，或从服务端 InvalidClassException 报错回显的服务端 serialVersionUID 反复改 payload 对齐
type: scenario
domain: web
path: web/java/deserialization
technique: serialversionuid-mismatch-server-error-echo-align-gadget
tags:
- java
- deserialization
- serialversionuid
- gadget
- ysoserial
- rmi
- exception-echo
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1441
  verified_at: '2026-12-20T21:15:02+08:00'
  notes: 已对照原文全文核对（该篇无配图）：serialVersionUID 不匹配导致'服务器端类与通过网络发送过去的序列化对象不兼容'、两条对齐路线（用目标自带 libs/rome-cf.jar 重编译 ysoserial ROME payload；从服务端报错回显的服务端 serialVersionUID 反复改 payload 对齐）、与早前 Rhino 攻击的同类问题均见于原文；InvalidClassException/local class incompatible 为原文译文的对应 Java 异常表述；无 PoC（原文未给改 UID 代码）。未验证点：未复现目标环境；路线 2 依赖服务端异常回显这一前提属通用 Java RMI 行为而非原文逐字表述。
url: /docs/web/java/deserialization/web-java-deserialization-serialversionuid-mismatch-error-echo-align-gadget/
draft: false
kb_aliases:
- serialVersionUID 不匹配
- InvalidClassException serialVersionUID
- 服务端回显 serialVersionUID
- 用目标 jar 重编译 ysoserial
- rome-cf.jar 重建 ROME payload
- server-side class incompatible with serialized object
- gadget 适配目标依赖版本
- UID 对齐 payload
---

## 一句话结论

反序列化 payload 里 gadget 类的 `serialVersionUID` 与目标实际依赖版本不一致时，反序列化直接失败（`InvalidClassException: ... local class incompatible`），payload 到不了 gadget 触发点。两种对齐办法：拿到目标同版本 jar 后用它重编译 ysoserial 的对应 payload（原文在 ColdFusion 的 `libs/rome-cf.jar` 上以此重建 ROME payload）；或者从服务端报错回显里读出服务端类的 serialVersionUID，反复修改 payload 中的 UID 重发直到一致。

## 原理

- Java 序列化流中每个类描述符都带 serialVersionUID；反序列化时 `ObjectInputStream` 把它与本地类的 serialVersionUID 比对，不一致就抛 `InvalidClassException`（报错文本形如 `local class incompatible: stream classdesc serialVersionUID = X, local class serialVersionUID = Y`），对象不会被还原，更不会进入 gadget 的 readObject/toString/hashCode 等触发点。
- ysoserial 的 payload 是针对某个"标准版本"依赖编译的。目标产品常捆绑自己重新打包/改名的依赖（例如 ColdFusion 自带 `libs/rome-cf.jar` 而不是 Maven 的 ROME 1.0）；只要 gadget 类的 UID 与标准版不同，同一份 payload 就会被目标拒绝（"服务器端类与通过网络发送过去的序列化对象不兼容"）。
- UID 的一致性取决于类本身：显式声明了 serialVersionUID 的类取声明值；未显式声明时由 javac 按类成员算出。所以用目标实际 jar 重新编译 payload 类（或把 payload 源码中的 UID 改成目标值后再编译），生成对象的类描述符 UID 就与目标一致。
- 服务端会把 `InvalidClassException` 的详细信息作为远程调用异常回传给客户端（RMI 场景），报错里同时有流端的 UID 与"服务端本地类"的 UID——后者就是对齐所需的目标值。反复改 payload 的 UID、重发、看报错，可逐个类对齐，无需拿到目标 jar。
- 该问题与具体链无关：任何依赖版本不一致（ROME、Rhino 等）的 gadget 都会遇到。

## 触发条件

- 目标反序列化点存在与该依赖相关的 gadget 链；
- payload 中 gadget 类的 serialVersionUID 与目标实际 jar 不一致（若一致则直接成功，无需对齐）；
- 路线 1：能获得目标同版本的 jar（安装目录、公开安装包）；路线 2：服务端会把反序列化异常（含服务端类 UID）回传或回显给攻击者。

## 利用步骤

1. 先按常规发送 ysoserial payload；若服务端返回 "class incompatible"/`InvalidClassException`，说明需要对齐 UID。
2. 路线 1（重编译）：从目标安装目录或同版本安装包取实际 jar（例：ColdFusion 的 `libs/rome-cf.jar`），把 ysoserial 的对应依赖换成该 jar 重新编译 payload 类，再用新 payload 发包。
3. 路线 2（报错回显迭代）：从服务端报错中读出 `local class serialVersionUID`（服务端值），修改 payload 中该类的 serialVersionUID（改源码中的 UID 常量后重编译，或改序列化流里类描述符的 UID），重发；若报错显示还有别的类不一致，逐个对齐。
4. UID 一致后 payload 正常反序列化，进入 gadget 触发点完成命令执行。

## PoC

无 PoC（原文未给出修改 serialVersionUID 的代码；用目标 `libs/rome-cf.jar` 重编译 ysoserial ROME payload 后发送的利用代码见 [[web-java-component-coldfusion-cve-2018-4939-flex-rmi-dataservicescfproxy-rome-deser-rce]]）。

## 变体与关联

- 具体应用：ColdFusion Flex RMI 的 ROME gadget（CVE-2018-4939）见 [[web-java-component-coldfusion-cve-2018-4939-flex-rmi-dataservicescfproxy-rome-deser-rce]]；同一入口更早用 Mozilla Rhino gadget 的 CVE-2017-11283 / CVE-2017-11284 也遇到过同类 UID 对齐问题（原文提及）。
- 借 RMI 方法代理注入 payload 并按服务端报错迭代 UID：[[web-java-rmi-registry-method-proxy-jrmp-placeholder-payload-internal-address]]。
- 参数类型受限时的 payload 投递：[[web-java-rmi-typed-parameter-gadget-delivery-invoke-hook]]。

## 检测与防御

- 检测：反序列化日志中反复出现 `InvalidClassException ... local class incompatible ... serialVersionUID`（攻击者在对齐 UID 的特征）；同一来源反复发送语义相近、仅个别字节不同的序列化流。
- 防御：用 JEP 290 serialFilter 白名单拒绝 gadget 类；不要把反序列化异常的详细信息回显给客户端（服务端类 UID 泄露便于对齐）；及时升级/补丁相关依赖；禁止非受信网络访问反序列化入口。
