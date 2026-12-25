---
id: web-java-deser-blind-detection-sleep-dns-cpu-probe-encoding
title: Java 反序列化漏洞盲测：Java 本地 sleep（同步）/ DNS 解析 / serialdos CPU 三类探针 + 按原请求编码（Raw/BASE64/ASCII HEX/GZIP/BASE64 GZIP）封装载荷，仅原流量含序列化对象时注入
type: scenario
domain: web
path: web/java/deserialization
technique: java-deser-blind-detection-sleep-dns-cpu-probe-encoding-match
tags:
- java
- deserialization
- detection
- ysoserial
- burp
- extension
- sleep
- dns
- serialdos
- encoding
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1518
  verified_at: '2026-12-22T09:08:15+08:00'
  notes: 已对照原文核对：Java 本地同步 sleep 探针、DNS 探针（Burp Collaborator 收信）、serialdos HashSet CPU 探针、Raw/BASE64/ASCII HEX/GZIP/BASE64 GZIP 五种编码匹配、仅原请求含序列化对象才注入、主动/被动扫描默认项与 Manual Testing/Exploiting 流程均与原文一致；原文为插件介绍/用法译文，卡内无作者、博客、披露者署名；5 张外链图未本地化，confidence=medium 合理；盲测三探针+编码匹配构成可复用场景手法卡，与既有反序列化检测卡非同链
url: /docs/web/java/deserialization/web-java-deser-blind-detection-sleep-dns-cpu-probe-encoding/
draft: false
kb_aliases:
- Java 反序列化检测探针
- Java 反序列化盲测
- Java Deserialization Scanner
- 反序列化 sleep 探针
- 反序列化 DNS 探测
- serialdos CPU 检测
- ysoserial 改造探测载荷
---

## 一句话结论

黑盒确认目标是否存在 Java 原生反序列化时，直接发 ysoserial 的 RCE 载荷往往既无回显也无堆栈；可靠做法是改用三类探针并匹配原请求编码：① Java 层同步 sleep（不是执行系统命令 sleep 的 RCE 链），用响应延时判定；② 触发 Java 本地 DNS 解析（Burp Collaborator 即可收 DNS）；③ 基于 serialdos 的 HashSet 高 CPU 消耗载荷（不依赖第三方库，白名单环境也能确认端点确实在反序列化）；载荷须按原请求中序列化对象的编码做相同编码（Raw / BASE64 / ASCII HEX / GZIP / BASE64 GZIP），且只在原始请求确实含序列化对象时注入。

## 原理

- **为什么 RCE 载荷测不了**：向疑似入口发 ysoserial 常见 RCE 载荷，若目标缺对应链或出网受限，通常只会拿到 Java 堆栈或没有任何详细输出，无法区分“不存在漏洞”与“有漏洞但打不出命令”。
- **时间型（sleep）为什么必须是 Java 本地 sleep**：Java 调用是同步的，但 RCE 链执行的系统命令是异步的——命令启动后进程即返回，服务器在命令结束前就回包，响应时间无法反映漏洞是否存在。所以要改造 ysoserial，生成在 Java 层直接 sleep 的载荷，让响应被阻塞，用延时判断目标是否真的在反序列化。
- **DNS 探针**：改造 ysoserial 生成触发 Java 本地 DNS 解析的载荷。DNS 请求最容易绕过企业防火墙的出口限制，适合网络不稳定或延迟高（时间测量不可靠）的目标；用 Burp Collaborator 即可接收回连，不必自建 DNS。定时方法一般更可靠、更优先，DNS 法适用于高噪声/高延迟环境。
- **CPU 探针（serialdos 思路）**：利用系统类（如 `java.util.HashSet`）反序列化时消耗大量 CPU 周期——把 serialdos 的 DoS 载荷缩到很小的 CPU 周期就能当探针用；它不依赖任何第三方脆弱库，因此即使目标做了严格类白名单（允许 `java.util` 等基础类），也能确认端点是否真的执行了反序列化。原文同时提醒：若白名单放行 HashSet，目标仍可能被 serialdos 类载荷打 DoS，因此该探针对老系统/高负载系统要慎用。
- **编码匹配**：只有原始请求中已存在序列化对象时，插件才注入检查（减少请求量）；载荷按原请求中序列化对象的编码做相同编码——当前支持 Raw、BASE64、ASCII HEX、GZIP、BASE64 GZIP，否则目标不会按序列化对象处理。
- **工具形态**：Burp 扩展 Java Deserialization Scanner 把检测接入主动/被动扫描器（默认含 DNS、CPU 检查，可在插件配置面板 Automatic scanner configurations 关闭）；Manual Testing 选项卡可自选插入点（一次一个）、查询类型（DNS / sleep / CPU）、优先编码与测试参数——sleep/DNS 会测试所有支持的脆弱库，CPU 用库无关载荷；Exploiting 选项卡在 Configuration 里配置 ysoserial 路径后，按脆弱库 + 命令生成 payload，支持同样的 5 种编码。

## 触发条件

- 目标使用 Java 原生序列化并处理不可信数据（如 `ObjectInputStream.readObject` 一类入口）。
- 能在 Burp 中捕获到疑似反序列化请求，且原请求中确有可识别的序列化对象（否则插件不注入检查）。
- 时间探针要求可观测响应延时（网络稳定）；DNS 探针要求目标能发起 DNS 解析；CPU 探针需避免把高负载系统打挂。
- 环境：Burp Suite 装有 Java Deserialization Scanner 扩展；做利用时本地需有 ysoserial 并在插件 Configuration 中配置路径。
- 仅限授权测试。

## 利用步骤

1. 安装插件：Burp 的 Extender → BApp Store 直接装，或从 GitHub 下载发布 JAR 后在 Extender → Extenders → Add 手动加载（原文称 0.5 预发布版只在 GitHub 提供）。
2. 定位入口：在 Burp 中抓取携带 Java 序列化对象的请求，确认其编码（Raw / BASE64 / ASCII HEX / GZIP / BASE64 GZIP，插件按此匹配）。
3. 自动扫描：使用插件接入的主动/被动扫描器检测；默认启用 DNS 与 CPU 检查（可在插件配置面板 Automatic scanner configurations 关闭）；原文明示主动扫描默认不使用 CPU 检测，避免对旧系统或高负载系统发大量 serialdos 载荷。
4. 手动测试：在 Manual Testing 选项卡选择插入点（当前一次一个）、查询类型（DNS、sleep、CPU）、优先编码和测试参数；也可从其它 Burp 标签右键菜单把请求发到手动测试。
5. 判读结果：sleep → 看响应延迟；DNS → 看 Burp Collaborator 或自建 DNS 的回连记录；CPU → 看延时/负载。命中即说明该请求确实触发了 Java 反序列化。默认命中问题会自动加入主机的 issues（可在配置面板关闭；可开详细模式查看请求与响应）。
6. 利用：Configuration 填 ysoserial 路径；Exploiting 选项卡选择脆弱库与命令，按所需编码生成序列化 payload 发送（或从右键菜单发起）。
7. 注意原文提醒：白名单只放行 `java.util` 等基础类也不能防 serialdos 型 CPU 消耗（仍有 DoS 面）。

## PoC

无 PoC（原文为插件介绍与用法说明，未给出具体 payload 或命令样例；检测载荷内置于插件，利用阶段由 ysoserial 按“脆弱库 + 命令”生成）。

## 变体与关联

- URLDNS（JDK 内置 DNS 探测链）：[[web-java-deser-jdk-urldns-dns-probe]]；本卡把 DNS 探针放进「sleep / DNS / CPU 三类盲测 + 编码匹配」的检测流程里。
- 序列化流量识别：[[web-java-deserialization-serialized-traffic-identification-signatures]]（`AC ED 00 05` / `rO0A` / `sr` 类名特征）；本卡承接「确认是序列化流量后如何可靠确认入口可被反序列化」。
- 黑盒流量检测与自动注入：[[web-java-deser-blackbox-tc-type-code-serializationdumper-serialbrute-ysoserial-rmi-jmx]]（SerializationDumper、SerialBrute 在 pcap 注入 ysoserial 载荷）。
- 同源思想：CPU 探针复用 serialdos 的 HashSet 高耗反序列化思想（原为 DoS PoC），本卡只作为低周期检测探针并标注 DoS 风险。

## 检测与防御

- 检测（防守方）：对可疑序列化流量解码还原（base64/hex/gzip 还原后看 `AC ED 00 05` 与类描述符）识别探测型 payload；监控短时间内大量重复/变体的序列化对象、异常 DNS 外联、异常响应延时或 CPU 抖动；可借助同类扫描器视角理解探测请求特征（反复的 sleep/DNS/CPU 变体）。
- 防御：避免不可信数据进入反序列化是根本；使用 JEP 290 序列化过滤器（全局/逐流）并限制深度/数组长度——注意只做类白名单不足以挡住 serialdos 型 CPU 消耗；出网限制（阻断 DNS 外联削弱 DNS 探针，但延时/CPU 探针仍可观测）；及时升级组件；对高 CPU 抖动端点告警。
