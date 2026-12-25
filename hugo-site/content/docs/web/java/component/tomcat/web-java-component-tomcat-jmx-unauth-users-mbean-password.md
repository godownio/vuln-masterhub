---
id: web-java-component-tomcat-jmx-unauth-users-mbean-password
title: Tomcat 未授权 JMX 读取 Users MBean 明文口令：jconsole 直读 MemoryUser 的 password 属性拿 manager 账号密码，并从 VM 概要读 catalina.home
type: scenario
domain: web
path: web/java/component/tomcat
technique: jmx-unauth-users-mbean-password
tags:
- java
- tomcat
- jmx
- rmi
- jconsole
- mbean
- users-mbean
- credential-disclosure
- unauthorized
- manager
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1438
  verified_at: '2026-12-20T19:37:30+08:00'
  notes: 已对照原文及图片核对：图03 为 Users→User→admin 属性列表（modelType org.apache.catalina.users.MemoryUser，password 值被涂红），图02 VM 概要含 catalina.home 与 jmxremote.authenticate=false；原文为 jconsole 图形化操作无脚本 PoC，卡片已注明；未运行 jconsole
url: /docs/web/java/component/tomcat/web-java-component-tomcat-jmx-unauth-users-mbean-password/
draft: false
kb_aliases:
- Tomcat JMX 未授权
- 未授权 JMX 访问
- jconsole 读取 manager 密码
- Users MBean 明文口令
- MemoryUser password 泄露
- JMX 1099 未授权
- catalina.home 读取
---

## 一句话结论

当 Tomcat 用 `-Dcom.sun.management.jmxremote.port=1099 -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false` 暴露无认证的远程 JMX 时，任何能连到 1099 的客户端用 jconsole 连上，在 MBeans 页展开 `Users → User → <用户名>` 即可直接读该 User MBean 的 `username`/`password`/`roles` 等属性，拿到 Tomcat manager 后台（`conf/tomcat-users.xml` 的 MemoryUserDatabase）的账号口令；同一会话的「VM 概要」还能读到 `-Dcatalina.home` 等系统属性。

## 原理

- **Users MBean 是什么**：Tomcat 默认 `server.xml` 的 GlobalNamingResources 里配置了 `org.apache.catalina.UserDatabase`（`conf/tomcat-users.xml`，MemoryUserDatabase），并把它暴露为 JMX MBean（jconsole 树 `Users → User → <name>`，模型类型 `org.apache.catalina.users.MemoryUser`，属性有 fullName、groups、modelType、password、roles、username）。这是给管理员在 JMX 里管理用户的正常功能——一旦 JMX 不认证，等于把用户存储的口令字符串直接交给任何能连上的人。
- **未认证 JMX 是怎么来的**：`catalina.sh` 的 `CATALINA_OPTS` 加 `-Djava.rmi.server.hostname=<ip> -Dcom.sun.management.jmxremote.port=1099 -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false`（原文的配置）后，RMI registry + JMX Connector 监听 1099，不校验口令也不加密；jconsole「新建连接 → 远程进程」填 `host:1099`、用户名口令留空即可连上。
- **VM 概要里的路径情报**：jconsole「VM 概要」列出 JVM 参数与系统属性，含 `-Dcatalina.home=/opt/apache-tomcat-8.0.3`、`-Dcatalina.base=...`、`-Djava.io.tmpdir=...`，以及上面三条 jmxremote 参数（据此可确认未认证）。catalina.home 是后续文件路径类利用（如在同一个 MBean 树上调 AccessLogValve.rotate 写 JSP）构造绝对路径所需要的信息。
- **口令是否为明文**：属性值是 `tomcat-users.xml` 中存储的字符串——默认部署是明文；若该 UserDatabase 配置了 digest，则读到的是摘要值而非原文。使用 JDBCRealm 等其它 Realm 的部署没有这个 Users MBean。

## 触发条件

- Tomcat 启动时开启了远程 JMX 且 `authenticate=false`（通常同时 `ssl=false`），JMX/RMI 端口（原文 1099）从攻击者可到达的网络可达（RMI 后续的 connector 端口也要可达）。
- Tomcat 采用默认的 UserDatabase（`conf/tomcat-users.xml`）配置，Users MBean 存在。
- 无需任何凭据（未认证场景）；若 JMX 配了认证，则需已有 JMX 凭证。

## 利用步骤

1. `jconsole` 新建连接 → 选「远程进程」→ 填 `host:1099`（用户名、口令留空）。
2. 「VM 概要」页记录 VM 参数中的 `-Dcatalina.home=...`（原文 `/opt/apache-tomcat-8.0.3`），并可从参数确认 `jmxremote.authenticate=false`。
3. 切到 MBeans 页 → `Users` → `User` → `admin`（目标用户名）→ 属性，读取 `password`（以及 `roles`）。
4. 用该口令登录 `http://host:8080/manager/html`（若 manager 应用可访问），或用于其它管理入口。
5. 原文后续同一条利用路径：结合 catalina.home，在同一 MBean 树上调 `Catalina → Valve → localhost → AccessLogValve → rotate` 把含 JSP 的访问日志转存为 webshell（见关联卡）。

## PoC

无脚本 PoC（原文为 jconsole 图形化操作：远程连接 `host:1099` → VM 概要读 catalina.home → MBeans → Users → User → `<user>` → 读 password 属性；原文截图 01–03 即该流程，截图里 password 的值被作者涂掉）。

## 变体与关联

- 同一「JMX 未授权」入口的其它 sink：[[web-java-rmi-jmx-mlet-remote-mbean-load-rce]]（createMBean MLet + getMBeansFromURL 远程加载恶意 MBean 直接 RCE）、[[web-java-rmi-jmx-mbean-invoke-argument-deserialization]]（invoke 实参反序列化）。
- 读到的 manager 口令可接 [[web-java-component-tomcat-manager-basic-weak-auth-war-deploy]]（manager 部署 WAR）；catalina.home 可接 [[web-java-component-tomcat-jmx-accesslogvalve-rotate-webshell]]（同文的主手法，AccessLogValve.rotate 日志转存写 webshell）。
- 变体：JMX 未认证时还可读其它 MBean 属性/执行操作（如各 webapp 的配置与统计、Valve 操作），以及修改系统属性等管理能力；原文只用到了 Users 口令与 VM 概要。
- 边界：非默认 UserDatabase（如 JDBCRealm）没有 Users MBean；配置 digest 时读到摘要；JMX 若开了 authenticate/ssl 则需已有凭证；RMI 端口随机化时需从注册表 stub 取真实端口。

## 检测与防御

- 检测：JMX/RMI 端口（1099 等）对非管理网络开放；jconsole/JMX 客户端连接与对 Users MBean 属性（password）的读取；manager 日志中出现来源异常的成功登录。
- 防御：生产环境不暴露远程 JMX；必须远程时启用 `authenticate=true` + `ssl=true`（或 JMXMP/TLS）并限制来源 IP；严禁 `jmxremote.authenticate=false`；manager 应用不对外开放或改用强口令；对 `tomcat-users.xml` 权限收紧。
