---
id: web-java-component-axis14-adminservice-deploy-classpath-method-file-write
title: Axis 1.4 AdminService 部署 WebService 暴露应用 classpath 类方法写文件：配 XXE SSRF 打通内网 Admin 端口落 JSP Webshell
type: scenario
domain: web
path: web/java/component
technique: axis14-adminservice-deploy-classpath-method-webshell
tags:
- java
- axis
- web-service
- ssrf
- xxe
- file-write
- jsp
- webshell
- classpath
cve: []
affected_versions: Apache Axis 1.4（原文明确）
severity: critical
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V870
  verified_at: '2026-11-16T18:40:36+08:00'
  notes: 已对照原文与图19-27核对：Axis 1.4 服务列表含 AdminService/Version、SAXBuilder(false) XXE+DNSLog、FileUtil.writeFileContent、WSDD deployment（provider=java:RPC、allowedMethods=writeFileContent）、ServiceFactoryService 出现、writeFileContent SOAP 调用与 1.jsp 回显 hello 均对应；affected_versions=Apache Axis 1.4 为原文明确。已同步 staging 版本说明。未验证点：AdminService 认证配置与 SSRF 端口/格式转换细节原文未展开，confidence medium 已注明。
url: /docs/web/java/component/web-java-component-axis14-adminservice-deploy-classpath-method-file-write/
draft: false
kb_aliases:
- Axis1.4 AdminService RCE
- Axis AdminService 添加服务
- ServiceFactoryService writeFileContent
- FileUtil.writeFileContent
- Axis 未授权部署
- XXE SSRF Axis
---

## 一句话结论

Java 应用内部启用 Apache Axis 1.4 且 `AdminService` 可达（默认部署在 `axis/services/AdminService`，常见仅监听内网/本机端口）时，可以 SOAP `deployment` 请求向 Axis 添加一个 `java:RPC` WebService，把应用 classpath 上任意类的公有方法（原文选文件写入工具类 `FileUtil.writeFileContent(String,String)`）暴露成可远程调用的方法；再调用该服务写 JSP 文件到 Web 目录即 getshell。若 AdminService 不对外，则先利用应用里的 `SAXBuilder` XXE（外部实体）做 SSRF，让服务器自己访问内网 Axis 端口，打通整条链。

## 原理

- **Axis 1.4 的 AdminService**：Axis 自带一个管理 WebService（`AdminService`），接受 WSDD `deployment` 描述来在运行期安装/修改服务：`<deployment xmlns="http://xml.apache.org/axis/wsdd/"> <service name="..." provider="java:RPC"> <parameter name="className" value="..."/> <parameter name="allowedMethods" value="..."/> </service></deployment>`。服务一旦安装，会出现在 `/axis/services/` 列表，按名字即可调用。
- **为什么能写文件**：`className` 指向的类来自应用自身的 classpath（Axis 与业务在同一个 webapp/ClassLoader 中），因此业务代码里任何「有副作用」的公有方法都能被当作 WebService 方法暴露。原文在应用中搜到 `FileUtil.writeFileContent(String strFile, String strContent)`——用 `FileOutputStream`/`BufferedWriter` 直接写文件；把 `allowedMethods` 设为 `writeFileContent` 后，调用服务传入目标路径与 JSP 内容，即可把 webshell 写到 Web 可访问目录。
- **为什么需要 SSRF**：Axis AdminService 通常只监听内网/本机端口、不对外暴露；但应用的 `SAXBuilder` XXE 可以让服务器解析外部实体并发起 HTTP 请求。原文用 `SAXBuilder(false)` 的 XML 解析入口（`new SAXBuilder(false); builder.build(new ByteArrayInputStream(appMsg.getBytes()))`）做 XXE，先以 DNSLog 验证外部实体生效，再用 `http://127.0.0.1:<axis-port>/...` 让服务器访问内网 Axis 管理端口；原文观察不同部署的 Axis 端口不一致，SSRF 的 GET 需要按 Axis 接受的格式转换/补发 POST 才能完成部署与调用。
- **完整链**：XXE（SAXBuilder 外部实体）→ 内网 Axis 1.4 AdminService → 部署 `ServiceFactoryService`（暴露 `FileUtil.writeFileContent`）→ 调用 `writeFileContent` 写 JSP → 访问 webshell。
- **版本/条件**：Axis 1.4 的 AdminService 默认随 axis webapp 部署；是否需要口令取决于 `axis.admin.*` 配置与是否启用远程管理，原文环境可直接添加服务。原文未给出该组件明确受影响版本区间。

## 触发条件

- 目标 Java 应用使用 Apache Axis 1.4，`AdminService` 存在且可访问（对外或仅内网/本机）。
- AdminService 未启用有效认证，或攻击者已有可用凭据；同时目标 webapp classpath 存在可写文件/执行命令的方法类。
- 应用存在可利用的 XXE（如 `SAXBuilder` 解析用户 XML）用于 SSRF 到内网 Axis 端口；攻击者能触发该 XML 解析并控制外部实体 URL。
- 写入目标位于 Web 根、JSP 可被解析；Web 进程对目标目录可写。

## 利用步骤

1. 收集：从 `web.xml`/依赖确认应用使用 Axis 1.4，访问 `/axis/services` 或 `AdminService?wsdl` 确认管理服务；原文在 `web.xml` 看到 AXIS 1.4 且开启远程访问。
2. 找方法：在 classpath 源码/jar 中搜索文件写入方法（原文 `FileUtil.writeFileContent(String,String)`，另有 `freemarker` 等可直接命令执行的链但目标无依赖）。
3. 部署服务：向 `AdminService` 发送 deployment SOAP，`service` 的 `provider=java:RPC`，`className` 填含目标方法的类，`allowedMethods=writeFileContent`；服务名任意（原文回显 `ServiceFactoryService`）。
4. 调用服务：向 `/axis/services/<服务名>` 发送 SOAP 调用 `writeFileContent`，`strFile` 为目标 JSP 路径，`strContent` 为 JSP webshell 内容。
5. 访问 JSP 确认执行（原文写入 `hello` 的 `1.jsp` 并访问回显）。
6. 若 AdminService 不可直连：用 XXE 外部实体让服务器请求 `http://127.0.0.1:<axis-port>/axis/services/AdminService...` 完成部署/调用（原文以 DNSLog 验证 XXE，再转向内网 Axis；端口不一致时按实际转换请求格式）。

## PoC

部署 SOAP（结构）：

```xml
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <deployment xmlns="http://xml.apache.org/axis/wsdd/"
                xmlns:java="http://xml.apache.org/axis/wsdd/providers/java">
      <service name="ServiceFactoryService" provider="java:RPC">
        <parameter name="className" value="<应用中的文件写入类，如 FileUtil>"/>
        <parameter name="allowedMethods" value="writeFileContent"/>
      </service>
    </deployment>
  </soapenv:Body>
</soapenv:Envelope>
```

调用 SOAP：

```xml
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <dem:writeFileContent xmlns:dem="http://schemas.xmlsoap.org/soap/encoding/">
      <strFile xsi:type="xsd:string">/app/path/1.jsp</strFile>
      <strContent xsi:type="xsd:string"><![CDATA[<% out.println("hello"); %>]]></strContent>
    </dem:writeFileContent>
  </soapenv:Body>
</soapenv:Envelope>
```

XXE 验证/SSRF（原文）：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE b [<!ENTITY xxe SYSTEM "http://127.0.0.1:8041/?hello">]>
<name>&xxe;</name>
```

## 变体与关联

- 公开链中若 classpath 有 `freemarker` 等模板引擎，可通过 Axis 暴露其方法直接命令执行；原文目标无该依赖，退回 `FileUtil.writeFileContent` 写 JSP。
- 既有卡 `web-java-component-tomcat-invoker-servlet-axisadmin-aar-upload-rce` 是 Axis2 控制台 + AAR 上传；本卡是 Axis 1.4 AdminService 的 WSDD 部署 + 业务 classpath 方法暴露，版本与部署方式不同。
- 既有 XXE 卡覆盖 `SAXBuilder` 等解析器 SSRF/OOB；本卡把它们作为 Axis 内网管理端口的访问通道。
- 若 AdminService 需要口令，可尝试默认/弱口令或从配置泄漏获取；原文未展开。

## 检测与防御

- 移除/禁用 Axis 1.4 的 AdminService 与远程管理；升级到维护中的 Axis2/CXF 并关闭动态部署。
- 对 `SAXBuilder` 等 XML 解析器禁用外部实体（`setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` 等），统一 XXE 防护。
- 收敛内网管理端口访问（仅本机/白名单），Axis 服务列表与 deployment 操作加认证和审计。
- 检测：`/axis/services/AdminService` 的 deployment SOAP、`/axis/services` 出现未知服务名、JSP 目录出现新文件；XML 请求中出现 `<!ENTITY ... SYSTEM "http://127.0.0.1` 等内部地址。

## 参考验证要点

- 原文图 19：`/axis/services` 列出 `AdminService`、`Version`，证明 Axis 1.4 管理服务暴露。
- 原文图 21：`new SAXBuilder(false)` 解析请求 XML；图 22：DNSLog 收到外部实体请求。
- 原文图 23：classpath 中 `FileUtil.writeFileContent(String,String)`。
- 原文图 24：WSDD deployment SOAP（`provider=java:RPC`、`allowedMethods=writeFileContent`）；图 25：`ServiceFactoryService` 出现在服务列表。
- 原文图 26：调用 `writeFileContent` 的 SOAP 请求/响应；图 27：访问写入的 `1.jsp` 回显 hello。
- 原文明确该应用使用 AXIS 1.4（web.xml 与正文陈述“Axis1.4 是存在一个远程命令执行的”），affected_versions 记为 Apache Axis 1.4；AdminService 认证与 SSRF 投递细节原文未展开，卡 confidence 标 medium。
