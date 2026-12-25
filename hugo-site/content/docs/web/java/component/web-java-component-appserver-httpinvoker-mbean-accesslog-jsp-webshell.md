---
id: web-java-component-appserver-httpinvoker-mbean-accesslog-jsp-webshell
title: 某国产商用 JavaEE 应用服务器 /console/service 未授权 HttpInvoker 远程方法调用：routeToCall 调 MBean 改 accesslog pattern/suffix/目录并启用，请求日志落盘为 JSP webshell
type: scenario
domain: web
path: web/java/component
technique: httpinvoker-mbean-accesslog-jsp-webshell
tags:
- java
- javaee
- middleware
- httpinvoker
- spring
- mbean
- accesslog
- log-poisoning
- webshell
- rce
- unauth
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1550
  verified_at: '2026-12-25T20:47:59+08:00'
  notes: 已对照原文与截图核对：/service 免鉴权链路、routeToCall 按 methodType 分发 MBean、AccessLog/VirtualHost 配置对象、pattern/suffix/dir 与免鉴权 res 落点均一致；原文仅 7.0.4.3 复现环境与 7.0.4.9_M9 修复说明，未给受影响区间，affected_versions 已清空。
url: /docs/web/java/component/web-java-component-appserver-httpinvoker-mbean-accesslog-jsp-webshell/
draft: false
kb_aliases:
- HttpInvoker 远程方法调用
- /console/service 未授权
- HttpInvokerRemoteCall routeToCall
- routeToCall MBean 调用
- AccessLog pattern JSP
- accesslog suffix jsp webshell
- MBean 改日志配置写 webshell
- 日志配置写 JSP
- 访问日志落盘 webshell
- 内置应用 res 路径免鉴权 JSP
---

## 一句话结论

该中间件 console 应用把 Spring `HttpInvokerServiceExporter` 挂在 `/service`（`service-remotecall.xml`，入口 `RemoteCall.call(RemoteInvocation)` → `HttpInvokerRemoteCall#routeToCall`）；`/service` 在 `web.xml` 的 `none-realm-resources` 资源集（无 `auth-constraint`）且 `twoptions.properties` 无对应权限项，`AuthorityFilter#hasAuthorityUrl` 直接放行，未登录即可提交序列化 `RemoteInvocation`。`routeToCall` 按 `methodType` 分发到 `Router.routeToMBeanSetAttributeMethod/routeToMBeanInvoke`，据此修改 `AccessLog` 的 `pattern`/`suffix` 与 `VirtualHost` 的 accesslog 目录、开关；再向对应虚拟主机发任意请求让访问日志写入 JSP，最后访问该 JSP（如 heimdall 应用无需鉴权的 `/res` 路径）得到 webshell。

## 原理

- **入口映射**：console 的 `web.xml` 中 `springmvc` DispatcherServlet（`contextConfigLocation` = `classpath*:console-tongweb-spring.xml, classpath*:service-remotecall.xml`）映射 `/dwr/*`、`/rest/*`；`/service` 由 `service-remotecall.xml` 的 `SimpleUrlHandlerMapping` 指向 `remoteCall` bean：`org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter`（旧版），`service` = `com.tongweb.common.remotecall.server.HttpInvokerRemoteCall`，`serviceInterface` = `com.tongweb.common.remotecall.RemoteCall`（只有一个 `call(RemoteInvocation)` 方法）。
- **为什么两层鉴权都不拦**：`web.xml` 首个 `security-constraint` 的 `web-resource-collection`（`none-realm-resources`）包含 `/notinrealm/rest/*`、`/service`、`/dwr/**` 等，且**没有 `auth-constraint`**；带 `auth-constraint`（roles: tongweb/security/auditor）的只有第二个 `/*` 约束。应用层 `AuthorityFilter#doFilter` 调 `PermissionController#hasAuthorityUrl`：`urlsMap` 未命中 `/service`（`twoptions.properties` 只有 `homepage=/rest/home`、`web_config=/rest/webconfig` 等 REST 路径权限项，无 `/service`）时 `options == null` → 直接 `return true`。容器层与应用层都放行。
- **routeToCall 分发**：`HttpInvokerRemoteCall#call` 调 `routeToCall(invocation)`，按 `invocation.getMethodType()` 分发：`invoke` → `Router.routeToMBeanInvoke`、`setAttribute` → `routeToMBeanSetAttributeMethod`、`getAttribute` → `routeToMBeanGetAttributeMethod`、`setAttributes` → `routeToMBeanSetAttributesMethod`、`commoncall` → `routeToPOJOMethod`。`targetBean` 是 MBean ObjectName（如 `TONGWEB:host=server,type=Deployer`），等价于把 MBean 操作/属性读写暴露给未授权 HTTP。
- **AccessLog 相关 MBean**：`VirtualHost`（`com.tongweb.config.bean.VirtualHost`：`accesslogEnabled`、`accesslogDir`）与 `AccessLog`（`com.tongweb.config.bean.AccessLog`：`pattern`、`suffix`）等配置对象注册为 MBean。`ThanosStandardHost#updateHost` 在 `hostBean.isAccesslogEnabled()==true` 时调 `host.configureAccessLogValve`，把 dir/suffix/pattern 应用到 `AccessLogValve`。`admin` 与 `server` 两个虚拟主机注册到同一个类但是不同对象；`suffix` 与 `pattern` 全局统一（对两个 host 都生效）。改了 `admin` 就要访问 admin 虚拟主机下的 web 应用（9060 系统端口）写日志，改了 `server` 就访问 8088。
- **日志为何可控**：`AccessLogValve#log(result)` 用 `pattern` 经 `createLogElements` 解析成 element（普通文本 → StringElement 原样写；`%x` → 请求方法/URI/状态码等；`%{name}x` → 带参数指令），`addElement` 写入 result；`AccessLogValve#getLogFile` 新建日志文件时用 `directory` + `suffix` 决定路径和扩展名。因此控制 pattern/suffix/dir 后，pattern 中固定文本（原文：修改 pattern 后第一行是确定的）可写成 JSP 代码，后缀改成 `.jsp`、目录指到 Web 可访问目录即可被 JSP 引擎编译。
- **写日志的触发面很大**：无论访问成功与否都会写 access log —— `ThanosCoyoteAdaptor#postParseRequest` 在 Context 不存在直接返回前调 `logAccess`，请求成功在 `finally` 中也会调 `logAccess`，最终都进入 `AbstractAccessLogValve#log`（`host.logAccess`/`engine.logAccess`）。
- **免鉴权落地页**：`heimdall` 应用的 `/res/**` 同样在 `none-realm-resources` 中；把 `accesslogDir` 指到 heimdall 的 res 目录，访问 `/heimdall/res/<name>.jsp` 即无需登录即可执行 JSP（原文：写入 `/heimdall/res` 这个无需鉴权的路径即可获得 webshell）。
- **修复**：7.0.4.9_M9 对远程方法调用增加 token 鉴权，并用白名单限制可调用的 MBean。

## 触发条件

- 目标为该商用 JavaEE 应用服务器（原文 7.0.4.3 实测；7.0.4.9_M9 前远程方法调用无 token 鉴权），9060 系统端口可达。
- 默认 console 应用与 `/service` 的 `HttpInvokerServiceExporter` 配置存在；`/service` 未配 auth-constraint，且 `twoptions.properties` 无 `/service` 权限项。
- 目标 MBean 中 VirtualHost/AccessLog 配置对象存在，进程用户对目标 Web 目录（heimdall res 目录或其他 web 目录）有写权限。
- 需获得 MBean ObjectName 与属性名（调试/枚举，原文用 MBean 调用处断点导出 mbeans.txt）。

## 利用步骤

1. 确认 `/console/service` 可匿名 POST（9060，默认虚拟主机 admin）；可用序列化 `RemoteInvocation`（外层 `method="call"`）探测分发（如 `commoncall` 调 `getServerInfo` 返回版本）。
2. 枚举 MBean：从 `TONGWEB:host=<admin|server>,type=...` 找到 VirtualHost（accesslogDir/accesslogEnabled）与 AccessLog（pattern/suffix）对象。原文在 `com.sun.jmx.interceptor.DefaultMBeanServerInterceptor#invoke` 断点遍历 `repository`/`queryNames` 把所有 MBean 导出到 `mbeans.txt`。
3. 通过 `/console/service` 依次提交 `RemoteInvocation`（外层 `method="call"`，参数为 `com.tongweb.common.remotecall.RemoteInvocation`，`methodType=setAttribute` 或 `invoke`）：
   - 设 `AccessLog.pattern`：使日志可控片段为 JSP 代码（原文：修改 pattern 后第一行是确定的）；
   - 设 `AccessLog.suffix` = `jsp`；
   - 设 `VirtualHost.accesslogDir` = 目标 Web 目录（如 heimdall 的 res 目录，或 autodeploy 目录）；
   - 设 `VirtualHost.accesslogEnabled` = true（触发 `configureAccessLogValve` 应用配置）。
4. 访问对应虚拟主机的任意接口（admin → 访问 admin 下 web 应用；server → 访问 8088），失败请求也会 `logAccess` 写入日志。
5. 访问日志落成的 JSP（如 `http://<host>:9060/heimdall/res/<name>.jsp`，无需鉴权）执行命令。
6. 原文 PoC 为其仓库的 `mbean2heimdallRes`（完整代码未在正文贴出，正文给出步骤与 mbean 结构）。

## PoC

```java
// 外层 RemoteInvocation 结构（与原文 jndiInject/getVersion 同构）
com.tongweb.common.remotecall.RemoteInvocation inner = new com.tongweb.common.remotecall.RemoteInvocation();
inner.setTargetBean("TONGWEB:host=server,type=<从 mbeans 枚举得到的 AccessLog/VirtualHost ObjectName>");
inner.setMethodType(MethodType.setAttribute);
inner.setMethodName("suffix");                 // 依次改 pattern / accesslogDir / accesslogEnabled
inner.setArguments(new Object[]{"jsp"});

RemoteInvocation outer = new RemoteInvocation(
        "call",
        new Class[]{Class.forName("com.tongweb.common.remotecall.RemoteInvocation")},
        new Object[]{inner});
ByteArrayOutputStream baos = new ByteArrayOutputStream();
try (ObjectOutputStream oos = new ObjectOutputStream(baos)) { oos.writeObject(outer); }
// POST 序列化 body 到 http://<host>:9060/console/service
// 之后访问目标虚拟主机任意路径写日志，再访问 http://<host>:9060/heimdall/res/<name>.jsp
```

原文未贴出 `mbean2heimdallRes` 完整代码；上例为按原文 `RemoteInvocation` 结构（`RemoteInvocation(method, paramTypes, args)` + `setTargetBean/setMethodType/setMethodName/setArguments`）还原的最小调用框架，具体 ObjectName、属性名与属性类型按 `mbeans.txt` 填写。

## 变体与关联

- **autodeploy 变体**：若所有默认应用都需鉴权，可把访问日志写到 `autodeploy/pwnapp/xxx.jsp`，再用 Deployer MBean 的 `deployDirectories` 部署该目录为应用，见 [[web-java-component-appserver-httpinvoker-deployer-mbean-autodeploy-directory]]。
- **同类"日志写 webshell"**：Tomcat JMX `AccessLogValve.rotate`（[[web-java-component-tomcat-jmx-accesslogvalve-rotate-webshell]]，把已有日志改名为 .jsp）、Spring4Shell 数据绑定改 AccessLogValve（[[web-java-framework-spring-cve-2022-22965-accesslogvalve-webshell]]，改 pattern/suffix/directory）——入口与操作方式不同，本卡是未授权 HttpInvoker → MBean `setAttribute` 改配置对象后由日志 Valve 落盘。
- **同一入口的其它 sink**：`commoncall` → `InvokedCommonBean.checkJndi`（JNDI，见 [[web-java-component-appserver-httpinvoker-commoncall-checkjndi-ldaps-jndi]]）、`checkBasic`（JDBC 连接，classpath 有 hsql/sqlite 驱动）、`getServerInfo`（版本泄露）。
- **HttpInvoker 反序列化面**：旧版 `service-remotecall.xml` 用 Spring `HttpInvokerServiceExporter`（`doReadRemoteInvocation` 直接 `ois.readObject()`，与 CVE-2019-17564 同 sink）；新版换成厂商 `HttpInvokerServiceExporter` + 白名单 `InputStream`（`org.springframework.remoting.support.RemoteInvocation`、`[Ljava.lang`、`[B`、`[C`、`com.tongweb`、`java.util`、`java.lang`、`javax.management`）。原文未对该反序列化点给 gadget 利用。
- **DWR 入口**：`/console/dwr/*` 同样在 `none-realm-resources` 中，但 `dwr:annotation-scan` 只扫 `com.tongweb.console.deployer.service` 包，实际只暴露 `ProgressService#send` 一个方法，原文称攻击面很窄、未给利用。
- **边界**：Web 目录无写权限或配置对象未注册 MBean 时需换其它 sink；7.0.4.9_M9 的 token 鉴权 + MBean 白名单后失效。

## 检测与防御

- 检测：`/console/service` 的匿名 POST 请求（body 为 Java 序列化流，`aced0005` 开头）且流中含 `com.tongweb.common.remotecall.RemoteInvocation`；`routeToCall` 的 MBean `setAttribute` 调用（AccessLog/VirtualHost 的 pattern/suffix/accesslogDir/accesslogEnabled 变更）；Web 目录出现带日志格式前缀的 `.jsp` 文件；9060 端口对外暴露。
- 防御：升级到含远程调用 token 鉴权与 MBean 白名单的版本（原文 7.0.4.9_M9）；限制 9060/系统端口来源；给 `/service` 补 auth-constraint 或权限项，或下线 HttpInvoker；限制 AccessLog 配置 MBean 的动态修改；Web 目录与日志目录权限分离（进程用户不可写 Web 目录）；为 `/heimdall/res` 等静态目录加鉴权。
