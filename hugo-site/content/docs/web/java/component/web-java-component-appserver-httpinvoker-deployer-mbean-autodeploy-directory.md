---
id: web-java-component-appserver-httpinvoker-deployer-mbean-autodeploy-directory
title: 某国产商用 JavaEE 应用服务器未授权 HttpInvoker 调 Deployer MBean（HostConfig.deployDirectories）：把 autodeploy 下写入 JSP 的目录部署成 8088 新 Context 拿 webshell
type: scenario
domain: web
path: web/java/component
technique: httpinvoker-deployer-mbean-deploydirectories-autodeploy
tags:
- java
- javaee
- middleware
- httpinvoker
- mbean
- autodeploy
- deploy
- webshell
- unauth
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-25'
updated: '2026-12-25'
verification:
  verified_by: verifier-V1550
  verified_at: '2026-12-25T20:48:07+08:00'
  notes: 已对照原文与截图核对：Deployer MBean（ThanosHostConfig/HostConfig deployDirectories）部署 autodeploy 目录为新 Context 的思路与 MBean 结构一致，原文未贴完整 PoC 与参数类型；与 accesslog 卡为不同 sink，保留独立成卡；原文仅 7.0.4.3 复现环境与 7.0.4.9_M9 修复说明，未给受影响区间，affected_versions 已清空。
url: /docs/web/java/component/web-java-component-appserver-httpinvoker-deployer-mbean-autodeploy-directory/
draft: false
kb_aliases:
- Deployer MBean
- deployDirectories
- ThanosHostConfig
- HostConfig deployDirectories
- autodeploy 目录部署
- MBean 目录部署应用
- 日志写入 autodeploy 部署 webshell
- Deployer MBean 部署 JSP
---

## 一句话结论

当默认应用都要鉴权、直接写 Web 目录拿不到 webshell 时，可经 `/console/service` 未授权 HttpInvoker 的 MBean 路线调用 `TONGWEB:host=server,type=Deployer`：其资源 `com.tongweb.web.thanos.startup.ThanosHostConfig` 的父类 `HostConfig` 提供 `deployDirectories` 方法，能把 `autodeploy` 下含 JSP 的目录直接部署成 8088 上的新 Context 应用；先用 accesslog 配置把 JSP 写到 `autodeploy/pwnapp/xxx.jsp`，再调该方法部署，即可在不依赖任何鉴权应用的情况下拿到 webshell。

## 原理

- **入口同 HttpInvoker 远程调用**：`/console/service` 未授权（`none-realm-resources` 无 `auth-constraint` + `twoptions.properties` 无 `/service` 权限项），`HttpInvokerRemoteCall#routeToCall` 按 `methodType=invoke` 调 `Router.routeToMBeanInvoke`，`targetBean` 即 MBean ObjectName。
- **Deployer MBean**：原文从调试导出的全部 MBean 中可见 `TONGWEB:host=server,type=Deployer ---> com.tongweb.web.util.modeler.BaseModelMBean ---> com.tongweb.web.thanos.startup.ThanosHostConfig`；`ThanosHostConfig` 的父类 `HostConfig` 有 `deployDirectories` 方法，可把目录直接作为应用部署到 `server` 虚拟主机（`tong-http-listener` 8088 的默认 host）。
- **为什么能落地**：该中间件配置 `<auto-deploy enabled="true" dir="${tongweb.root}/autodeploy" check-interval="3000">`，`autodeploy` 本就是要被自动部署的目录且进程有写权限；把 JSP 写进 `autodeploy/pwnapp/xxx.jsp` 后调用部署方法，即可把 `pwnapp` 作为新应用挂出来。
- **JSP 如何写进去**：复用同中间件的访问日志写文件能力（见关联卡）——用 MBean 改 `AccessLog.pattern` 为 JSP、`AccessLog.suffix=jsp`、`VirtualHost.accesslogDir=autodeploy/pwnapp`、`accesslogEnabled=true`，访问任意接口触发写日志。
- **与"直接写 Web 目录"的差别**：默认应用若都开启鉴权，写到 web 目录的 JSP 访问时要过登录；而经 Deployer 新部署出的 Context 在 `server` 虚拟主机上（8088），无需走 console/heimdall 的鉴权。
- **修复**：7.0.4.9_M9 对远程方法调用加 token 鉴权，并用白名单限制可调用的 MBean。

## 触发条件

- 目标为该商用 JavaEE 应用服务器（原文 7.0.4.3 实测；7.0.4.9_M9 前远程方法调用无 token 鉴权），9060 `/console/service` 匿名可达。
- `TONGWEB:host=server,type=Deployer` MBean 存在（`ThanosHostConfig` 为资源），`autodeploy` 开启且进程可写。
- 能把 JSP 内容写到 `autodeploy` 下目录（accesslog 写文件或其它写原语）。
- 需要 `deployDirectories` 的参数类型/签名（原文未贴，需调试或读 mbeans.txt 确认）。

## 利用步骤

1. 经 `/console/service` 提交 `RemoteInvocation`（`methodType=setAttribute`），把 `AccessLog.pattern` 设为 JSP、`AccessLog.suffix` 设 `jsp`、`VirtualHost.accesslogDir` 指到 `autodeploy/pwnapp`、`accesslogEnabled=true`（与 accesslog 卡相同的 mbean 操作）。
2. 访问 8088 任意路径写日志，使 `autodeploy/pwnapp/xxx.jsp` 落盘。
3. 提交 `RemoteInvocation`（`methodType=invoke`，`targetBean="TONGWEB:host=server,type=Deployer"`，`methodName="deployDirectories"`）调用 `ThanosHostConfig`（父类 `HostConfig`）的 `deployDirectories`，把 `autodeploy/pwnapp` 部署到 `server` 虚拟主机。
4. 访问 `http://<host>:8088/<新应用上下文>/xxx.jsp` 执行命令。
5. 原文 PoC 为作者仓库的 `mbean2shell`（正文未贴完整代码，只给思路与 MBean 结构）。

## PoC

```java
// Deployer MBean 调用（RemoteInvocation 结构同原文 jndiInject/getVersion）
com.tongweb.common.remotecall.RemoteInvocation inner = new com.tongweb.common.remotecall.RemoteInvocation();
inner.setTargetBean("TONGWEB:host=server,type=Deployer");
inner.setMethodType(MethodType.invoke);
inner.setMethodName("deployDirectories");
inner.setArguments(new Object[]{ /* autodeploy/pwnapp 目录参数，原文未贴参型与取值 */ });

RemoteInvocation outer = new RemoteInvocation("call",
        new Class[]{Class.forName("com.tongweb.common.remotecall.RemoteInvocation")},
        new Object[]{inner});
// 序列化 outer 后 POST http://<host>:9060/console/service
```

## 变体与关联

- **前置写文件**：[[web-java-component-appserver-httpinvoker-mbean-accesslog-jsp-webshell]]（accesslog 配置写入 JSP）；本卡是其"默认应用全要鉴权"时的部署变体。
- **同类"管理接口部署目录/应用"**：Tomcat host-manager AppBase/UNC 自动部署（[[web-java-component-tomcat-host-manager-unc-appbase-smb-war-autodeploy]]）、JBoss BSHDeployer/MainDeployer 部署（[[web-java-component-jboss-bshdeployer-beanshell-local-war-deploy]]）——入口与协议不同。
- **边界**：7.0.4.9_M9 的 token 鉴权 + MBean 白名单后失效；Deployer MBean 被移除或 autodeploy 关闭则需换其它文件落地与部署面；原文未给 `deployDirectories` 参数类型，需调试确认。

## 检测与防御

- 检测：`/console/service` 匿名 HttpInvoker 调用；MBean `TONGWEB:host=*,type=Deployer` 的 invoke 审计、`deployDirectories` 调用；`autodeploy` 下新增目录/含 `.jsp`；8088 出现新 Context 应用；accesslog 配置被改。
- 防御：升级（token 鉴权 + MBean 白名单）；限制 9060 来源；关闭 autodeploy 或禁止进程用户写 autodeploy；Web 目录与日志目录权限分离；`/service` 加鉴权。
