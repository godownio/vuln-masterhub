---
id: web-java-component-jboss-jmx-console-deploymentfilerepository-store-jsp-write
title: JBoss jmx-console 未授权 DeploymentFileRepository.store：直接写入 JSP 到部署目录 getshell
type: scenario
domain: web
path: web/java/component
technique: jboss-jmx-console-deploymentfilerepository-store-file-write
tags:
- jboss
- java
- jmx-console
- deployment
- file-write
- webshell
- rce
- unauthorized
cve: []
severity: critical
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V904
  verified_at: '2026-11-17T13:46:13+08:00'
  notes: 已对照原文与 img04-10 核对：8082 JBoss Web/2.1.3.GA、jmx-console 未授权、jboss.admin:service=DeploymentFileRepository 的 store 调用与参数（img08 放大确认 p1=bm1.war、p2=bm1、p3=.jsp、p4=JSP 内容、p5=True）、访问 /8082/bm1/bm1.jsp 空白解析成功、蚁剑连接上线均一致；已把卡内 p3 由 jsp 修正为 .jsp（与原文截图一致，否则写入文件名不对）；未设置 affected_versions（原文只有目标环境 JBoss Web 2.1.3.GA，非受影响区间），并把推测性的 JBoss AS 4/5/6 版本表述改为『带 jmx-console 的旧版 JBoss』。与既有 addURL 部署卡 dedup 为 likely_duplicate，但两卡 MBean/操作/是否需要目标出网/PoC 均不同（addURL 明确要求目标能访问 WAR URL，本卡 store 直接写文件），force 新增成立；未复现。
url: /docs/web/java/component/web-java-component-jboss-jmx-console-deploymentfilerepository-store-jsp-write/
draft: false
kb_aliases:
- JBoss jmx-console 写文件
- DeploymentFileRepository store
- jboss.admin service=DeploymentFileRepository
- JBoss 未授权部署 jsp
- jmx-console HtmlAdaptor
- JBoss Web 2.1.3
---

## 一句话结论

JBoss 的 `/jmx-console/` 未授权可访问时，除 `jboss.deployment` 的 `addURL` 远程 WAR 部署外，还可直接调用 `jboss.admin:service=DeploymentFileRepository` MBean 的 `store` 操作：把 JSP 文件内容作为参数传入，由 JBoss 自己写进部署目录并解析，随后访问对应 URL 即得到 webshell（原文参数为文件名 `bm1.war`、文件夹 `bm1`、后缀 `.jsp`、JSP 内容与 `true`，访问 `/bm1/bm1.jsp` 后蚁剑连接成功）。

## 原理

- **JMX Console 的攻击面**：`/jmx-console/`（HtmlAdaptor）把 MBean 的属性与操作渲染为网页表单，默认安装常不启用认证；`action=inspectMBean&name=<ObjectName>` 可查看任意 MBean 并直接调用其操作，等同于远程管理接口。
- **DeploymentFileRepository 的能力**：`jboss.admin:service=DeploymentFileRepository` 是 JBoss 用于把文件写入部署目录的 MBean，`store` 操作接收文件名、文件夹名、后缀、文件内容与布尔参数，把内容落盘到部署目录下的对应位置。因文件写入了 JBoss 的热部署目录，容器会像处理正常部署文件一样解析其中的 JSP，攻击者无需依赖反序列化 gadget 或目标出网拉取 WAR。
- **与 addURL 的区别**：`addURL`（`jboss.deployment`/`DeploymentScanner`）要求目标能主动访问攻击者托管的 WAR URL；`store` 则把内容直接“塞”进部署目录，不要求目标出网，适合目标处在受限网络、或攻击者无法提供可被目标访问的 HTTP 服务的场景。原文目标 `JBoss Web/2.1.3.GA` 即通过此方式落地 `bm1.jsp`。
- **为什么成立**：问题根因是管理面未授权暴露且提供了文件写入/部署能力；任何能访问 jmx-console 的攻击者都可枚举 MBean 并调用高权限操作，JBoss 进程账户的权限即 webshell 权限。

## 触发条件

- 目标 JBoss 的 `/jmx-console/` 可未认证访问（或弱口令/默认口令）。
- 存在并暴露 `jboss.admin:service=DeploymentFileRepository` MBean（带 jmx-console 的旧版 JBoss；原文环境为 JBoss Web 2.1.3.GA，原文未给受影响版本区间）。
- 部署目录可写（JBoss 进程自身写自己的部署目录，通常成立），且部署扫描/热部署开启。
- 目标未通过前置代理/鉴权限制 jmx-console 访问。

## 利用步骤

1. 探测：访问 `http://<target>:8082/jmx-console/`，确认未认证进入 JMX Agent View；或访问 `http://<target>:8082/jmx-console/HtmlAdaptor?action=inspectMBean&name=jboss.admin:service=DeploymentFileRepository` 直达 MBean 页面。
2. 在 `store` 操作表单中填写参数：
   - `p1`（文件名）：`bm1.war`；
   - `p2`（文件夹）：`bm1`；
   - `p3`（后缀）：`.jsp`（原文截图带前导点，写入后得到 `bm1.jsp`）；
   - `p4`（内容）：JSP webshell 代码（如 `<%@ page import="java.util.*,java.io.*" ... %>`）；
   - `p5`（布尔）：`True`。
3. 点击 Invoke 提交。
4. 访问写入后的路径 `http://<target>:8082/bm1/bm1.jsp`，页面空白（无报错）说明 JSP 已被解析。
5. 用蚁剑/冰蝎等客户端连接该 URL 获取 webshell，随后进行信息收集与横向。
6. 清理：删除部署目录下写入的文件夹/JSP，检查 jmx-console 是否还有其他改动。

## PoC

原文关键请求与参数（JMX HtmlAdaptor 页面表单提交）：

```text
GET /jmx-console/HtmlAdaptor?action=inspectMBean&name=jboss.admin:service=DeploymentFileRepository

store(p1=bm1.war, p2=bm1, p3=.jsp, p4=<%@ page import="java.util.*,java.io.*" ... JSP webshell ... %>, p5=True)
```

写入成功后访问 `http://<target>:8082/bm1/bm1.jsp`，再用蚁剑连接（原文截图验证）。

## 变体与关联

- 关联 [[web-java-component-jboss-jmx-console-addurl-war-deploy-rce]]：同属 jmx-console 未授权部署，`addURL` 由目标拉取远程 WAR，本卡 `DeploymentFileRepository.store` 直接写文件；触发条件（是否需要目标出网）与 PoC 不同。
- 关联 [[web-java-component-jboss-jexboss-jmxinvokerservlet-deserialization]]：`/invoker/JMXInvokerServlet` 反序列化是同一类 JBoss 暴露面的另一条链，依赖 classpath gadget；本卡不依赖 gadget。
- 变体：写入 `.war`/`.jsp`/`.jspx`/配置文件等不同类型的部署文件；也可写 `jboss-web.xml` 等改变部署行为；不同 JBoss 版本的 MBean 名称/参数顺序略有差异，需按页面实际表单调整。
- 边界：jmx-console 已启用认证、MBean 被裁剪、部署目录不可写或热部署关闭时失效。

## 检测与防御

- 检测：访问日志中出现 `/jmx-console/HtmlAdaptor`、`action=inspectMBean`、`name=jboss.admin:service=DeploymentFileRepository`、`store` 调用；部署目录出现新增的 `.jsp`/`.war` 文件夹与文件；JBoss 日志中的异常部署记录。
- 防御：为 jmx-console 启用强认证或直接关闭/删除 jmx-console 与 JMXInvokerServlet；升级 JBoss；网络层限制管理端口（8080/8082 等）暴露；部署目录权限与文件完整性监控；WAF 拦截对 `HtmlAdaptor`/`DeploymentFileRepository` 的访问。
- 审计：检查 JMX 管理面是否暴露在不可信网络、MBean 是否最小化、是否存在默认/弱口令。
