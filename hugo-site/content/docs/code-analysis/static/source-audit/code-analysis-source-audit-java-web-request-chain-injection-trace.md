---
id: code-analysis-source-audit-java-web-request-chain-injection-trace
title: Java Web 源码审计流程：框架指纹识别后沿分层请求链路（action→dao / controller→service→impl→mapper）跟进到 SQL 注入点
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: java-web-framework-fingerprint-request-chain-trace
tags:
- code-audit
- java
- struts2
- springmvc
- springboot
- mybatis
- source-audit
- framework-fingerprint
- sqli
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V945
  verified_at: '2026-11-18T02:53:25+08:00'
  notes: 已对照原文与关键截图(01/02/08/09/10/11/14/15/16/24/25/29/32/39)核对：Struts2 指纹(StrutsPrepareAndExecuteFilter、struts.xml、pom)、*.action 拦截、<action name=GoLogin class=com.action.GoLogin> → GoLogin.execute → AdminDao.CheckLogin 拼接与万能密码；SpringMVC DispatcherServlet/contextConfigLocation/component-scan/InternalResourceViewResolver、@RequestParam baseKey → NoticeMapper.sortMyNotice → LIKE '%${baseKey}%' → sqlmap time-based blind、implements UserService 补链，均与原文一致。判重成立（与 CodeQL/ACAF 自动化工具卡及鉴权枚举卡不同链）。注：触发条件中'jar 反编译'为合理外延，非原文内容。
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-java-web-request-chain-injection-trace/
draft: false
kb_aliases:
- Java 代码审计入门
- Struts2 源码审计流程
- SpringMVC 源码审计流程
- Java Web 分层审计
- IDEA 全局搜索审计
- 接口跟断找 implements
---

## 一句话结论

审 Java Web 源码时先用配置文件确定框架（Struts2 或 SpringMVC/SpringBoot），再按框架固有的分层请求链路把每个 URL 入口逐层跟进到数据库访问点——Struts2 是 struts.xml 的 action→业务类→DAO，Spring 系是 @RequestMapping controller→Service 接口→ServiceImpl→Mapper（接口+XML）——配合 IDE 全局搜索与命名规律，几条文件就能从入口跟到拼接 SQL 的 sink，而不是在几百个类里盲搜。

## 原理

- **框架指纹识别特征**：
  - Struts2：web.xml 中 `<filter-class>` 为 `org.apache.struts2.dispatcher.*`（如 `StrutsPrepareAndExecuteFilter`）；src/resources 根目录存在 `struts.xml`；pom.xml 存在 `org.apache.struts:struts2-core` 依赖。
  - SpringMVC：web.xml 注册 `org.springframework.web.servlet.DispatcherServlet` 且配置 `contextConfigLocation`；Spring XML 配置中有 `component-scan`（Controller 扫描包）与 `InternalResourceViewResolver`；pom.xml 存在 spring-webmvc/spring-core/spring-context 依赖。
  - SpringBoot：`@SpringBootApplication` 启动类 + `application.properties/yml`，pom 为 spring-boot-starter-web；请求处理流程与 SpringMVC 相同。
- **拦截范围与路由映射**：Struts2 看 web.xml `<filter-mapping>` 的 `<url-pattern>`（`*.action` 拦截所有 .action 请求，`/test/.action` 只拦该目录）；struts.xml 的 `<action name= method= class=>` 决定 URL 到类/方法的映射，`<result>` 决定返回的 JSP。Spring 系看 `@Controller`/`@RequestMapping` 注解得到 URL，方法参数上的 `@RequestParam`/`@RequestBody`/`@PathVariable` 就是外部输入点。
- **分层与数据流**：Struts2 项目典型为 action（xxxAction.java，业务逻辑）→dao（xxxDao.java，数据库操作）；Spring 项目为 Controller（xxxController.java）→Service 接口（xxxService.java）→ServiceImpl（xxxServiceImpl.java，偶有 SQL）→Mapper（xxxMapper.java 接口 + xxxMapper.xml，SQL 所在）。SQL 注入的 sink 可能出现在 DAO 的 Statement 拼接、Mapper.xml 的 `${}`、甚至 Service 层直接拼接，必须逐层跟到实际执行点才能定性。
- **审计加速技巧**：同类命名在链路内一致（NovyController→NovyService→NovyServiceImpl→NovyMapper.xml），按名字全局搜索即可跳到下一层；用 IDEA 的 file mask 找全部 Controller、全局搜索 `@Controller`、`parseObject`、`@RequestBody` 定位输入点和危险调用；跟进时如果只看到 interface 方法（没有实现），全局搜索 `implements <接口名>` 或实现类名即可接上断链。
- **从 sink 反向确认可达性**：看到 `select ... where x='"+username+"'`、`LIKE '%${baseKey}%'`、`sql = sql + 片段` 后，回到入口确认同名参数确实未经校验/白名单直接传入，才能把"疑似"变成可复现注入。

## 触发条件

- 获得目标 Java Web 项目的源码（源码交付、备份/仓库泄露、jar 反编译，或自己搭建的同类系统）。
- 项目使用 Struts2、SpringMVC 或 SpringBoot + MyBatis/JDBC 等常见分层结构（示例项目分别为 Struts2 宿舍管理系统与 SpringBoot OA）。

## 利用步骤

1. 打开项目先看 web.xml：有 `org.apache.struts2.dispatcher.*` filter → Struts2；有 `DispatcherServlet` → SpringMVC；再配合 pom.xml 与 struts.xml/springmvc.xml 确认。
2. 读路由配置圈出入口：Struts2 在 struts.xml 列 action（name/class）与 result；Spring 系在 Controller 类/方法上读 `@RequestMapping`。
3. 从入口类跟进参数：登录/搜索/分页等方法的入参就是候选污点源，记下参数名与调用的下一层方法（如 `new AdminDao().CheckLogin(username,password)`、`nm.sortMyNotice(userId,baseKey,...)`）。
4. 按命名和接口搜索跟到下一层：DAO 类直接看方法体；Spring 的接口方法用全局搜索 `implements`/实现类补齐，直到 Mapper.xml 或 Service 实现。
5. 在 sink 判断拼接：`Statement.executeQuery(拼接字符串)`、`LIKE '%${}%'`、`"FROM "+tableName`、`sql + sqlXT` 等；回到入口验证参数可控与过滤情况。
6. 按普通 SQL 注入验证（报错、时间盲注、sqlmap），登录处可尝试万能密码绕过。

## PoC

```text
# 实例 1（Struts2）：web.xml 的 *.action + struts.xml 的 <action name="GoLogin" class="com.action.GoLogin">
#   → GoLogin.execute() 调 new AdminDao().CheckLogin(username, password)
#   → DAO: select * from Admin where Admin_Username='"+username+"' and Admin_Password='"+password+"'
#   → 登录万能密码：Admin'or"="or--+

# 实例 2（SpringBoot+MyBatis）：@RequestMapping("/informlistpaging") 的 @RequestParam baseKey
#   → NoticeMapper 接口 sortMyNotice → notice-mapper.xml: and n.title LIKE '%${baseKey}%'
#   → sqlmap 确认 time-based blind（MySQL）
```

```bash
# 按入口参数直接请 sqlmap 验证（以实际 cookie/路由为准）
sqlmap -u "http://target/informlistpaging?baseKey=1" --cookie="<登录后cookie>" -p baseKey --batch
```

## 变体与关联

- 关联：[[web-generic-sqli-java-jdbc-statement-login-concat-multi-dao]]——Struts2/Servlet 登录处 DAO 拼接注入的具体实例。
- 关联：[[web-generic-sqli-oasys-mybatis-dollar-notice-address-injection]]——SpringBoot+MyBatis `${}` 模糊查询注入实例。
- 关联：[[web-generic-sqli-service-layer-table-sqlxt-concat-injection]]——SQL 不在 DAO/Mapper 而写在 Service 层的拼接实例。
- 关联：[[code-analysis-source-audit-struts2-dispatchaction-init-auth-chain]]——Struts2 项目内另一条审计线（鉴权继承链）。
- 关联：[[code-analysis-source-audit-java-preparedstatement-misuse-in-like-orderby]]——跟到 sink 后如何判断预编译是否真正生效。
- 变体：fastjson 等组件的审计入口是 pom 组件版本 + `@RequestBody`/`parseObject` 全局搜索（组件版本漏洞需实际打通才可定论）。

## 检测与防御

- 开发侧：统一分层规范并把 SQL 收口到 Mapper/DAO 参数化查询，代码评审关注 `Statement` 拼接、`${}`、表名/片段参数。
- 审计侧：CI 接入 SAST（CodeQL/TAIE 等）对 `@RequestParam`/`@RequestBody` 到 `executeQuery`/Mapper `${}` 做污点传播，覆盖接口实现与多文件链路。
- 防御：对审计发现类问题建立修复模板（PreparedStatement、`#{}` 白名单表名），并对组件版本（如 fastjson）做依赖治理。
- 检测：生产环境 SQL 审计与 WAF 规则覆盖拼接特征（`'` 闭合、SLEEP、UNION SELECT、information_schema 异常访问）与登录接口的万能密码形态。
