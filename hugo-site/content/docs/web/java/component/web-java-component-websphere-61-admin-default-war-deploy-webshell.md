---
id: web-java-component-websphere-61-admin-default-war-deploy-webshell
title: WebSphere 6.1 管理控制台默认 admin 登录后部署 WAR 应用获取 JSP webshell：ADMA0157E 与 web-app 2.3 兼容性绕过
type: scenario
domain: web
path: web/java/component
technique: websphere-admin-console-war-deploy-webshell
tags:
- websphere
- ibm
- java
- default-credential
- war-deploy
- webshell
- rce
- admin-console
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
verification:
  verified_by: verifier-V882
  verified_at: '2026-11-17T00:40:01+08:00'
  notes: 已对照9701原文与23张图核对：图10 ScanPort 发现9043/9060；图11 /ibm/console/logon.do 以 admin 登录（版本 6.1.0.47，原文未明示密码，卡内已注明）；图13/15 ADMA0157E 报错文本与卡内引用一致；图14 jdk1.5.0_21 java -version + jar -cvf time.war；图16/17 MyEclipse Web 项目导出 WAR（web-app 2.3）；图18 WAR 结构 META-INF/WEB-INF/russell.jsp；图19 test.war 上下文 test 上传；图21 安装成功提示保存到主配置；图22 启动；图23 Godzilla whoami root；原文坑点 Behinder v3.11 无法获取密钥、Godzilla 可用与卡内一致。dedup：与 WebLogic 控制台弱口令部署 WAR 卡 cos 0.868 related，不同产品/入口，判 new 成立。测试版本 6.1.0.47 属环境版本非受影响区间，未设 affected_versions 正确。未验证点：未复现部署流程。
url: /docs/web/java/component/web-java-component-websphere-61-admin-default-war-deploy-webshell/
draft: false
kb_aliases:
- WebSphere 默认口令 getshell
- WebSphere 9043 9060 管理控制台
- WebSphere 部署 war 拿 shell
- ADMA0157E
- WebSphere 6.1 webshell
- /ibm/console 安装企业应用
---

## 一句话结论

WebSphere Application Server 6.1 的管理控制台（HTTP 9060 / HTTPS 9043，路径 `/ibm/console`）若保留默认/弱口令 admin 账号，登录后可在「企业应用程序 → 安装」上传自己构造的 WAR，把包含 JSP webshell 的应用部署到任意上下文并启动，访问 `/<上下文>/<shell>.jsp` 即获得服务器权限（案例 `whoami` 回显 root）；WebSphere 6.x 只支持 web-app 2.3 / Java EE 1.4，用新版工具打的 WAR 会报 ADMA0157E，需用 MyEclipse 或目标同版本 JDK 生成兼容 WAR。

## 原理

- WebSphere 6.1 默认开放 9060（管理控制台 HTTP）与 9043（管理控制台安全端口），控制台路径 `/ibm/console`；安装后若未修改默认管理账号，直接用默认 admin 标识即可登录。
- 控制台具备安装企业应用程序的权限：「企业应用程序 → 安装」，可上传本地 WAR/EAR/JAR/SAR 并指定上下文根；安装后应用初始状态为已停止，需要勾选后点「启动」，并把更改「保存到主配置」，应用才会真正运行。
- WAR 内 JSP 由 WebSphere 内置容器解析，JSP 中的 Java 代码以 WebSphere 进程权限执行（案例进程为 root），因此上传一个 webshell JSP 即等于命令执行。
- 兼容性坑：WebSphere 6.x 默认 Web 模块级别为 web-app 2.3（Java EE 1.4）。用较新 JDK/打包工具生成的 web.xml（如 2.4/2.5）会被判为不兼容，控制台报 `EAR 文件可能已损坏或不完整…AppDeploymentException: [ADMA0157E: The system cannot find any valid enterprise archive (EAR) wrapper extensions or an extension did not run successfully to set a new EAR file path.]`。用 MyEclipse 新建 Web 项目导出 WAR（生成的 web.xml 为 2.3）即可成功；或用目标同版本 JDK（案例 1.5.0_21）执行 `jar -cvf` 手工打包。
- webshell 兼容性：目标 JDK 过旧时部分 webshell 工具生成的马无法取密钥（案例 Behinder v3.11 上传成功但提示页面存在、无法获取密钥），改用 Godzilla 生成的 JSP 木马可以正常连接。
- 这是「管理面暴露 + 默认凭据 + 合法应用部署功能」组合导致的后台到 RCE，不依赖特定 CVE。

## 触发条件

- WebSphere Application Server（案例 6.1.0.47）管理控制台端口 9060/9043 对攻击者可达。
- 管理控制台使用默认/弱口令（案例用默认用户标识 admin 成功登录；原文未明示密码）。
- 攻击者能构造目标版本兼容的 WAR（含 JSP webshell）并在控制台完成安装、启动、保存主配置。

## 利用步骤

1. 端口扫描发现 9043/9060，访问 `http://target:9060/ibm/console`，用默认 admin 账号登录。
2. 进入「企业应用程序 → 安装」，选择本地 WAR（例如 MyEclipse 导出的 GetShell.war），填写上下文根（如 getshell / test）。
3. 若报 ADMA0157E：改用 MyEclipse 新建 Web 项目（web.xml 为 2.3）导出 WAR；或用目标 JDK 版本（案例 JDK 1.5.0_21）`jar -cvf shell.war shell.jsp` 重新打包。
4. 安装完成后勾选应用点「启动」，并按提示「保存到主配置」。
5. 访问 `http://target:9060/<上下文>/<shell>.jsp`，用 Godzilla/冰蝎连接（旧 JDK 建议 Godzilla），执行命令确认权限（案例 whoami 为 root）。

## PoC

控制台与部署步骤：

```text
GET http://target:9060/ibm/console          # 登录 admin（默认/弱口令）
企业应用程序 -> 安装 -> 选择 WAR -> 上下文根 getshell -> 下一步 -> 完成
勾选应用 -> 启动 -> 保存到主配置
GET http://target:9060/getshell/shell.jsp
```

兼容 WAR 构造（目标 JDK 1.5 环境）：

```cmd
D:\jdk1.5\bin\java -version         :: 1.5.0_21
D:\jdk1.5\bin\jar -cvf time.war time.jsp
```

```text
# WebSphere 6.x 兼容要求：web.xml 使用 web-app_2_3.dtd（MyEclipse Web 项目默认即 2.3）
```

## 变体与关联

- 关联：[[web-java-classloader-websphere-filter-memshell-chaincache-filterwrappers]]（已获代码执行后的 WebSphere Filter 内存马，与本卡的入口不同）。
- 同类管理面部署：WebLogic 控制台部署 WAR、Tomcat manager 部署 WAR，思路一致（合法部署功能被滥用）。
- 变体：若 9043 HTTPS 打开，同样走 `/ibm/console`；控制台若启用了全局安全但仍是弱口令，同样可登录。
- 边界：修改了默认 admin 口令、控制台端口对内网/白名单限制、禁用了应用安装权限时失效。

## 检测与防御

- 检测：9043/9060 出现外部登录；控制台日志/审计中出现应用安装、启动、保存主配置操作；`/<上下文>/*.jsp` 出现 webshell 特征请求（Godzilla/冰蝎流量、Base64 参数）；WebSphere 进程产生异常子进程。
- 防御：修改默认管理账号口令并启用强认证；管理控制台限制来源 IP/仅内网；不需要时关闭 9043/9060；升级 WebSphere；对部署目录与应用做完整性监控；JSP 目录最小权限运行。
