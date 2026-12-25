---
id: web-java-component-hikvision-isecure-config-leak-file-read-credential-harvest
title: 海康综合安防 iSecure Center 未授权配置泄露 + 两处任意文件读取：config.properties/env 与 files;.css、orgManage ../ 入口收割组件凭据
type: scenario
domain: web
path: web/java/component
technique: hikvision-isecure-config-leak-and-arbitrary-file-read-credential-harvest
tags:
- web
- java
- hikvision
- isecure
- info-disclosure
- arbitrary-file-read
- path-traversal
- semicolon-bypass
- credential
- postgresql
- redis
- ldap
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1167
  verified_at: '2026-12-13T15:38:21+08:00'
  notes: 已对照原文与18张图片核对：/portal/conf/config.properties与/artemis-portal/artemis/env泄露、/lm/api/files;.css与/center/api/task/..;/orgManage下载两处任意读取、各组件config.properties路径、tb_user与center_user字段、Redis主从复制与LDAP/ActiveMQ凭据均与原文及截图一致；原文为授权测试且未给版本，未填affected_versions，卡内无真实口令/IP
url: /docs/web/java/component/web-java-component-hikvision-isecure-config-leak-file-read-credential-harvest/
draft: false
kb_aliases:
- 海康综合安防文件读取
- iSecure Center 配置文件泄露
- /lm/api/files;.css 任意文件读取
- orgManage orgs/download 路径穿越
- /portal/conf/config.properties
- 海康敏感信息泄露
- 运行管理中心凭据读取
---

## 一句话结论

海康综合安防管理平台 iSecure Center 同时暴露两个未授权信息泄露端点（`/portal/conf/config.properties`、`/artemis-portal/artemis/env`）和两个未授权任意文件读取端点（`/lm/api/files;.css?link=<路径>` 的参数直接当文件路径、`/center/api/task/..;/orgManage/v1/orgs/download?fileName=../../..` 的路径穿越）；先用泄露端点拿到服务拓扑与密文，再用文件读取端点按组件路径清单读取各组件的 `config.properties`，即可在未登录情况下拿到 Redis(7019)、PostgreSQL(7092 `postgres` 超管)、后台数据库(7001)、LDAP(7003)、ActiveMQ(7002/8028)、MinIO 等凭据，进而 Redis 主从复制拿 root、直连数据库替换管理员密码哈希登录前后台。

## 原理

- **未授权信息泄露**：`/portal/conf/config.properties` 直接返回门户配置，含 `@bic.serviceDirectory`（8001 运行管理中心）、`@bic.notify`（7002 ActiveMQ，含 admin 与密文口令）、`portaldb`（7092，库 `isecure_portaldb`，含加密的 dbpassword）、`rdbms`（`postgres` 超管与加密口令）、`bic.ldap`（7003/8011）等；`/artemis-portal/artemis/env` 是另一处 env 信息泄露。密码多为 `EQAA...` 形式的密文，可用公开的 DecryptTools（Hikvision 解密）还原。
- **`/lm/api/files;.css?link=` 文件读取**：`link` 参数被直接当作文件路径读取（如 `link=/etc/passwd`）；URL 中的 `;.css` 是矩阵参数——Servlet/Spring 把分号后的内容当作路径参数忽略，但前置的扩展名/静态资源类检查或路由规则会看到 `.css` 从而放行，形成"后缀检查绕过 + 参数即路径"的任意文件读取。
- **`/center/api/task/..;/orgManage/...` 路径穿越**：`..;/` 利用路径规范化与分号处理不一致——路由/鉴权按原始或部分规范化路径匹配到 `/center/api/task/...` 前缀，而下层在解码、去掉 `;` 参数并规范化 `..` 后实际进入 `orgManage` 的下载接口；`fileName=../../../../../../../etc/passwd` 再向上穿越，读取任意文件。两个文件读取入口互为备份（原文用 `files;.css` 因其路径更短）。
- **"泄露 + 读取"组合的价值**：信息泄露告诉攻击者有哪些组件、端口、账号与配置路径；文件读取负责把带凭据的 `config.properties` 原文取回（含解密后的拓扑对应关系），两者缺一不可，且全程未登录。
- **关键读取路径（原文梳理）**：Linux 前台数据库 `/opt/hikvision/web/components/postgresql11linux64.1/conf/config.properties`（库 `irds_irdsdb`，用户表 `tb_user`，字段 `user_pwd`/`salt`）；后台运行管理中心 `/opt/hikvision/web/opsMgrCenter/conf/config.properties`（库 `opsmgr_db`，用户表 `center_user`，字段 `c_password`/`c_salt`）；Windows 部署对应 `D:/hikvision/web/...`；其余组件（activemq、cluster、lm、ls、lsm、mps、nodejs、openjdk、redis、reportservice、svm、tomcat、ntp）的 `conf/config.properties` 亦在同类路径下。
- **凭据利用**：Redis 7019 用 redis-rogue-server 主从复制加载模块拿 root 权限；PostgreSQL 7092 的 `postgres` 超管可读写业务库；用 DecryptTools 生成已知密码（如 `hik123456`）对应的 `user_pwd`/`salt`（前台）或 `c_password`/`c_salt`（后台）替换后即可登录对应控制台（原值先记录、登录后还原可避免页面掉线）。LDAP(7003, `cn=Manager,dc=hikvision,dc=com`)、ActiveMQ(8028)、MinIO 等凭据可继续横向（凭据复用与密码替换细节见关联卡）。
- **为什么成立**：这些管理接口默认未做鉴权或鉴权在路径规范化前被绕过；组件配置把数据库/中间件凭据与业务服务放在同一份明文配置里，且以弱可逆（可解密）形式存储；组件默认使用高权限数据库账号（postgres 超管）与未授权的 Redis。

## 触发条件

- 目标为海康综合安防管理平台 iSecure Center（门户/运行管理中心组件），且上述端点可未授权访问。
- 组件按默认路径安装（`/opt/hikvision/web/...` 或 `D:/hikvision/web/...`），`config.properties` 存在。
- 能解密 `EQAA...` 密文（DecryptTools 等公开工具）或直接利用可用的数据库/Redis 凭据。
- 数据库/Redis/LDAP 端口可达（或可通过已拿下的服务器做隧道）；Redis 未限制主从复制且未禁用模块加载。

## 利用步骤

1. 指纹识别目标（observer_ward/海康专项工具/特征页面），确认 iSecure Center 与组件版本面。
2. 访问 `/portal/conf/config.properties` 与 `/artemis-portal/artemis/env`，梳理 8001/7002/7019/7092 等服务拓扑与密文账号。
3. 用文件读取端点验证任意读（如 `link=/etc/passwd`、`fileName=../../../../../../etc/passwd`），确认两个入口至少一个可用。
4. 按组件清单读取带凭据的配置：前台 `postgresql11linux64.1/conf/config.properties`、后台 `opsMgrCenter/conf/config.properties`，以及 redis/activemq/ldap/minio 等组件配置。
5. 用 DecryptTools 解密口令；Redis 走 redis-rogue-server 主从复制拿 root，或直连 PostgreSQL 7092/7001。
6. 记录管理员原 `salt`/hash，用已知密码的哈希替换 `tb_user.user_pwd`/`salt`（前台）或 `center_user.c_password`/`c_salt`（后台），登录控制台验证；测试后还原。
7. 按需扩展 LDAP/ActiveMQ/MinIO 凭据复用（见关联卡）。

## PoC

```bash
# 1) 未授权信息泄露
curl -s 'http://TARGET/portal/conf/config.properties'
curl -s 'http://TARGET/artemis-portal/artemis/env'

# 2) 任意文件读取（两个入口任选）
curl -s 'http://TARGET/lm/api/files;.css?link=/etc/passwd'
curl -s 'http://TARGET/center/api/task/..;/orgManage/v1/orgs/download?fileName=../../../../../../../etc/passwd'

# 3) 读取带凭据的组件配置
curl -s 'http://TARGET/lm/api/files;.css?link=/opt/hikvision/web/opsMgrCenter/conf/config.properties'
curl -s 'http://TARGET/lm/api/files;.css?link=/opt/hikvision/web/components/postgresql11linux64.1/conf/config.properties'
# Windows 部署替换为 D:/hikvision/web/... 路径
```

```text
后续（关联卡）：DecryptTools 解密 EQAA... 密文；redis-rogue-server 主从复制拿 root；
直连 PostgreSQL 替换 center_user.c_password/c_salt 或 tb_user.user_pwd/salt 后登录前后台。
```

## 变体与关联

- [[web-java-component-hikvision-config-decrypt-service-credential-reuse]]：拿到配置之后的 PostgreSQL 管理员密码/Salt 替换与 MinIO/ActiveMQ/Redis 凭据复用（本条是其前置的未授权泄露/读取入口）。
- [[web-java-component-hikvision-isecure-file-upload-path-traversal-rce]]：同产品的 `/center/api/files;.png` 上传穿越 getshell（同族分号矩阵参数与路径穿越问题）。
- [[pentest-initial-access-redis-master-slave-rogue-server-rce]]：Redis 主从复制加载恶意模块 RCE。
- 变体：`/artemis-portal/artemis/env` 泄露内容与 config.properties 不同，可互补；`..;/` 前缀也可用于绕过其他看似需要鉴权的 `/center/api/...` 路由；Windows 部署注意路径分隔符与盘符。
- 边界：组件升级修复端点、网关统一鉴权并规范化路径（拒绝 `;`/`..;`）、数据库/Redis 使用低权限账号与密码认证、组件配置加密且密钥不可得时，该链失效。

## 检测与防御

- 修复/加固：升级到修复版本；对 `/portal/conf/*`、`/artemis-portal/artemis/env`、`/lm/api/files*`、`/center/api/task/...` 统一鉴权并做路径规范化（拒绝含 `;`、`..;`、`..` 的请求）。
- 网络层：WAF/网关拦截矩阵参数与反斜杠/分号穿越；数据库、Redis、LDAP、ActiveMQ 管理端口不对业务网开放，禁止外联。
- 凭据管理：组件配置改用最小权限数据库账号而非 postgres 超管；Redis 设置强口令并禁用 module/主从复制到不可信源；定期轮换并审计配置中的密文口令。
- 检测：监控对 config.properties/env/passwd 的异常访问、`;.css`/`..;/` 特征 URL、数据库侧异常登录与新会话、Redis master/slave 配置变更。
