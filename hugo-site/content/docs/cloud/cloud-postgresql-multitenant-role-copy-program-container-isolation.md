---
id: cloud-postgresql-multitenant-role-copy-program-container-isolation
title: 云数据库 PostgreSQL 多租户隔离链：CREATEROLE 授予 pg_execute_server_program → COPY FROM PROGRAM → 容器提权/逃逸，跨租户取决于实例间网络隔离
type: scenario
domain: cloud
path: cloud
technique: cloud-postgresql-role-copy-program-container-escape-isolation
tags:
- cloud
- postgresql
- multi-tenant
- isolation
- container-escape
- copy-from-program
- ld-preload
- imds
- cross-tenant
cve: []
severity: critical
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-13'
verification:
  verified_by: V1100
  verified_at: '2026-12-13T01:24:16+08:00'
  notes: 已对照原文3.1.1节与03-05号图核对，Azure链CREATEROLE授予pg_execute_server_program后COPY FROM PROGRAM、GCP链ld.so.preload与CAP_NET_ADMIN/RAW仿冒IMDS逃逸、Azure无网络隔离可跨租户而GCP有网络隔离均一致
url: /docs/cloud/cloud-postgresql-multitenant-role-copy-program-container-isolation/
draft: false
kb_aliases:
- 云数据库跨租户
- PostgreSQL pg_execute_server_program
- CREATEROLE 提权
- COPY FROM PROGRAM 容器逃逸
- 云数据库隔离强度
- Azure PostgreSQL extrareplica
---

## 一句话结论

云数据库服务通常以容器/多租户方式提供 PostgreSQL 实例，并把数据库用户降权；但若租户数据库用户保留 `CREATEROLE`，可创建角色并授予预定义角色 `pg_execute_server_program`，从而用 `COPY ... FROM PROGRAM` 以数据库进程身份执行命令；随后在容器内提权（如写 `/etc/ld.so.preload`）、利用 `CAP_NET_ADMIN`/`CAP_NET_RAW` 仿冒 IMDS 逃逸到宿主机，最终能否跨租户接管数据库取决于云厂商在实例之间的网络隔离强度（公开案例中 Azure 因实例间 5432 网络无隔离而可跨租户，GCP 以独立 VM + VM 间网络隔离阻断了跨租户）。

## 原理

- **数据库层提权**：云厂商通过降权数据库用户来限制 `COPY ... FROM PROGRAM` 等命令（PostgreSQL 9.3+ 提供）。但 PostgreSQL 的预定义角色 `pg_execute_server_program` 允许成员执行 `COPY ... FROM PROGRAM`；拥有 `CREATEROLE` 权限的用户可以创建角色并把该预定义角色授予自己/新角色，从而绕过“非超级用户不能执行命令”的限制。
- **命令执行到容器控制**：`COPY ... FROM PROGRAM 'cmd'` 由数据库后端进程调用 shell 执行，攻击者由此获得容器内以数据库进程身份的命令执行。
- **容器内提权**：若容器内存在属主为 root 的可写目录/文件，可删除并创建同名符号链接，把 `/etc/ld.so.preload` 指向攻击者库，使高权限进程加载恶意动态库；或利用容器被赋予的 `CAP_NET_ADMIN`/`CAP_NET_RAW` 等能力进一步操作网络。
- **容器逃逸**：公开案例中利用上述能力劫持宿主机的 IMDS/元数据通信（仿冒 IMDS 响应），进而向宿主机的 guest-agent 注入 SSH 公钥或获取宿主机权限；另一路径是篡改高权限进程读取的配置文件。
- **跨租户与否看隔离**：Azure Database for PostgreSQL Flexible Server 案例中，不同租户的数据库实例之间 5432 端口网络无隔离，攻击者从容器逃逸/数据库层可直接登录其他租户数据库，并利用证书认证正则配置缺陷绕过认证，实现跨租户接管；GCP Cloud SQL 案例把每个租户容器放在独立 VM 并要求 VM 间网络隔离，攻击链止步于单租户容器/宿主机。
- **关键结论**：同类数据库提权 + 命令执行链在不同云厂商的最终影响不同，差异来自资源实例隔离方案（容器 vs 独立 VM、租户间是否有网络隔离），而不是数据库漏洞本身。

## 触发条件

- 目标云数据库 PostgreSQL 实例的租户数据库用户拥有 `CREATEROLE`（或等价可授予 `pg_execute_server_program` 的权限）；
- PostgreSQL 版本支持预定义角色 `pg_execute_server_program` 与 `COPY ... FROM PROGRAM`（9.3+，预定义角色版本以实际环境为准）；
- 容器内存在可被数据库进程利用的提权/能力配置（可写 root 目录、额外 capability 等）；
- 跨租户影响还需要实例之间网络可达（同一集群/网段、无实例间隔离）或存在认证绕过；
- 攻击者已获得数据库连接权限（弱口令、泄露凭据、SQL 注入等）。

## 利用步骤

1. 以租户数据库用户连接实例，确认自身权限（`\du`、`SELECT rolcreaterole FROM pg_roles WHERE rolname=current_user`）。
2. 利用 `CREATEROLE` 创建/修改角色并授予 `pg_execute_server_program`，或直接给当前用户授予该预定义角色。
3. 执行 `COPY ... FROM PROGRAM 'id'` 验证命令执行；随后反弹 shell 或写入文件。
4. 容器内枚举：可写 root 文件/目录、capabilities（`capsh --print`）、网络与宿主机关系；按环境选择 `ld.so.preload` 覆盖或 IMDS 劫持路径提权/逃逸。
5. 评估跨租户：在容器/宿主机上探测同集群其他实例的 5432 端口与认证方式；若网络可达且认证可绕，接管其他租户数据库并取数。

## PoC

原文未给出命令级 PoC，以下为按公开案例步骤整理的结构示意（未执行）：

```sql
-- 1) 利用 CREATEROLE 授予预定义角色
CREATE ROLE pwn;
GRANT pg_execute_server_program TO pwn;
GRANT pwn TO current_user;
-- 2) 命令执行
CREATE TEMP TABLE t(x text);
COPY t FROM PROGRAM 'id';
SELECT * FROM t;
```

容器提权/逃逸与跨租户部分依赖具体云环境（ld.so.preload 覆盖、CAP_NET_ADMIN/RAW 仿冒 IMDS、guest-agent 注入 SSH key 等），PoC 未在本机复跑。

## 变体与关联

- **数据库层替代路径**：`COPY ... TO PROGRAM`、`CREATE FUNCTION ... LANGUAGE C` 等（见 [[pentest-privilege-escalation-postgresql-superuser-copy-from-program]]、[[pentest-privilege-escalation-postgresql-create-function-libc-system-rce]]）；本卡重点在“非超级用户经预定义角色绕过降权 + 云上隔离链”。
- **隔离强度差异**：同一链在“容器作为隔离边界”的云上可跨租户（Azure 案例），在“独立 VM + 网络隔离”的云上不可跨租户（GCP 案例）；评估云数据库安全时应先确认实例隔离方案与租户间网络策略。
- **其他引擎**：MySQL/SQL Server 的云数据库案例也出现过内部凭据泄露/容器访问，但未直接实现跨租户，说明隔离方案比单一漏洞更关键。
- **关联**：[[cloud-container-docker-host-procfs-mount-write-authorized-keys]]（容器写宿主文件逃逸手法）、云平台 IMDS 相关卡片。

## 检测与防御

- **数据库侧**：最小化 `CREATEROLE`，禁止租户用户授予/持有 `pg_execute_server_program` 等危险预定义角色；审计 `pg_auth_members` 变更与 `COPY ... PROGRAM` 调用。
- **容器侧**：以非 root、无额外 capability（尤其去掉 `CAP_NET_ADMIN`/`CAP_NET_RAW`）运行数据库容器；`/etc/ld.so.preload` 等关键路径只读挂载并监控；禁止容器内写宿主目录。
- **隔离侧**：云厂商应为每个租户实例提供独立 VM 级隔离并强制实例间网络隔离；租户间认证凭据隔离，不使用可被正则/配置缺陷绕过的共享证书认证。
- **监控**：数据库审计日志出现 `COPY FROM PROGRAM`、异常角色授权；容器内出现 `capsh`/`ld.so.preload` 修改/IMDS 伪造流量；跨实例 5432 连接尝试。
