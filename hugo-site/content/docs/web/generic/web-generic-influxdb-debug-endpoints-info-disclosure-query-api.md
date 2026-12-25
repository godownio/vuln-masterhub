---
id: web-generic-influxdb-debug-endpoints-info-disclosure-query-api
title: InfluxDB 1.x 默认不安全：debug 接口泄露版本/配置路径/客户端 IP，query API 未认证可执行 InfluxQL
type: scenario
domain: web
path: web/generic
technique: influxdb-debug-vars-requests-query-api-info-disclosure
tags:
- influxdb
- info-disclosure
- unauthorized-access
- debug-endpoint
- default-config
- recon
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-16'
updated: '2026-11-17'
affected_versions: 1.x
verification:
  verified_by: verifier-V881
  verified_at: '2026-11-17T00:38:19+08:00'
  notes: 已对照原文核对 /debug/vars、/debug/requests、/ping 版本头与 /query 未授权 InfluxQL；pprof-auth-enabled 与 auth-enabled 独立鉴权、1.x 默认不安全口径与原文一致；版本设 1.x（原文默认配置描述，非具体受影响区间）。无本地图片，PoC 未实跑。
url: /docs/web/generic/web-generic-influxdb-debug-endpoints-info-disclosure-query-api/
draft: false
kb_aliases:
- InfluxDB 未授权访问
- debug/vars 信息泄露
- debug/requests 客户端追踪
- X-Influxdb-Version 版本探测
- InfluxQL SHOW USERS
---

## 一句话结论

InfluxDB 1.x 默认未开启 `auth-enabled`，8086 端口上的 `/query` 可直接执行 InfluxQL（`SHOW USERS`、`SHOW DATABASES`、甚至 `CREATE USER ... WITH ALL PRIVILEGES`）；即使开启了认证，只要 `pprof-auth-enabled` 未开启，`/debug/vars`、`/debug/requests` 等调试接口仍可未授权访问，泄露版本、influxd 二进制与配置文件路径、启动时长、数据库名、客户端 IP 与读写量，为后续 JWT 伪造/口令爆破/资产测绘提供关键信息。

## 原理

- **默认不安全的配置**：InfluxDB 1.x 不遵循 secure by default；`auth-enabled` 默认关闭时，任何能访问 8086 端口的人都能调用 query API。开启认证后必须存在至少一个管理员用户，否则无法管理数据库。
- **调试接口独立鉴权**：`/debug/vars`（expvar）与 `/debug/requests` 的访问控制由 `pprof-auth-enabled` 决定，与 `auth-enabled` 不是同一个开关；部署者常只开了 `auth-enabled` 而忘记 `pprof-auth-enabled`，导致调试信息仍可匿名读取。
- **信息价值**：`/debug/vars` 暴露数据库信息、influxd 可执行文件路径、配置文件路径、启动时间与运行时长；`/debug/requests` 记录其他 HTTP 客户端的 write/query 请求，可得到与 InfluxDB 通信的主机 IP、写入量、读取量；`/ping` 与任意 API 响应头 `X-Influxdb-Version` 泄露版本号，用于匹配已知漏洞与确认 JWT 空密钥行为。
- **query API 的危害面**：InfluxQL 不只是查询，还支持 `SHOW USERS`、`SHOW DATABASES`、`CREATE USER ... WITH ALL PRIVILEGES`、`DROP DATABASE` 等管理语句；未认证或拿到任意有效 token 后即可完全控制实例。
- **为什么归为侦察原语**：即使 auth 正常开启且 shared-secret 已配置，调试接口泄露的版本、路径、数据库名、客户端 IP 仍是完整可用的信息收集结果，可用于漏洞匹配、内网测绘与用户名枚举。

## 触发条件

- 目标 InfluxDB 1.x 的 8086 端口可从攻击者网络访问。
- `auth-enabled = false`（默认）或 `pprof-auth-enabled = false`（默认），使 query API 或 debug 接口未受保护。
- 至少一个调试接口或 query API 可达。

## 利用步骤

1. 探测存活与版本：请求 `/ping`，读取响应头 `X-Influxdb-Version`；记录版本用于判断是否存在空 shared-secret 等默认配置问题。
2. 尝试未授权 query API：`SHOW USERS`、`SHOW DATABASES`；若返回 200，说明 auth 未开启，可直接读取用户/数据库列表。
3. 读取调试信息：`/debug/vars` 获取数据库信息、influxd 路径、配置文件路径、启动时间与运行时长；`/debug/requests` 获取其他客户端的 IP、写入/查询量，绘制数据流拓扑。
4. 结合版本与配置信息选择后续路径：若 shared-secret 为空 → JWT 伪造（见关联卡）；若有用户列表 → 口令爆破/撞库；若 auth 未开启 → 直接创建管理员。
5. 在授权范围内验证影响（如只读 `SHOW USERS`），并将请求/响应与时间戳留存为证据。

## PoC

```bash
# 版本与存活探测（响应头含 X-Influxdb-Version）
curl -i 'http://target:8086/ping'

# 未授权的调试信息
curl -s 'http://target:8086/debug/vars'
curl -s 'http://target:8086/debug/requests'

# 未认证时可直接执行 InfluxQL
curl -s -XPOST 'http://target:8086/query' --data-urlencode 'q=SHOW USERS'
curl -s -XPOST 'http://target:8086/query' --data-urlencode 'q=SHOW DATABASES'
```

## 变体与关联

- 变体：`pprof-auth-enabled` 开启后 debug 接口需认证，但若已有合法/伪造 token 仍可读取；部分部署把 8086 暴露在公网（可用 Shodan 类空间测绘发现），是批量未授权访问的主要来源。
- 关联：[[web-generic-influxdb-empty-shared-secret-jwt-admin-forgery]]（空 shared-secret 伪造 JWT 建管理员）、[[web-generic-sqli-influxdb-flux-die-error-exfil]]（InfluxDB Flux 错误注入）、[[web-generic-xss-influxdb-flux-error-die-html]]（Flux 错误回显 XSS）。
- 边界：若目标已正确配置 `auth-enabled` 与 `pprof-auth-enabled`，debug 与 query 均需认证，本卡的信息收集面关闭；`X-Influxdb-Version` 可通过反向代理隐藏，但不影响其他接口的鉴权判断。

## 检测与防御

- 配置：开启 `auth-enabled = true` 并配置强 `shared-secret`；开启 `pprof-auth-enabled = true`；将 8086 绑定内网/仅允许采集器与 Grafana 访问，禁止公网暴露。
- 网络：用防火墙限制 8086 的源地址；对外只暴露必要的只读接口，禁用不必要的 debug 路由。
- 检测：监控 `/debug/vars`、`/debug/requests`、`/query` 的异常访问与 `SHOW USERS`/`CREATE USER` 语句；对来自非采集器 IP 的查询与写入告警。
- 运营：定期执行 `SHOW USERS` 审计管理员账户；升级到受支持版本并复核默认配置。
