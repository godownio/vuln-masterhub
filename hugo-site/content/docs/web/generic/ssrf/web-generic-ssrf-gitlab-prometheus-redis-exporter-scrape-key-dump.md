---
id: web-generic-ssrf-gitlab-prometheus-redis-exporter-scrape-key-dump
title: GitLab 自带 Prometheus redis_exporter 未授权 /scrape 转储 Redis 键
type: scenario
domain: web
path: web/generic/ssrf
technique: gitlab-redis-exporter-scrape-target-key-dump
tags:
- gitlab
- prometheus
- redis-exporter
- 9121
- ssrf
- key-dump
- credential-leak
- monitoring
- internal-service
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
affected_versions: < 13.1.1
verification:
  verified_by: verifier-V952
  verified_at: '2026-11-18T04:46:41+08:00'
  notes: 已对照原文核对：9121 /scrape?target=redis://127.0.0.1:7001&check-keys=* 与原文一致；GitLab 9.0 起默认开启 Prometheus/exporter、影响 13.1.1 之前实例均为原文明确表述，affected_versions=< 13.1.1 保留；原文未提 CVE（CVE-2020-13379 归属 Grafana，卡未标）。未复现。
url: /docs/web/generic/ssrf/web-generic-ssrf-gitlab-prometheus-redis-exporter-scrape-key-dump/
draft: false
kb_aliases:
- GitLab redis_exporter
- redis_exporter /scrape
- 9121 未授权
- target=redis://
- check-keys 转储
- Prometheus exporter SSRF
---

## 一句话结论

GitLab 9.0 起默认部署 Prometheus 及一组 exporter（其中 redis_exporter 监听 9121）。redis_exporter 的 `/scrape?target=redis://<host>:<port>&check-keys=*` 允许调用方指定被采集的 Redis 实例并枚举全部键，且默认无认证；攻击者经 SSRF 或内网访问 9121 即可把 GitLab Redis 中的会话、缓存、队列等数据转储出来，原文明确影响 13.1.1 之前的 GitLab 实例。

## 原理

- GitLab Omnibus 从 9.0 开始默认启用 Prometheus 及其 exporters，用于本地监控。exporter 默认只监听 localhost/容器网络，公网不可达，但 SSRF 或同内网主机可以访问。
- redis_exporter 的 `target` 参数用于在一次抓取中临时连接指定的 Redis 地址，以支持多实例监控；`check-keys=*` 会让 exporter 用 `KEYS`/`SCAN` 枚举键，并把键名与值作为指标标签/样本返回。这两个参数都没有对目标地址做限制。
- exporter 本身默认不做认证，`/scrape` 直接可用。GitLab 把 session、缓存、Sidekiq 队列等放在 Redis 中，键值泄露可用于会话劫持、任务伪造或进一步获取凭据。
- 为什么能经 SSRF 利用：盲 SSRF 只需能访问内网 `host:9121`；exporter 会代替攻击者连接 `target` 指定的 Redis（包括 `127.0.0.1:6379` 等仅本地监听的实例），并把结果放在 HTTP 响应里。如果入口 SSRF 能回显响应，直接读取；盲 SSRF 则可通过响应长度/时间或把结果写入可观察位置判断。
- 该链也说明 Prometheus exporter 的 `target` 类参数是通用的 SSRF 原语：blackbox_exporter、snmp_exporter、postgres_exporter 等有类似设计。

## 触发条件

- GitLab <13.1.1（原文明确"影响13.1.1版本之前的Gitlab实例"），且 Prometheus/exporter 默认开启（9.0+）。
- 攻击者可访问 9121 端口（经 SSRF、内网横向或端口暴露）。
- 目标 Redis 可达且未对 exporter 做额外认证/网络隔离；exporter 与 Redis 之间网络通。
- 需要读取的键值确实存在于 Redis 中（会话/缓存/队列等）。

## 利用步骤

1. 探测 `http://host:9121/metrics` 或 `/`，确认 redis_exporter 存活（返回 Prometheus 指标格式）。
2. 请求 `/scrape?target=redis://127.0.0.1:6379&check-keys=*`（原文示例为 `127.0.0.1:7001`，以实际 Redis 端口为准），让 exporter 连接本机 Redis 并枚举键。
3. 在返回的指标中查找 `redis_key_size`、`redis_key_value` 等样本，提取键名与值；也可用 `check-keys=session:*` 等模式缩小范围。
4. 对拿到的会话/令牌/队列数据做进一步利用（会话劫持、投递任务、凭据复用）。
5. 若入口 SSRF 是盲的，先用响应长度/时间判断 `/scrape` 是否成功，再考虑把结果通过其他通道外带。

## PoC

```http
GET /scrape?target=redis://127.0.0.1:7001&check-keys=* HTTP/1.1
Host: internal-host:9121
```

```text
# 常见默认 Redis 端口
GET /scrape?target=redis://127.0.0.1:6379&check-keys=* HTTP/1.1

# 只看特定前缀
GET /scrape?target=redis://127.0.0.1:6379&check-keys=session:* HTTP/1.1
```

```text
# 盲 SSRF 形态：入口只负责把请求送到 9121
GET /fetch?url=http://127.0.0.1:9121/scrape%3Ftarget%3Dredis%3A%2F%2F127.0.0.1%3A6379%26check-keys%3D%2A
```

## 变体与关联

- 变体：对其他 Prometheus exporter 的 `target` 参数做同样利用（blackbox_exporter 探针、snmp_exporter、postgres_exporter 等），可读取内网服务响应或数据库信息。
- 变体：GitLab 的 Prometheus 还暴露其他 exporter（node_exporter、postgres_exporter 等），可组合做主机/数据库信息收集。
- 关联：[[pentest-recon-prometheus-unauth-config-targets-credential-leak]]——未授权 Prometheus API 的配置/目标凭据泄露，与本卡互补。
- 关联：[[web-generic-ssrf-internal-service-canary-endpoint-catalog]]——内网 exporter 在 canary/内网服务清单中的位置；[[web-generic-ssrf-blind-canary-sidechannel-internal-host-discovery]]——盲 SSRF 判定。
- 边界：GitLab ≥13.1.1、exporter 未开启、9121 仅容器内不可达、exporter 加了认证或 Redis 有 ACL 时失效。

## 检测与防御

- 检测：9121 端口出现来自异常来源的 `/scrape?target=` 请求；exporter 向非预期 Redis 地址发起连接；Redis 侧出现大量 `KEYS`/`SCAN` 调用；Prometheus 指标中出现异常 `check-keys` 枚举。
- 防御：升级 GitLab；把 exporter 绑定到 localhost/容器网络并限制访问；为 exporter 增加认证或反向代理；Redis 设置 ACL/密码并限制来源；出站与横向流量做网络策略隔离；不需要时关闭 Prometheus 监控。
