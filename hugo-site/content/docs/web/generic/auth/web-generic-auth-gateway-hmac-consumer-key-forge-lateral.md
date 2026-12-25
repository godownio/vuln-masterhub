---
id: web-generic-auth-gateway-hmac-consumer-key-forge-lateral
title: API 网关 hmac-auth 的 consumer AK/SK 泄露：本地重算 HMAC-SHA256 签名绕过网关鉴权并横向访问同网关全部后端
type: scenario
domain: web
path: web/generic/auth
technique: gateway-hmac-consumer-key-forge-lateral
tags:
- api-gateway
- apisix
- hmac-auth
- signature-forge
- credential-leak
- access-control
- lateral-movement
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1134
  verified_at: '2026-12-13T08:31:48+08:00'
  notes: 已逐张通读全部33张幻灯片核对：图22签名公式signing_string=Method+URI+canonical_query+access_key+Date+signed_headers与图24签名构造请求/200成功、图26js泄露后h5与历史服务鉴权绕过、图27consumer-restriction白名单403 The consumer_name is forbidden、图29默认1对多，卡内原理/PoC/响应特征均与幻灯片一致；图14-16 OSS签名URL目录拼接无payload属半链跳过成立；图7-12云AK/SK泄露面与cf fullaccess接管由既有cloud卡覆盖；卡片无source字段、无沙龙/讲者信息、未设affected_versions(APISIX/3.9.1为目标环境)；dedup候选均为related不同链
url: /docs/web/generic/auth/web-generic-auth-gateway-hmac-consumer-key-forge-lateral/
draft: false
kb_aliases:
- hmac-auth 签名伪造
- X-HMAC-SIGNATURE 伪造
- APISIX 消费者密钥泄露
- 网关签名绕过
- consumer 1 对多
- 网关横向访问
---

## 一句话结论

API 网关（如 APISIX）用 `hmac-auth` 插件做 B2B 鉴权时，客户端请求只需携带 `X-HMAC-ACCESS-KEY`、按 `signature = BASE64(HMAC-SHA256(secret_key, signing_string))` 计算的 `X-HMAC-SIGNATURE`、`X-HMAC-ALGORITHM` 与 `Date` 头；一旦前端 JS/源码/配置泄露了某 consumer 的 `access_key`/`secret_key`，攻击者即可在本地按公开算法重算签名，通过网关认证。由于 consumer 到路由默认是“一对多”信任（未配置 `consumer-restriction` 时任一 consumer 可访问同网关下所有路由），泄露一把钥匙就能横向访问挂载在同一网关下的 h5、历史服务等全部后端。

## 原理

- **HMAC 签名可离线复算**：网关侧只保存 consumer 的 `access_key` 与 `secret_key`，收到请求后用同一算法重算并比对，签名并不绑定客户端环境；`signing_string` 由 `HTTP Method`、`HTTP URI`、`canonical_query_string`、`access_key`、`Date`、`signed_headers_string` 按换行拼接，算法公开（HMAC-SHA256 + Base64），知道 secret 即可为任意 method/URI/日期生成合法签名。
- **密钥的信任边界在客户端**：如果前端 JS 直连网关或管理端把 consumer 配置下发到前端，`access_key`/`secret_key` 就落在攻击者可控的浏览器侧；网关无法区分“合法客户端”与“拿到同一密钥的任意脚本”。
- **默认一对多导致横向**：网关的 consumer 认证与路由授权解耦，hmac-auth 只回答“你是谁”，没有额外配置时并不限制“你能访问哪条路由”；网关下新增微服务时若沿用同一 consumer 体系，旧密钥自动获得新服务的访问能力。
- **consumer-restriction 才是路由级边界**：只有为具体路由启用 `consumer-restriction` 白名单并列出允许的 consumer，才能把一对多收紧为一对一；本例同一签名请求在该插件生效后返回 403 `The consumer_name is forbidden`。
- **为什么成立**：签名方案本身没有缺陷，问题在于密钥泄露途径（前端）与网关默认授权模型叠加，使“认证通过”直接等价于“全路由可访问”。

## 触发条件

- API 网关启用 `hmac-auth`（consumer 配置形如 `{"access_key":"...","secret_key":"..."}`），后端路由挂在同一网关下。
- consumer 的 access_key/secret_key 可从前端 JS、source map、公开仓库或接口响应中获取。
- 目标路由未配置 `consumer-restriction` 等按消费者的路由授权，或白名单配置过宽。
- 网关校验只依赖签名与 Date（允许一定时钟偏移），不绑定来源 IP/证书。

## 利用步骤

1. 从前端 JS/source map/配置泄露中提取 `access_key`、`secret_key` 以及已知的 `signed_headers` 配置。
2. 选择目标服务路径（可先访问一个回显请求头的接口，确认签名通过），按公式拼接 `signing_string` 并计算 Base64(HMAC-SHA256)。
3. 携带 `X-HMAC-ACCESS-KEY`、`X-HMAC-SIGNATURE`、`X-HMAC-ALGORITHM: hmac-sha256`、`Date` 头请求网关；若响应为业务数据而非 `client request can't be validated`，即认证通过。
4. 用同一对密钥逐个尝试同网关下的其他路由前缀（h5、admin、历史服务等），验证一对多横向；遇到 403 `The consumer_name is forbidden` 说明该路由启用了 consumer-restriction。
5. 对越权可达的接口继续做业务层利用（数据拉取/管理操作）。

## PoC

```python
import base64, hashlib, hmac
from datetime import datetime, timezone

access_key = "aaaaaaaaaaaa"      # 前端 JS 泄露
secret_key = "bbbbbbbbbbbbbbbb"  # 前端 JS 泄露
method, uri = "GET", "/headers"
date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
canonical_query_string = ""
signed_headers = ""              # 与插件 signed_headers 配置一致

signing_string = f"{method}\n{uri}\n{canonical_query_string}\n{access_key}\n{date}\n{signed_headers}"
signature = base64.b64encode(
    hmac.new(secret_key.encode(), signing_string.encode(), hashlib.sha256).digest()
).decode()

headers = {
    "X-HMAC-ACCESS-KEY": access_key,
    "X-HMAC-SIGNATURE": signature,
    "X-HMAC-ALGORITHM": "hmac-sha256",
    "Date": date,
}
# requests.get("https://gateway/headers", headers=headers)
```

特征响应：缺签名时返回 `client request can't be validated` / `signature missing` / `signature wrong`；篡改 path/body、Date 过期或签名头不一致都会报错，可作为签名校验生效的判别点。

## 变体与关联

- 前端签名可复算的通用情形（无密钥或密钥硬编码）见客户端签名伪造类手法；本卡的关键是“网关 consumer 密钥泄露 + 默认一对多授权”。
- 若 consumer 配置仅泄露 `access_key` 而无 secret，HMAC 无法伪造，但可尝试重放截获的旧签名（若 Date 校验宽松）。
- 云厂商 API 的 AK/SK 签名（OSS/COS 等）是同类“密钥泄露即可离线签名”模型，可参考云 AK/SK 泄露相关卡。

## 检测与防御

- 绝不下发 `secret_key` 到前端；B2B 调用走服务端，前端只持有短期令牌。
- 为每条路由配置 `consumer-restriction` 白名单，落实 consumer 与路由的最小权限绑定；新增服务默认拒绝。
- 定期轮换 consumer 密钥、监控同一 access_key 的异常路径分布与多地来源；对 Date 与时钟偏移做严格限制。

## 参考手法

- 无
