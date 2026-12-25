---
id: ai-security-gateway-security-xinference-default-unauth-jwt-secret
title: Xinference 推理服务默认无鉴权与示例 JWT secret：未授权访问管理面删除模型，示例密钥可伪造 admin 令牌
type: scenario
domain: ai-security
path: ai-security/gateway-security
technique: xinference-default-unauth-jwt-secret
tags:
- ai-security
- xinference
- inference-server
- unauth
- jwt
- default-secret
- access-control
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-09'
updated: '2026-12-09'
verification:
  verified_by: verifier-V1013
  verified_at: '2026-12-09T23:11:34+08:00'
  notes: 已对照原文与图01-04核对：/docs 与 FastAPI 接口、管理后台 Running Models 可未授权进入并可删除模型、auth.json 的 auth_config secret_key 为 JWT HS256 签名密钥、源码 inference-1.4.0 auth_service.py create_access_token 用 secret_key+algorithm 签发；JWT 伪造部分原文仅提出默认密钥问题未实测，卡内已注明边界，confidence=medium 合理；原文未标受影响版本，卡未设 affected_versions 正确。
url: /docs/ai-security/gateway-security/ai-security-gateway-security-xinference-default-unauth-jwt-secret/
draft: false
kb_aliases:
- Xinference 未授权访问
- Xinference 默认 JWT 密钥
- auth.json secret_key
- 推理服务管理面暴露
- /docs FastAPI 暴露
- 删除运行中模型
---

## 一句话结论

Xinference 推理服务默认不带鉴权：服务暴露后 `http://ip:port/docs` 的 FastAPI 接口文档与管理后台可直接访问，攻击者无需任何凭证即可查看/操作模型管理接口，甚至删除别人正在运行的大模型；而开启鉴权所需的 `auth.json` 里 `auth_config.secret_key` 是 HS256 的 JWT 签名密钥，若直接沿用官方示例值，攻击者可离线伪造任意用户（含 admin 权限）的 JWT。

## 原理

- **默认无鉴权**：Xinference 启动时只有显式指定包含鉴权信息的 `auth.json` 才启用验证/授权；未配置时所有 REST API 与管理 UI 对网络开放。FastAPI 自动生成的 `/docs` 暴露全部接口与参数结构，管理后台可执行模型生命周期操作（列出/加载/删除模型等），因此未授权访问的后果不止是信息泄露，还可直接破坏正在运行的推理服务。
- **权限模型由 auth.json 定义**：文件分为 `auth_config`（`algorithm`、`secret_key`、`token_expire_in_minutes`）与 `user_config`（用户名、口令、`permissions` 如 `admin`/`models:list`/`models:read`、`api_keys`）。启用鉴权后，接口校验的就是据此签发的 JWT 或 API key。
- **示例密钥即默认密钥风险**：官方文档/示例给出的 `"algorithm": "HS256"` 与固定的 `secret_key` 常用于快速上手；部署者若不更换，攻击者从公开文档即可获得签名密钥，按 `user_config` 中的 `permissions` 自造 payload 并用 HS256 签名，即可获得 admin 权限（JWT 是 bearer 凭证，服务端无法区分签发者）。
- **为什么成立**：JWT 的安全性完全依赖密钥保密；HS256 对称密钥一旦公开，签名与验证是同一把钥匙。而“默认部署不带鉴权、按文档配置又照抄示例密钥”是同类 AI 推理服务的常见落地姿势，暴露面覆盖 API、UI 与模型存储管理。
- **影响链**：未授权（或伪造 admin）→ 枚举/删除模型、上传/加载恶意模型、读取模型与配置信息 → 推理服务中断或进一步利用（加载恶意模型可结合模型格式反序列化链）。
- **边界**：原文演示了未授权进入后台并删除正在运行的模型；JWT 伪造部分原文只指出“示例 secret_key 会引发默认 JWT 密钥问题”，未给出伪造脚本与实测截图；服务版本未标注。

## 触发条件

- 目标部署了 Xinference 且未配置 `auth.json`（默认无鉴权），端口可被攻击者访问。
- 或启用了鉴权但 `auth_config.secret_key` 沿用文档示例值、且 `algorithm` 为 HS256。
- 管理面/`/docs` 未做网络隔离或前置网关鉴权。
- 攻击者能访问服务端口（内网横向、公网暴露、云上 0.0.0.0 监听等）。

## 利用步骤

1. 探测目标端口上的 Xinference：访问 `http://ip:port/docs`，若返回 FastAPI 接口文档即确认服务与版本；访问管理后台/首页确认 UI 可进入。
2. 若未授权：直接调用文档中的模型管理接口枚举模型与运行状态，按需停止/删除正在运行的模型（破坏性操作需授权评估）。
3. 若已开启鉴权但怀疑使用示例密钥：读取目标公开的 auth 配置说明/文档版本，取官方示例 `secret_key`，构造包含 `permissions: ["admin"]` 的 JWT（HS256 签名，设置 `exp`），携带该令牌访问受保护接口验证是否被接受。
4. 以 admin 身份或未授权身份调用模型列表/读取接口收集模型路径与配置，评估能否加载恶意模型或读取敏感数据。
5. 记录服务版本、`/docs` 暴露状态、`auth.json` 是否存在默认 secret_key，作为整改依据。

## PoC

无完整 PoC（原文未给出伪造脚本）。关键配置示例（摘自原文 auth.json）：

```json
{
  "auth_config": {
    "algorithm": "HS256",
    "secret_key": "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7",
    "token_expire_in_minutes": 30
  },
  "user_config": [
    {"username": "user1", "password": "secret1",
     "permissions": ["admin"], "api_keys": ["sk-..."]}
  ]
}
```

检查点：

```text
GET http://<host>:<port>/docs        # FastAPI 文档是否无需鉴权
GET http://<host>:<port>/            # 管理后台是否直接进入
# 若启用鉴权：确认 secret_key 是否等于官方示例值 → HS256 可伪造 admin JWT
```

## 变体与关联

- 变体：其他推理服务（vLLM、Ollama、LocalAI 等）也可能默认无鉴权或使用示例 token；检测思路相同：先看 `/docs`/`/openapi.json` 与管理面，再看默认凭证。
- 关联：`[[ai-security-gateway-security-cliproxyapi-default-api-key]]`（AI 服务默认 API key 未改，同类默认凭证问题）；`[[ai-security-gateway-security-litellm-public-routes-debug-log-disclosure]]`（AI 网关公开路由信息泄露）；`[[web-generic-jwt-xiaozhi-default-hs256-secret-forgery]]`、`[[web-generic-jwt-demo-passtoken-getusertoken-defaultsecret-forgery]]`（默认 HS256 密钥伪造 JWT 的通用机制）。
- 边界：原文演示未授权后台与删除模型；JWT 伪造为推论，未实测；不同版本接口路径/权限名可能变化。

## 检测与防御

- 检测：端口指纹（`/docs` FastAPI、Xinference 版本头/页面）；未带 Authorization 的模型管理 API 调用；同一密钥签发的多用户 JWT、`permissions` 异常提升。
- 防御：部署时强制启用 `auth.json` 并生成随机高熵 `secret_key`（勿用示例值）；把管理面置于内网/网关鉴权之后；限制模型删除等高危接口权限；定期审计 JWT 密钥与 API key；监控异常模型删除/加载操作。
- 响应：发现未授权访问立即关闭公网暴露、轮换 `secret_key` 与全部 API key、重建被删除/篡改模型，并排查是否加载过恶意模型。
