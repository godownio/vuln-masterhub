---
id: web-generic-jwt-go-mathrand-derived-secret-forgery
title: Go math/rand 固定种子派生 JWT 密钥：任意文件下载泄露 key.go 源码后离线复算（或枚举千位前缀）伪造 admin 令牌
type: scenario
domain: web
path: web/generic/jwt
technique: go-mathrand-derived-jwt-secret-forgery
tags:
- go
- jwt
- prng
- math-rand
- predictable-secret
- source-disclosure
- arbitrary-file-read
- auth-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1070
  verified_at: '2026-12-11T18:01:53+08:00'
  notes: 已对照原文及img05-img07核对；key.go(Key=r00t32l/Year=2025)→rand.Seed(2025)+Intn(1000)=122→122r00t32l、jwt.io改username=admin、进入/admin Admin Code Executor均一致；目录穿越下载仅作为前置写入触发条件，正确未单独建卡；原文未标受影响版本，versions留空正确
url: /docs/web/generic/jwt/web-generic-jwt-go-mathrand-derived-secret-forgery/
draft: false
kb_aliases:
- Go rand.Seed 派生 JWT 密钥
- math/rand 可预测 JWT secret
- key.go 源码泄露 JWT 伪造
- 三位随机数 JWT 密钥枚举
- Go 服务 JWT 弱派生
---

## 一句话结论

Go 服务把 JWT 密钥派生写成 `rand.Seed(固定年份) → rand.Intn(1000) 三位数 + 固定后缀`，且派生源码（含后缀 Key() 与年份）可通过任意文件下载（`filename` 目录穿越读 `config/key.go`）泄露时，攻击者可离线用同样的 math/rand 代码复算出 HS256 密钥；即使不泄露种子，输出空间也只有 1000，直接枚举即可伪造 `username=admin` 的 JWT 接管后台。

## 原理

- **可预测派生**：Go 的 `math/rand` 在显式 `rand.Seed` 后是确定性的；示例实现为 `rand.Seed(Year()); randomNumber := rand.Intn(1000); key := fmt.Sprintf("%03d%s", randomNumber, Key())`。种子固定为 2025，第一次 `Intn(1000)` 恒得 122，密钥即 `122r00t32l`。
- **源码泄露补全材料**：下载接口 `GET /download?filename=./config/key.go` 存在目录穿越，可读出 `Key()="r00t32l"`、`Year()=2025`，让攻击者能精确复现派生；即便拿不到源码，三位随机数的密钥空间只有 1000，可全量枚举后逐个尝试。
- **JWT 对称签名**：服务端 HS256 验签，密钥即上述派生值；拿到密钥后可对任意 payload（`username: admin` 等身份字段）重签。服务端若只验签并直接信任 token 中的用户名，即完成越权。
- **为什么容易踩坑**：开发者常把 math/rand 当作"足够随机"用于生成密钥材料，但它是可复现 PRNG；用固定常量/年份/时间做种子时输出完全可预测，短输出空间更是可枚举。
- **版本差异**：Go 1.20+ 未调用 `rand.Seed` 时全局 rand 会自动随机化；但代码若显式 Seed（如本文的年份），仍保持确定性。

## 触发条件

- 存在任意文件读取/下载（如 `filename` 参数目录穿越）可拿到密钥派生源码或配置；
- JWT 密钥由 math/rand 的确定性输出参与构造，且种子可猜、或输出空间小（三位数等）；
- 服务端 HS256 验签且信任 token 中的身份字段（用户名/角色）而不回查用户状态与权限；
- 攻击者知道管理端接口路径（可为 /admin 等常见路径）。

## 利用步骤

1. 通过下载接口读取 `./config/key.go`，获取 `Key()` 后缀与 `Year()` 种子。
2. 本地复现派生代码（或直接枚举 `%03d` 前缀拼接后缀）得到候选密钥。
3. 用 jwt.io 或脚本以该密钥对 `{"username":"admin", ...}` 重签 HS256 token。
4. 携带伪造 token 访问管理接口，获得管理功能（本文为 Admin Code Executor 代码执行页面）。

## PoC

```go
package main

import (
    "fmt"
    "math/rand"
)

func Key() string  { return "r00t32l" }
func Year() int64  { return 2025 }

func main() {
    rand.Seed(Year())
    fmt.Printf("%03d%s\n", rand.Intn(1000), Key()) // 122r00t32l
}
```

```text
JWT：HS256，secret=122r00t32l
payload：{"username":"admin","iss":"x","sub":"user token","exp":<未来>,"iat":<现在>}
```

## 变体与关联

- 关联：[[crypto-prng-observable-pid-uptime-derived-admin-secret-token-forgery]]（泄露可观察状态后复现确定性派生密钥并伪造管理 token）、[[web-generic-jwt-weak-hmac-key-bruteforce]]（HS256 弱密钥字典爆破）。
- 变体：种子换成 `time.Now().UnixNano()`、进程启动时间、年份等可推测值；密钥为 `10^n` 位可枚举空间；派生函数泄露但种子未知；拿到密钥后缀即可把空间从 62^n 缩到常量。
- 前置文件读取可复用同类下载穿越手法（如 [[web-generic-file-inclusion-luckyframeweb-download-filename-traversal]]）。
- 修复后失效条件：密钥改用 crypto/rand 生成并注入环境变量。

## 检测与防御

- 密钥必须用 `crypto/rand` 生成足够长度（≥256bit）并从密钥管理/环境变量注入，禁止 math/rand 参与任何安全材料；
- JWT 校验不能只验签并信任 username 字段，应回查用户存在、状态与权限，必要时绑定会话；
- 下载/文件读取参数白名单化，拒绝 `..`、绝对路径与目录穿越；
- 审计代码搜索 `rand.Seed`、`math/rand` 与密钥/令牌生成点的组合；监控 JWT 签发异常的 admin 身份。
