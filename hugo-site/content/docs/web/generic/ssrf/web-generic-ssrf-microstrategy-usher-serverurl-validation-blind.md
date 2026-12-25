---
id: web-generic-ssrf-microstrategy-usher-serverurl-validation-blind
title: MicroStrategy validateUsherConfigTask：serverURL 校验函数自己发 HTTPS 请求，未授权盲 SSRF 打内网，同 SDK 门户可读 AWS user-data
type: scenario
domain: web
path: web/generic/ssrf
technique: validation-function-server-url-blind-ssrf
tags:
- ssrf
- java
- microstrategy
- blind
- internal-network
- cloud-metadata
- bug-bounty
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1007
  verified_at: '2026-11-22T22:56:03+08:00'
  notes: 已对照原文与关键截图核对：img36 为 WebApp.jar 中 UsherConfigValidation.class 源码（new URL(paramString)、openConnection、仅允许 https、instanceof HttpURLConnection、getResponseCode()!=200 抛 Invalid Configuration），img37/38 为 taskProc?taskId=validateUsherConfigTask&serverURL=https://<collaborator> 请求与响应 <taskResponse statusCode="500" errorMsg="Invalid Configuration" taskErrorCode="2">、Collaborator 收到 HTTPS 回连 199.201.64.1，与卡片盲 SSRF 原理/PoC 完全一致；img40 为 trial.cloud.microstrategy.com 经 shortURL 读取 AWS /latest/user-data 的 cloud-init（CUSTOMER_ID/DOMAIN_NAME/AWS_STACK_NAME/AWS_REGION_NAME/MSTR_VERSION），与卡片云元数据变体一致。https-only 需 302 绕过的说法卡片已标为条件/变体而非原文已证步骤，表述合理。dedup 除自身外为不同任务卡（related），非同链。未执行任何 PoC
url: /docs/web/generic/ssrf/web-generic-ssrf-microstrategy-usher-serverurl-validation-blind/
draft: false
kb_aliases:
- MicroStrategy UsherConfigValidation
- validateUsherConfigTask
- validateServerURL SSRF
- serverURL 盲 SSRF
- Usher 配置校验 SSRF
- MicroStrategy 云元数据
- AWS user-data 泄露
---

## 一句话结论

MicroStrategy Web SDK 的 `validateUsherConfigTask` 任务把用户传入的 `serverURL` 交给 `UsherConfigValidation.validateServerURL()`，该方法为“校验地址是否可用”直接 `new URL(serverURL).openConnection()` 并读取响应码；攻击者用 Burp Collaborator 域名即可确认目标服务器发起了 HTTPS 请求，形成未授权盲 SSRF，可用于访问防火墙后的内网端点；同一 SDK 的门户实例上同类 SSRF 还能读取 AWS 元数据 `/latest/user-data`。

## 原理

- **校验逻辑即请求逻辑**：反编译 `WebApp.jar` 可见 `com.microstrategy.web.app.utils.usher.UsherConfigValidation#validateServerURL(String)`：`URL u = new URL(paramString)` → `URLConnection uc = u.openConnection()` → 要求协议为 `https` → 转 `HttpURLConnection` 后调用 `getResponseCode()`。只要响应码不是 200 就抛 `Invalid Configuration`。
- **参数完全可控**：任务通过 `/servlet/taskProc?taskId=validateUsherConfigTask&serverURL=<url>` 暴露，`serverURL` 未做内网/回环地址过滤，服务器会以一个真实的 HTTPS 请求去“验证”任意地址。
- **为什么是盲的**：任务只根据 `getResponseCode()` 返回通用错误 `<taskResponse statusCode="500" errorMsg="Invalid Configuration" taskErrorCode="2">`，不把上游响应体/头返回给调用方；因此需要带外通道（DNS/HTTP 回连）确认请求发出与目标可达。
- **为什么仍高危**：请求由目标服务器从内网/受信网络位置发起，可触达仅内网开放的 HTTPS 服务、内部管理接口与云元数据变体（经重定向或同类任务），这正是防火墙边界被绕过的价值；提交方因此获得高额赏金。
- **与开放重定向/短链组合**：若校验实现跟随 3xx（`HttpURLConnection` 默认跟随），可让第一跳为攻击者可控的 HTTPS 地址，再 302 到内网 HTTP 目标，绕过“必须 https”的限制。

## 触发条件

- 目标部署 MicroStrategy Web SDK，`/servlet/taskProc` 可达且 `taskId=validateUsherConfigTask` 不要求认证（或可用低权限会话）。
- 目标服务器可出站访问攻击者域名（HTTPS）与内网地址。
- 攻击者拥有带有效证书的带外监听（如 Burp Collaborator）用于确认请求；内网目标若为纯 HTTP，需要通过 3xx 跳转或同类任务绕过 https 校验。
- 云元数据场景要求实例为 AWS EC2 且 IMDS 可达（同类 SSRF 任务可经短链/重定向把请求引到 `169.254.169.254`）。

## 利用步骤

1. 枚举 `taskProc` 的 taskId，发现 `validateUsherConfigTask` 无需登录即可调用。
2. 用 Burp Collaborator 生成域名，构造 `serverURL=https://<collaborator>/` 请求；响应固定为 `Invalid Configuration`，但 Collaborator 收到来自目标出口 IP 的 HTTPS 请求即证明 SSRF。
3. 把 `serverURL` 换成内网 HTTPS 地址（内部域名、10/172.16/192.168 网段、`https://127.0.0.1:<port>/`），按响应时间、错误差异与带外信号判断服务存在性与类型。
4. 若存在可控 HTTPS 跳板，让其 302 到内网 HTTP 接口或云元数据地址，扩大可达面。
5. 同 SDK 门户实例上可尝试同类任务（如 shortURL）读取 AWS 元数据 `/latest/user-data`，获取 cloud-init 脚本中的主机名、客户/环境标识、区域与产品版本。

## PoC

```text
GET /servlet/taskProc?taskId=validateUsherConfigTask&taskEnv=xml&taskContentType=json&serverURL=https://<collaborator>/ HTTP/1.1
Host: target.example
```

响应：

```xml
<taskResponse statusCode="500" errorMsg="Invalid Configuration" taskErrorCode="2">
```

同时 Burp Collaborator 收到来自目标 IP 的 HTTPS 请求，即盲 SSRF 成立。

关键代码形态：

```java
URL u = new URL(paramString);                    // serverURL 用户可控
URLConnection uc = u.openConnection();
if (!"https".equalsIgnoreCase(u.getProtocol())) { /* 拒绝非 https */ }
HttpURLConnection http = (HttpURLConnection) uc;
int code = http.getResponseCode();               // 触发实际请求
if (code != 200) { /* Invalid Configuration */ }
```

云元数据变体（同 SDK 门户）：经短链/重定向访问 `http://169.254.169.254/latest/user-data`，响应为 cloud-init 脚本，泄露 `CUSTOMER_ID`、`DOMAIN_NAME`、`HOSTNAME`、`AWS_STACK_NAME`、`AWS_REGION_NAME`、`MSTR_VERSION` 等标识。

## 变体与关联

- **同 SDK 回显型 SSRF**：[[web-generic-ssrf-microstrategy-shorturl-tinyurl-allowlist-echo]]（shortURL 任务，白名单 + 302，带响应回显，可读内网响应与做钓鱼页）。
- **通用模式**：“URL 校验/连通性测试/回调验证”函数内部真实发起请求，常出现在后台配置、Webhook 测试、SSO/IdP 地址校验中；参见 [[web-generic-ssrf-configurable-push-url-blind]]。
- **云元数据**：SSRF 打 `169.254.169.254/latest/user-data` 或 `/latest/meta-data/iam/security-credentials/` 可读启动脚本与临时凭证，参见 [[cloud-metadata]]。
- **协议限制绕过**：https-only 校验可用攻击者 HTTPS 服务 302 到 http 目标绕过（HttpURLConnection 默认跟随重定向），与 [[web-generic-ssrf-redirect-chain-meta-refresh-error-body]] 的重定向思路一致。

## 检测与防御

- **修复**：配置校验不要由服务端直接请求用户提供的地址；如必须请求，先解析并固定 IP，拒绝回环、链路本地、RFC1918、云元数据网段，禁止跟随重定向，只允许白名单域名与 https。
- **加固**：`taskProc` 与预置任务统一鉴权；抓取/校验组件走独立出口代理并限制可达网段；AWS 侧启用 IMDSv2 并限制 hop limit。
- **检测**：`serverURL` 指向 Collaborator 等外部域名；校验任务后出现内网地址的连接尝试；响应码固定 500 但服务器日志有出站 HTTPS 请求；元数据端点访问日志中出现应用服务器来源。
