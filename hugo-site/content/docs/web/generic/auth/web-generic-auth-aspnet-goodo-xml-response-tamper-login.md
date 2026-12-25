---
id: web-generic-auth-aspnet-goodo-xml-response-tamper-login
title: ASP.NET 数字校园登录响应 XML Goodo Return=False 改为 True：前端信任登录结果，任意账号进入管理平台多个 Face 入口
type: scenario
domain: web
path: web/generic/auth
technique: aspnet-goodo-xml-return-response-tamper
tags:
- web
- auth-bypass
- client-side-trust
- response-tampering
- aspnet
- xml
- login
- edu
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V889
  verified_at: '2026-11-17T05:00:48+08:00'
  notes: 已对照原文与全部28张图片核对：图05/13/20/25 为 <Goodo Return="False"/> 原始响应，图06/12/21/23/25 为改 True 后响应，图07/08/22/24/26 为改包后进入管理平台/智慧校园界面（图22 显示消息15条、通知23条、邮件300封），图28 为 /Face/6 404 收尾；请求体字段为 LogInID/Password（卡内 LoginID 属大小写笔误，不影响检索与利用）。原文已完整复现登录改包进入后台，但仅展示页面/界面加载，未演示敏感业务数据读取或操作，卡片 medium confidence 与边界说明恰当。同文 /Face/{n} 枚举与逐页改包亦有截图佐证。原文未明确应用版本（仅框架版本 X-AspNet-Version 2.0.50727），未设 affected_versions。dedup 与 JSON resultCode 篡改卡非同一条链，保留。
url: /docs/web/generic/auth/web-generic-auth-aspnet-goodo-xml-response-tamper-login/
draft: false
kb_aliases:
- Goodo Return 篡改
- ASP.NET 响应篡改登录
- 改返回包登录
- 数字校园管理平台
- Face Main0.aspx 入口枚举
- 客户端信任登录结果
---

## 一句话结论

某 ASP.NET（X-AspNet-Version: 2.0.50727）数字校园/门户系统的登录接口以 XML `<Goodo Return="False"/>` 返回登录结果，登录成败判定完全由前端页面解析该响应决定；攻击者用 Burp 拦截响应把 `False` 改为 `True` 放行，即可用任意用户名口令让前端进入登录态，访问 `/Face/{n}/Main0.aspx` 各管理平台入口，且每个 Face 入口都可用同样手法再次改包加载。

## 原理

- 登录请求是典型 ASP.NET WebForms POST：表单含 `__VIEWSTATE`/`__VIEWSTATEGENERATOR`/`__EVENTVALIDATION` 与 `LoginID`/`Password`（原文试过 admin/123456 与 1005/1005 等任意组合）。
- 服务端返回 `Content-Type: text/xml; charset=utf-8` 的响应体 `<Goodo Return="False"/>`：`Return="False"` 表示凭据校验失败，服务端并未建立有效登录会话。
- 但前端脚本把该 XML 的 `Return` 属性当作登录结果：篡改为 `True` 后，页面立刻出现“进入管理平台/注销”菜单，说明登录态判断发生在前端，服务端返回的可篡改标志是唯一依据。
- 管理平台由多个“Face”入口组成（`/Face/0/Main0.aspx` … `/Face/5/Main0.aspx`），每个入口在加载时会再检查一次用户数据，缺失时提示“用户数据丢失，请重新登录”；该检查同样以 XML 响应（`<Goodo Return="False"/>`）为据，逐个改包为 `True` 后各 Face 页面（消息/通知/邮件统计、接收公文、教学管理与教学应用等）即被加载。
- 根因：客户端信任 + 服务端未把认证状态作为唯一事实来源；登录结果不是服务端签发的会话/令牌，而是前端可改的布尔标志。

## 触发条件

- 目标为 ASP.NET WebForms/传统门户，登录结果通过 XML/JSON 响应中的布尔字段（如 `Return`）返回给前端。
- 前端仅凭该字段决定登录态与管理平台入口的展示，不校验服务端会话/签名令牌。
- 攻击者能拦截并修改响应（Burp 打开 Intercept responses，或中间代理）。
- 后台页面/接口若另有严格的服务端鉴权，则只能绕过页面门禁，危害降级为界面访问。

## 利用步骤

1. Burp 进入 Proxy → Options，勾选 Intercept responses（按 content type text 拦截响应）。
2. 登录页输入任意用户名/口令提交，逐个 Forward 请求。
3. 在最后一个响应中找到 `<Goodo Return="False"/>`，改为 `<Goodo Return="True"/>` 后 Forward。
4. 页面出现“进入管理平台”入口，点击进入 `/Face/0/Main0.aspx`；把 URL 中的 `0` 依次改为 `1`、`2`、`3`… 访问不同 Face 页面。
5. 对提示“用户数据丢失，请重新登录”的 Face 页面，重复拦截其 XML 响应并改 `False→True`，即可加载该 Face 的功能界面（原文加载出消息/通知/邮件统计、接收公文、我收到的文件、教学管理模块等）。
6. 继续尝试平台内功能时需注意：若具体业务接口仍校验服务端会话，则只验证页面是否加载，不能证明可读取/操作业务数据。

## PoC

```http
POST /<login-path> HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded
Cookie: _ga=...; UM_distinctid=...

__VIEWSTATE=<...>&__VIEWSTATEGENERATOR=<...>&__EVENTVALIDATION=<...>&LoginID=1005&Password=1005&imgbt.Submit.x=0&imgbt.Submit.y=0
```

```http
HTTP/1.1 200 OK
Content-Type: text/xml; charset=utf-8
X-AspNet-Version: 2.0.50727
X-Powered-By: ASP.NET

<?xml version="1.0" encoding="utf-8"?>
<Goodo Return="False" />
```

Burp 拦截后改为（仅改一个属性）：

```http
<?xml version="1.0" encoding="utf-8"?>
<Goodo Return="True" />
```

放行后前端进入登录态并显示“进入管理平台”，`/Face/{n}/Main0.aspx` 各入口同法逐个改包加载。

## 变体与关联

- 变体：JSON 前后端分离系统改 `resultCode`/`success`/`statusCode` 的同类响应篡改（见关联卡）。
- 变体：管理平台 URL 中 Face 序号作为入口索引，可批量枚举 `/Face/0..n/Main0.aspx`，观察哪些入口有功能点；每个入口的“用户数据丢失”检查都需要独立改包。
- 变体：若前端把登录态存于 localStorage/会话标记，也可直接写入标记绕过页面门禁（服务端接口仍需鉴权）。
- 关联：[[web-generic-auth-login-resultcode-response-tamper-bypass]]——同为客户端信任登录响应字段，彼为 JSON SPA 的 resultCode，本卡为 ASP.NET XML `Goodo Return`，响应格式与目标环境不同。
- 关联：[[web-generic-auth-password-reset-response-tampering-sms-bypass]]——响应篡改用于重置密码流程。
- 边界：服务端接口独立鉴权、登录态由服务端签发不可伪造令牌决定时仅绕过 UI；原文只展示了页面/界面数据加载，未演示敏感业务数据读取或操作。

## 检测与防御

- 防御：认证结果必须由服务端会话/签名令牌决定，前端不得仅凭响应字段进入登录态；所有业务接口做服务端鉴权与对象级授权，不能依赖前端门禁。
- 防御：登录响应中的布尔/业务码仅作提示用途；敏感页面与接口在服务端校验会话，未认证一律 401/403。
- 检测：登录失败（服务端记录 False）后前端却跳转后台、出现“进入管理平台”等不一致；同一会话/账号在无成功认证记录时访问 `/Face/*/Main0.aspx`；网关侧发现响应体被代理修改（内容长度/内容与后端日志不符）。
- 加固：安全测试覆盖“改响应包/改本地存储/直接访问后台路由”三类绕过；对管理平台入口统一走服务端认证。
