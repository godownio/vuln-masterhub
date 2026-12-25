---
id: web-generic-auth-erp-login-uninit-pwd-file-session-result-code-trust
title: ERP 登录逻辑缺陷：pwd.txt 不存在时不校验口令直接写入 session（code=3），前端按 JSON result 码放行后台，改包 result 即可进入管理界面
type: scenario
domain: web
path: web/generic/auth
technique: erp-login-uninit-password-session-json-result-trust
tags:
- web
- php
- login-bypass
- logic-flaw
- session
- response-tampering
- auth
- code-audit
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1038
  verified_at: '2026-12-10T10:37:12+08:00'
  notes: 已对照原文与全部6图核对；LoginController.php的confirm_password/登录分支、pwd.txt缺失时code=3且无条件set(username)、code==1||3后执行业务、返回JSON result，与图02/03/05源码一致；图04为拦截响应{"result":1}改包、图06进入/erpinterface/listviewnew显示Admin；confirm_password=yes覆盖pwd.txt已作为潜在变体写入卡内；原文仅证明进入后台界面，confidence medium 适当
url: /docs/web/generic/auth/web-generic-auth-erp-login-uninit-pwd-file-session-result-code-trust/
draft: false
kb_aliases:
- checklogin 改包进后台
- 登录响应 result 篡改
- code=3 未初始化密码
- pwd.txt 缺失绕过登录
- 前端信任登录返回值
- lianjieerp 登录绕过
---

## 一句话结论

某 PHP ERP（lianjieerp）的 `/users/checklogin` 登录接口把登录结果以 JSON `{"result":code}` 返回，前端据 `result` 是否为 1/3 决定是否进入后台；而服务端在 `pwd.txt`（重置后的密码文件）不存在时，不校验任何口令就直接把攻击者提交的 `login_user_name` 写入 session 并返回 `code=3`——攻击者既可用任意用户名/口令在该"未初始化密码"状态下拿到服务端会话，又可用 Burp 拦截响应把 `result` 改成 1 或 3，让前端放行进入管理后台（原文以 `/users/checklogin?ajax=yes` 的 POST + 改包 `result` 复现进入接口管理页）。

## 原理

- **服务端登录流程**：`LoginController::checkLogin()` 定义 `code=-1`；若 POST 带 `confirm_password=yes` 走"修改/重置密码"分支（把 `MD5(login_pwd.'ldcrm')` 写入 `source/pwd.txt`）；否则走登录分支：
  - session 中已有 `username` → `code=1`（视为已登录）；
  - `pwd.txt` 存在 → 比较 `md5_pwd == MD5(login_password.'ldcrm')`，匹配才 `code=1` 并写入 session；
  - **`pwd.txt` 不存在（从未重置过密码）→ `code=3`，并且无条件执行 `$global_session->set('username',$user_name)`**——`$user_name` 来自请求参数 `login_user_name`，完全由攻击者控制，此分支不校验任何口令。
- **前端信任返回码**：登录页/前端脚本仅根据响应 JSON 的 `result` 值判断"能否进入后台"（`if ($code == 1 || $code == 3)` 的后续逻辑与前端放行），服务端并未在响应中签发独立的、与登录态绑定的令牌；`result` 是攻击者可拦截修改的普通字段。
- **两个可叠加的根因**：
  1. 服务端在"密码文件缺失"状态下把任意用户名写入 session（逻辑分支缺少口令校验/初始化状态约束）——这是真正的服务端认证缺陷，攻击者无需知道密码即可获得带 `username` 的会话；
  2. 前端把 `result` 码当作授权依据——即使服务端返回失败（如 `-1`），把响应改成 `1/3` 也能让 UI 进入后台；若后端业务接口信任同一 session，则形成完整的后台访问。
- **为什么"通杀"**：新装/未初始化部署默认没有 `pwd.txt`，任何实例在首次重置密码前都命中 `code=3` 分支；攻击者只需一次 POST + 改包即可进入。已成型的部署若 `pwd.txt` 存在，则需口令正确才建立 session，改包只能绕过前端门禁（业务接口若校验 session 则受限）。
- **代码层还需注意**：`confirm_password=yes` 的密码重置分支在非多租户模式下直接以请求参数覆盖 `pwd.txt`（未校验旧口令/是否已初始化），若接口无其它前置鉴权，理论上可先重置密码再登录；该路径原文未展开，属代码审计发现的潜在变体。

## 触发条件

- 目标为使用该框架/控制器的 PHP ERP，`/users/checklogin` 可匿名 POST。
- 目标处于"未重置过密码"状态（`source/pwd.txt` 不存在），或攻击者已知/能重置密码。
- 前端进入后台的判定依赖响应 JSON 的 `result` 字段，攻击者可在浏览器与服务器之间拦截响应（Burp 开启 Response interception）。
- 后台业务接口是否复用该 session、是否另有服务端鉴权，决定最终危害（原文证据为进入管理界面；业务操作能力需另行验证）。

## 利用步骤

1. 访问登录页，提交登录请求 `POST /users/checklogin?ajax=yes`，参数 `login_user_name=<任意，如 admin>&login_password=<任意>&exch_module=&exchaccount_billid=&exchaccountid=`（保持 `confirm_password` 为空以走登录分支）。
2. 在 Burp 中拦截响应，观察 JSON `{"result":<code>,"msg":""}`：`pwd.txt` 缺失时期望为 `3`（服务端已在 session 写入 `username`），其它失败情形为 `-1`。
3. 把 `result` 改为 `1` 或 `3` 后放行；前端据修改后的值放行，进入后台（原文进入 `/erpinterface/listviewnew` 接口管理页，页面显示 Admin）。
4. 用同一会话访问后台接口/页面，验证业务侧是否完全信任该 session；若需要更高权限，可尝试把 `login_user_name` 设为 `admin` 后重复上述流程。
5. 若目标已有 `pwd.txt` 且无法登录：评估 `confirm_password=yes` 分支能否在无鉴权下覆盖密码文件（需结合部署与前置中间件/路由验证，勿在未授权环境尝试）。

## PoC

```http
POST /users/checklogin?ajax=yes HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

exchaccount_billid=&exch_module=&exchaccountid=&login_user_name=admin&login_password=admin123
```

```text
# 服务端（pwd.txt 不存在时）：
#   code = 3
#   session['username'] = 'admin'     # 未校验口令
#   返回 {"result":3,"msg":""}

# Burp 拦截响应，改 result 后放行：
{"result":1,"msg":""}
# 前端据 result=1 进入后台页面
```

**注意**：原文仅在实验环境验证"进入后台界面"；该界面背后业务接口是否全部可用取决于服务端 session 校验，本卡 confidence 定为 medium。

## 变体与关联

- 与 [[web-generic-auth-aspnet-goodo-xml-response-tamper-login]] 对比：相同点为登录结果由响应中的可篡改标志（XML `Return` / JSON `result`）决定、Burp 改包即可让前端进入管理界面；差异点为本卡服务端还存在"pwd.txt 缺失分支无条件写 session"的认证逻辑缺陷（不只是前端信任），技术栈为 PHP 框架、参数与返回格式不同。
- 与 [[web-generic-auth-cookie-login-response-splice-username-cookie]] 等"登录响应/ Cookie 可控"卡同属客户端信任/会话初始化类逻辑缺陷。
- 变体：同类框架中把 `result` 换成 `success/isAdmin/token` 等字段、把 `code=1/3` 换成任意"通过"值；服务端未初始化分支常见于"首次安装向导"逻辑，类似 `install.lock`/`config` 缺失即跳过校验。
- 代码审计要点：认证分支中"异常/未初始化状态"设置的 session 与正常登录等价；前端 `if(result==...)` 不能作为授权边界。

## 检测与防御

- 服务端：所有认证分支必须校验口令后才写入 session；未初始化状态只允许进入"初始化/重置密码"受限流程，且该流程需一次性 token/本机访问限制；禁止用请求参数覆盖密码文件前不校验旧凭据。
- 前端：登录态以服务端 session/令牌为准，后端每个接口独立鉴权，不以前端 `result` 码作为授权依据。
- 检测：登录接口对任意口令返回成功/3 的异常比例；同一 IP 对 `/users/checklogin` 的响应被代理拦截重放的特征（响应长度/内容与前端行为不一致难以服务端发现，需结合前端日志）；审计 `pwd.txt` 缺失状态下的登录事件与后台访问来源。
- 加固：初始化向导完成后强制生成密码文件并禁用未初始化分支；为后台会话加签名/过期与权限校验；部署 WAF 对登录接口异常参数组合告警。
