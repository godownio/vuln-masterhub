---
id: web-generic-auth-backend-entry-loginid-only-check
title: 后台管理入口 login_toManage.do 只校验 loginId：有效用户名配任意密码后手动访问即获管理员权限
type: scenario
domain: web
path: web/generic/auth
technique: backend-entry-loginid-only-verification
tags:
- web
- auth
- auth-bypass
- broken-access-control
- frontend-js
- login
- java
cve: []
severity: high
confidence: medium
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V954
  verified_at: '2026-11-18T05:49:08+08:00'
  notes: 已对照原文与10张图核对：图03确认登录包loginId/password为RSA密文；图04页面引用/js/custom/login.js；图05/07确认Unicode解码后两接口login_login.do/login_toManage.do及true/code Faild/LoginIDError/PasswordError分支；图06直接访问管理入口仅空白，图08 admin+错误密码→密码错误，图09不存在用户名→无效用户名，图10手工访问后进入admin后台（全部用户7188）与正文一致。修正：PoC原为明文loginId/password，与原文RSA加密及『非RSA直接False』矛盾，已改为RSA密文示意并在原理/步骤补充；login.min.js与截图login.js差异已注明。边界：原文未给服务端代码，『只校验loginId或登录失败仍写会话』为行为推断，卡内已明确标注，维持confidence=medium；后台文件上传getshell原文仅一句未展开，未收录。未验证点：目标已脱敏，未本地复现。无版本信息。
url: /docs/web/generic/auth/web-generic-auth-backend-entry-loginid-only-check/
draft: false
kb_aliases:
- login_toManage.do 未授权
- 只校验用户名进入后台
- JS 泄露后台入口
- 登录入口拆分绕过
- 任意密码进后台
---

## 一句话结论

登录页 JS 里暴露了两个接口：`/framework/login_login.do` 做用户名/密码/验证码校验，`/framework/login_toManage.do` 是登录成功后的后台管理入口；密码校验本身有效（错误口令返回“密码错误”），但 `login_toManage.do` 只校验 `loginId`（用户名）而不校验密码结果——用有效用户名 `admin` 配任意密码提交一次（即使提示密码错误），再手工访问该管理入口，即可直接获得 admin 的全部后台权限。

## 原理

- **前后端校验分离**：登录页 JS 先在前端检查 loginId、password、verifycode 非空和验证码格式，并对 `loginId`/`password` 做 RSA 加密后 `POST /framework/login_login.do`（参数为 `loginId`、`password`、`verifycode`、`abc`（随机数）；服务端对非 RSA 输入直接返回 False，图03 可见密文包）。返回 `true`/`code Faild`/`LoginIDError`/`PasswordError` 分别对应成功、验证码错、用户名不存在、密码错误。
- **登录成功后的跳转地址写在前端**：返回 `true` 时 JS 执行 `window.location = baseUrl_ + "/framework/login_toManage.do"`，该地址因此对所有能读 JS 的人可见。
- **管理入口鉴权不完整**：直接访问 `login_toManage.do` 会短暂加载后台框架后空白，说明入口本身可到达；结合“有效用户名 + 任意密码”的登录尝试后再访问，能加载完整后台并获得 admin 权限。结合文章观察，`login_toManage.do` 只校验了 `loginId`（用户名存在/会话中的用户名），没有把密码校验结果作为进入后台的必要条件——认证状态在“用户名存在”阶段就已建立或该入口未强制校验完整登录态。
- **用户名存在性也会泄露**：不存在的用户名返回“无效用户名”，存在的用户名配错密码返回“密码错误”，错误信息把账号枚举变得容易，为上述绕过提供有效 loginId。
- **发现路径**：登录相关 JS（原文称 `login.min.js`，图04 页面引用为 `/js/custom/login.js`）部分内容做 Unicode 转义，解码后即可看到变量定义、两个接口 URL 和响应分支；分别访问两个接口对比行为即可发现管理入口可单独访问。
- **边界**：文章未给出服务端代码，`login_toManage.do` 是“只校验用户名”还是“密码校验前已写入会话”属于行为推断；可复现的客观现象是任意密码 + 有效用户名后手工访问管理入口获得 admin 权限。

## 触发条件

- 登录流程拆成“校验接口 + 管理入口跳转”两个端点，且管理入口地址出现在前端 JS 中。
- 管理入口只依据用户名/会话中的 loginId 放行，未强制校验密码是否通过；或登录失败时仍提前写入可被管理入口接受的会话状态。
- 攻击者已知或能枚举出一个有效用户名（默认 admin、错误信息差异、公开信息）。
- 图形验证码可人工识别或复用会话通过。

## 利用步骤

1. 查看登录页源码，定位登录相关 JS（如 `login.min.js`），对 Unicode 转义内容做解码（浏览器 Console、在线 Unicode 解码均可）。
2. 从 JS 中提取变量与接口：`loginId`→用户名、`password`→密码、`verifycode`→验证码；登录校验接口 `/framework/login_login.do`，成功后跳转 `/framework/login_toManage.do`。
3. 分别访问两个接口：直接访问管理入口观察是否加载后台框架；用不存在的用户名与存在的用户名分别登录，确认“无效用户名/密码错误”的差异，得到有效 loginId。
4. 用有效用户名（如 admin）+ 任意密码在登录页提交（loginId/password 由前端 RSA 加密），即使返回“密码错误”也保持同一会话 Cookie。
5. 手工请求 `GET /framework/login_toManage.do`，若加载后台框架，即已获得该账号权限（示例中为 admin，可见用户管理等全部功能）。
6. 在后台继续测试功能点（文章提及文件上传未校验，可进一步 getshell；原文未展开，不作已证实结论）。

## PoC

```text
# 1) 登录接口：通过登录页正常提交有效用户名 + 任意密码（login.min.js 会先把
#    loginId/password 做 RSA 加密，图03 为密文包；明文直接提交会被服务端拒绝）
POST /framework/login_login.do HTTP/1.1
Content-Type: application/x-www-form-urlencoded

loginId=<RSA(admin)>&password=<RSA(whatever)>&verifycode=<有效验证码>&abc=<随机数>
# 响应示例：PasswordError（会话保持）

# 2) 手工访问 JS 中泄露的管理入口（携带同一会话 Cookie）
GET /framework/login_toManage.do HTTP/1.1
Cookie: JSESSIONID=<同上>
# 返回后台管理框架，获得 admin 用户全部权限
```

## 变体与关联

- 与“登录接口只校验手机号/用户名存在、不校验密码”（`web-generic-auth-login-phone-any-password`）的区别：本卡登录校验接口本身会拒绝错误密码，缺陷在独立的后台管理入口只认 loginId；两者最终效果相近，但 sink 与绕过步骤不同。
- 与“未登录直达后台页并从 JS 路由表枚举接口”（`web-generic-auth-js-unauth-backend-admin-reset-ato`）的区别：本卡需要先提交一个有效用户名以通过入口的 loginId 校验，而后者是后台外壳页完全未鉴权。
- 同类入口还包括 loginSuccess、main、index 等登录后跳转地址；凡是把后台入口写在前端 JS、且入口只做浅校验的系统都可按此思路测试。
- 后续文件上传 getshell 属于后台功能漏洞，需另行验证，未纳入本卡。

## 检测与防御

- 服务端在每一个后台入口统一做完整认证：只有密码/多因素校验通过后才创建具备后台权限的会话；管理入口必须校验角色与功能权限，不能只看用户名或某个参数。
- 登录失败时不要提前写入可用于后续请求的认证状态；会话在完整认证成功后再签发。
- 不要把后台入口、菜单、接口路径写进登录前可分发的 JS；前端隐藏只能减少暴露，不能替代服务端鉴权。
- 错误信息统一为“用户名或密码错误”，避免通过“无效用户名/密码错误”差异枚举账号；对登录与后台入口加限速、验证码和异常访问监控。
- 检测：监控“登录失败后立即访问管理入口”的会话序列、未完成登录流程直接请求 login_toManage/index 类路径、同一账号短时间内多密码尝试等行为。
