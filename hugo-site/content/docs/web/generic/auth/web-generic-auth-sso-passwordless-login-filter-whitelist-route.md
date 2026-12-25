---
id: web-generic-auth-sso-passwordless-login-filter-whitelist-route
title: SSO 免密登录接口藏在登录过滤器放行的 /css 静态路径下：按用户名查库后直接 login()，无密码登录任意已有用户
type: scenario
domain: web
path: web/generic/auth
technique: sso-username-only-login-whitelist-route
tags:
- web
- auth
- auth-bypass
- sso
- java
- spring-mvc
- filter-whitelist
- username-enumeration
- session
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-21'
updated: '2026-11-21'
verification:
  verified_by: verifier-V993
  verified_at: '2026-11-21T18:05:57+08:00'
  notes: 已对照原文与16张图核对：AnonymousLoginFilter allowDir 放行 /css 等前缀、SSOController GET /css 路由、Referer 校验、admin 硬编码排除、getUserByUserID 后调用 login() 免密登录、Burp 响应长度枚举 101321/800 均与原文一致。未验证点：原文未显式说明 urlIP/urlDomain 长度为0，卡内为据可不用管的合理推断；未实际复现登录。
url: /docs/web/generic/auth/web-generic-auth-sso-passwordless-login-filter-whitelist-route/
draft: false
kb_aliases:
- SSO 免密登录
- /css 路由绕过登录过滤器
- AnonymousLoginFilter allowDir
- userLoginController.login
- 按用户名直接登录
- Referer 校验绕过
- SSOController
---

## 一句话结论

Java Web 应用的登录过滤器（本例 `com.rsp.global.filter.AnonymousLoginFilter`）用 `allowDir` 白名单放行 `/css/`、`/js/`、`/images/`、`/scripts/` 等静态目录，而 `SSOController` 的一个业务路由恰好以 `/css/` 开头，匿名即可访问；该接口只读取客户端可控的 Referer 做来源校验，再把参数 `xxx` 当用户名查库，只要用户存在且未被锁定就直接调用 `userLoginController.login(request, dbUser, "1")` 建立会话——全程不校验任何密码，攻击者用任意已知用户名（仅硬编码排除了 `admin`）即可免密登录，并可用响应长度差异批量枚举有效账户。

## 原理

- **过滤器白名单与业务路由共用 URL 空间**：`web.xml` 把 `authFilter`（`AnonymousLoginFilter`）映射为全局登录检查，`init-param` 的 `allowDir` 列出可直接访问的目录/路径（原图配置含 `/css/`、`/js/`、`/images/`、`/scripts/`、`/login.jsp` 等）。开发把 SSO 控制器的一个路由写成 `@RequestMapping(method = {RequestMethod.GET}, value = {"/css/..."})`，于是它被当作静态目录内容放行，绕过了“未登录重定向 `/login.jsp`”的主逻辑。这类缺陷的根因是“静态资源按路径前缀放行”与动态接口的路由命名冲突，不是过滤器实现本身的漏洞。
- **Referer 校验形同虚设**：控制器先取 `request.getHeader("REFERER")`，再从系统配置 `SysDataCache.getParamValue("urlIP"/"urlDomain")` 取期望来源：
  ```java
  if ((this.urlIP.length() > 0 || this.urlDomain.length() > 0) &&
      referer.indexOf(this.urlIP) != 0 && referer.indexOf(this.urlDomain) != 0) { /* error.jsp */ }
  ```
  - Referer 为空直接拒绝，所以请求必须带该头；
  - 本例目标上 `urlIP`/`urlDomain` 未配置（长度为 0），整个条件为假，任意 Referer（如 `http://target/`）都能通过；
  - 即便配置了，Referer 是客户端完全可控的请求头，且判断是 `indexOf(...) != 0`（等价于 startsWith），知道配置值后即可构造；配置值还常可从页面 JS、报错或跳转地址推断。
- **只按用户名签发会话**：通过来源检查后，代码执行：
  ```java
  if ("admin".equals(xxx)) { /* error.jsp */ }
  User dbUser = this.userService.getUserByUserID(xxx);
  if (dbUser == null) { mav.setViewName("/error"); }
  else if (dbUser.getLocked().intValue() == 1) { mav.setViewName("/error"); }
  else {
      mav = this.userLoginController.login(request, dbUser, "1");
      String forwardURL = ...;
      return new ModelAndView("forward:" + forwardURL + "");
  }
  ```
  这里唯一的“认证”是“用户存在且未锁定”，密码、验证码、SSO ticket 均未参与；`"admin".equals(xxx)` 只硬编码挡住了 `admin` 这一个名字，换任何其他高权限账户（如 `system`、运维账号、其他管理员）即可通过。把“查到用户”当作“已认证”，是典型的认证与查询混淆。
- **用户名可枚举**：不存在的用户或锁定用户走 `/error` 视图，成功则 forward 到后台首页，两者的响应内容/长度差异明显。原文用 Burp Intruder 对 `xxx` 参数跑用户名，失败响应长度约 800 字节，成功响应急增至约 10 万字节，一眼即可筛出有效账户。
- **为什么能直接登录**：`userLoginController.login(request, dbUser, "1")` 是该系统正常的登录入口，登录控制器信任传入的 `dbUser`（第三个参数 `"1"` 为登录方式/类型标记），随后写入会话并返回 `forwardURL`；SSO 控制器在调用它之前没有做任何凭据验证，等于把登录控制器变成了“给定用户名即签发会话”的公开接口。
- **附带风险**：截图中用户查询的 SQL 写作 `t2.userid='' + userId + ''`（字符串拼接），若该参数进一步进入 SQL 还可能伴随注入；原文未利用该点，此处仅记录代码特征。

## 触发条件

- 目标 Java Web 应用使用 Filter/Interceptor 做统一登录检查，并以路径前缀/目录白名单（`/css/`、`/js/`、`/images/`、`/scripts/`、`/static/`、`/upload/` 等）放行静态资源。
- 存在以白名单前缀开头的动态业务路由（如 SSO 登录/回调/跳转接口），且该路由会建立会话或签发凭据。
- 登录逻辑按用户名（或其他单因素）查库后直接调用 login()，未校验密码/验证码/SSO ticket；仅以硬编码用户名做排除。
- 接口从外网可达；用户名可猜（默认账号、工号/学号/姓名拼音规则、错误信息差异或响应长度差异可枚举）。

## 利用步骤

1. 获取源码或从行为推断鉴权结构：读 `web.xml`/Filter 配置，记录 `allowDir` 放行了哪些路径前缀（静态目录、登录页、错误页等）。
2. 全局搜索这些前缀（如 `/css`、`/image`、`/script`），定位挂在其下的 Controller 与被 @RequestMapping 标注的路由；本例在 `SSOController` 下找到以 `/css` 开头的路由。
3. 分析该路由的登录逻辑：确认 Referer 校验条件、用户名参数名（本例 `xxx`）、查库函数与 `login()` 调用，判断是否要求密码或 ticket。
4. 携带任意非空 Referer 请求接口，参数填一个已知/猜测的用户名，观察是否不再跳转登录页、而是 forward/302 到后台。
5. 若返回后台页面，保存响应中的会话 Cookie，即已以该用户身份登录；用该 Cookie 访问后台功能验证权限。
6. 用户名枚举：对候选字典（默认账号、工号/学号、姓名拼音、系统中已泄露的用户名）批量请求，比较响应状态/长度/redirect 目标，筛出有效账户；优先尝试高权限账户名（注意 `admin` 被显式排除，需换其他管理员账户）。
7. 得到会话后结合后台功能继续利用（原文用该登录态配合源码审计出的未校验上传 getshell）。

## PoC

```http
GET /<context>/css/<sso-route>?xxx=1001 HTTP/1.1
Host: target
Referer: http://target/
```

```text
# 成功：响应 forward 到后台首页（原文为欢迎页），会话 Cookie 生效
# 失败（不存在/锁定/admin）：跳转 /error 或 /error.jsp，响应明显更短
# 注意：接口只接受 GET；必须带非空 Referer；本例 urlIP/urlDomain 未配置时任意值均可
```

配合 Burp Intruder 枚举用户名：

```text
POST/GET 目标路由，位置 xxx
Payloads: <用户名字典>
排序/过滤 Content-Length：约 800 为失败，约 10 万为成功（原文实测 101321 字节）
```

## 变体与关联

- **与 [[web-generic-auth-redirect-username-session-issuance]] 的差异**：该卡是重定向接口按 `username` 参数直接签发 Session；本卡是 SSO 控制器按用户名查库后调用正常登录控制器 `login()` 建立会话，且入口依赖登录过滤器的静态目录白名单，触发路径与服务端 sink 均不同。
- **与 [[web-generic-auth-backend-entry-loginid-only-check]] 的差异**：该卡是后台管理入口只校验 loginId、需先提交一次任意密码；本卡是匿名 SSO 接口主动按用户名签发会话，不需要任何登录尝试。
- **与过滤器白名单类卡片的关联**：[[web-java-component-dahua-publishing-userauthenticationfilter-path-whitelist-bypass]]、[[web-generic-auth-xiahuia-erp-logcostfilter-contains-path-bypass]] 等证明“静态后缀/路径前缀放行 + 动态路由”可组合出未授权访问；本卡把该思路用于认证接口本身，直接换取会话。
- **变体**：白名单前缀可能是 `/image/`、`/script/`、`/upload/`、`/static/`、`/api/public/` 等；路由大小写（如 `/CSS`）与容器/Filter 的大小写处理差异也可能触发同样效果。参数名可能是 `userid`、`account`、`loginName`、`user`；`login()` 的第三个参数可能代表登录类型（SSO/免密）。
- **边界**：若 `login()` 内部再次校验密码或 SSO ticket、或按用户状态/角色拒绝，则仅按用户名不成立；`admin` 被硬编码排除时需寻找其他高权限账户名；若系统只有 admin 一个管理员且普通账户权限极低，危害降级为任意普通用户登录（仍可用于信息收集与配合其他接口越权）。

## 检测与防御

- **修复**：登录/会话签发接口必须校验密码、验证码或一次性 SSO ticket，且 ticket 要与目标用户、应用、时效绑定；禁止“用户存在即 login()”。
- **修复**：鉴权白名单不能按 URL 前缀放行静态目录；应使用精确路径 + HTTP 方法 + 资源类型匹配，并禁止动态业务路由以静态目录前缀开头（如 `/css/`、`/js/`）。
- **加固**：不要把 Referer 当认证边界（客户端可任意伪造）；对登录接口做速率限制、验证码与异常用户名枚举告警；管理员账号与普通账号分离命名，避免硬编码排除 admin 后留下其他高权限入口；会话 Cookie 加 HttpOnly/Secure/SameSite。
- **检测**：未登录状态下访问 `/css|/js|/images|/scripts` 下的动态路由；同一 IP 对同一接口在短时间内更换大量用户名参数；请求带伪造/固定 Referer 且缺少正常前端头部；响应长度分布呈现“失败一小片、成功一个尖峰”的枚举特征；SSO 接口在无前置认证流程的情况下直接产生会话。
