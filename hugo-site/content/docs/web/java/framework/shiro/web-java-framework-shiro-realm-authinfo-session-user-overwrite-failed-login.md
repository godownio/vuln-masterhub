---
id: web-java-framework-shiro-realm-authinfo-session-user-overwrite-failed-login
title: Shiro 自定义 Realm 在 doGetAuthenticationInfo 中提前把 User 写入 Session：已登录用户用错误密码再登他人账号，登录失败但 Session 身份被覆盖，可切换为受害者身份越权
type: scenario
domain: web
path: web/java/framework/shiro
technique: shiro-realm-authinfo-session-user-overwrite-failed-login-impersonation
tags:
- java
- shiro
- apache-shiro
- realm
- session
- authentication-bypass
- privilege-escalation
- logical-vulnerability
- identity-swap
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1314
  verified_at: '2026-12-15T23:42:55+08:00'
  notes: 已对照原文全文与11张图片核对：DelegatingSubject.login/DefaultSecurityManager.login/AuthenticatingRealm.getAuthenticationInfo 调试截图、fakerDB user1/admin/admin 与 user2/guest/test、/dologin 失败后 /hello 由404变200 的演示均与卡片一致；原理/触发条件/PoC/修复建议准确。dedup 其余候选仅 related，非重复；无CTF名，domain与path一致，无sources，无affected_versions/CVE。未验证点：原文未给Shiro/Spring Boot版本号；本方未在本机复现。
url: /docs/web/java/framework/shiro/web-java-framework-shiro-realm-authinfo-session-user-overwrite-failed-login/
draft: false
kb_aliases:
- Shiro 任意用户登录
- doGetAuthenticationInfo 写入 session
- Shiro 登录失败会话身份覆盖
- USER_SESSION 越权
- isAuthenticated 与 session 用户不一致
- Shiro 重复登录身份切换
---

## 一句话结论

Shiro 应用中，若自定义 Realm 的 `doGetAuthenticationInfo` 在凭据校验之前就把查到的 User 对象写进 Session（如 `USER_SESSION`），而后续 API 鉴权或 `doGetAuthorizationInfo` 从该 Session 属性取当前用户，则凭据校验失败也不会回滚这次写入：已登录（`isAuthenticated()==true`）的低权用户带着自己的 Session 再调登录接口，用受害者用户名 + 任意错误密码触发 `subject.login()` 虽然返回“失败”，Session 里的用户已被换成受害者且 `authenticated` 保持 true，之后即可按受害者身份与角色通过校验（示例中 guest 用户变成 admin，通过 `@RequiresRoles("admin")` 访问 `/hello`）。正确做法是不要往 Session 手写用户，改用 `SecurityUtils.getSubject().getPrincipal()`。

## 原理

- **Shiro 登录流程**：`Subject.login(token)` 走 `DelegatingSubject.login` → `securityManager.login(this, token)`（`DefaultSecurityManager.login`）：`try { info = authenticate(token); } catch (AuthenticationException ae) { onFailedLogin(token, ae, subject); throw ae; } ...`，只有成功才继续 `createSubject(...)`、`onSuccessfulLogin(...)` 并返回新 Subject；而 `DelegatingSubject.login` 里给 `this.principals = principals; this.authenticated = true;` 赋值的语句位于 `securityManager.login(...)` 之后，抛异常时不会执行。
- **写入发生在凭据校验之前**：`authenticate(token)` 进入 `AuthenticatingRealm.getAuthenticationInfo(token)`：先 `getCachedAuthenticationInfo`，未命中则调用自定义 Realm 的 `doGetAuthenticationInfo(token)`——问题代码在这里按用户名（示例为学生 ID `studentId`）查出 User、构造 `SimpleAuthenticationInfo(user, user.getPassword(), getName())`，同时执行 `SecurityUtils.getSubject().getSession().setAttribute("USER_SESSION", user)`（Web 下即 HttpSession）——随后才调用 `assertCredentialsMatch(token, info)` 比对密码；不匹配就抛 `AuthenticationException`，异常沿栈抛回 `subject.login()`。
- **失败不回滚 Session 属性**：`onFailedLogin` 之后异常继续向上抛，`DefaultSecurityManager.login` 不会走到 `createSubject`/`onSuccessfulLogin`，也没有任何逻辑撤销 `doGetAuthenticationInfo` 里对 Session 的写入。因此“登录失败”的请求仍然把 Session 中的 `USER_SESSION` 改成了本次提交的用户名对应的 User。
- **身份状态与身份数据分离**：若调用方当前已认证（先用自己的账号成功登录过，`authenticated=true`；重复登录抛异常只会把异常抛给调用方，不会把已认证的 Subject 置回 false），API 处的检查写成 `if (!SecurityUtils.getSubject().isAuthenticated()) return 401; User user = getUserFromShiroSession();`（从 Session 取 `USER_SESSION`），则认证检查通过但用户身份已是受害者——即“任意用户登录 / 绕过 API 身份验证”。
- **授权侧同样受影响**：参考的 SpringBoot 教程代码中 `doGetAuthorizationInfo` 从 Session 的 `USER_SESSION` 取 `user.getRoleName()` 构造角色与权限；失败登录后 Session 用户变成受害者，角色随之变为受害者角色，`@RequiresRoles("admin")` 等注解校验通过。
- **为什么成立**：Shiro 的 `authenticated` 布尔状态只在成功登录路径更新，登录失败仅抛异常、不清理业务写入的 Session 属性；而自定义 Realm 把“设置当前身份”的副作用放在凭据验证之前，形成“认证状态 vs 身份数据”不一致，任一已认证会话都可被一次失败登录改写成任意已知用户名的身份。

## 触发条件

- Shiro 应用在自定义 Realm 的 `doGetAuthenticationInfo` 中、凭据校验之前把用户对象写入 Session（如 `session.setAttribute("USER_SESSION", user)`），且后续 API 鉴权或 `doGetAuthorizationInfo` 以 Session 中的用户属性判断当前用户/角色。
- 攻击者持有一个可正常登录的低权账号（能先获得已认证 Session），登录接口在已登录状态下仍可同一 Session 调用、且未被阻止。
- 受害者用户名（principal，示例为学号）可枚举或已知，无需知道受害者密码。
- 登录失败异常不会触发应用自行清理 Session 属性（Shiro 默认行为）。

## 利用步骤

1. 用自己的账号（示例 `user2/guest`）调登录接口成功登录，取得已认证 Session（JSESSIONID）。
2. 访问受保护接口确认当前权限（示例 `GET /hello` 因无 admin 角色被拒，返回 404）。
3. 保持同一 Session（同一 cookie），向登录接口提交受害者用户名 + 任意错误密码（示例 `username=user1&password=test`），`subject.login()` 因密码不匹配抛异常，接口返回“失败”。
4. 虽然登录返回失败，Session 中的 `USER_SESSION` 已被 `doGetAuthenticationInfo` 改写为受害者 User，`isAuthenticated()` 仍为 true；再用同一 Session 访问受保护接口——身份/角色按受害者（示例 admin）校验，`GET /hello` 返回 200 `hello`（`@RequiresRoles("admin")` 通过），实现对任意用户的身份冒用/越权。

## PoC

漏洞代码模式（自定义 Realm，写入在凭据校验前）：

```java
@Override
protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) {
    if (token.getPrincipal() == null) throw new UnknownAccountException();
    Integer studentId = Integer.valueOf((String) token.getPrincipal());
    User user = Optional.ofNullable(userMapper.selectByStudentId(studentId))
            .orElseThrow(UnknownAccountException::new);
    SimpleAuthenticationInfo info = new SimpleAuthenticationInfo(user, user.getPassword(), getName());
    Session session = SecurityUtils.getSubject().getSession();
    session.setAttribute("USER_SESSION", user); // 失败登录时这条也已经生效
    return info;
}
```

```java
// API 身份校验：认证状态看 Subject，身份却从 session 取
if (!SecurityUtils.getSubject().isAuthenticated()) return resultJson.error(401, "未授权");
User user = (User) SecurityUtils.getSubject().getSession().getAttribute("USER_SESSION");
```

复现请求序列（原文 demo，user1=admin/admin、user2=guest/test）：

```text
POST /dologin  username=user2&password=test   -> 成功（取得已认证 Session）
GET  /hello     (同 Session)                  -> 404（无 admin 角色）
POST /dologin  username=user1&password=test   -> 失败（密码错；但 Session 的 USER_SESSION 已变为 user1）
GET  /hello     (同 Session)                  -> 200 hello（@RequiresRoles("admin") 通过）
```

正确用法对照：`User user = (User) SecurityUtils.getSubject().getPrincipal();`（Subject 的 principal 只在登录成功后更新）。

## 变体与关联

- **变体（任意用户登录 / API 鉴权绕过）**：问题代码原型的 API 校验为 `isAuthenticated()` + 从 Session 取用户，任一已认证（或持续持有已认证 Subject 的）会话均可通过一次失败登录切换为任意已知用户名（原文开发者同学发现“任意用户登录，绕过 Api 的身份验证”）。
- **变体（角色/权限提升）**：参考教程的 `doGetAuthorizationInfo` 以 Session 中 `USER_SESSION` 的角色构造角色与权限，失败登录后 `@RequiresRoles`/`@RequiresPermissions` 即按受害者角色放行（原文 demo）。
- **关联**：[[web-java-framework-shiro-ldap-empty-credentials-bypass]]（Shiro 认证绕过，另一机制：空凭据 LDAP 绑定）；[[web-java-framework-shiro-spring-path-auth-bypass]]（Shiro 过滤器路径绕过，属访问控制层绕过而非身份覆盖）。同属 web/generic/auth 层“会话身份与认证状态不一致”类逻辑漏洞，本卡为自定义 Realm 写入 Session 的具体成因。
- **边界**：未认证攻击者直接以受害者用户名 + 错密码调 login，`isAuthenticated()` 仍为 false，若 API 严格校验 `isAuthenticated()` 则不通过——本链需要先有已认证会话；若应用在登录失败时清空/重建 Session、或登录接口先 logout 再登录、或 API 从 Subject.getPrincipal() 取身份，则失效。

## 检测与防御

- **修复（正确使用 Shiro）**：不要在 `doGetAuthenticationInfo`（以及 `doGetAuthorizationInfo`）里把用户写进 Session；获取当前用户统一用 `SecurityUtils.getSubject().getPrincipal()`；确需缓存用户信息时，在 `subject.login(token)` 成功返回之后再写 Session，并在 `onFailedLogin`/异常分支清理；API 鉴权和角色判断以 Subject 的 principal 为准；禁止已认证会话直接重复登录（先登出或新建 Subject，失败不更新任何身份状态）。
- **代码审计检测**：搜索 `doGetAuthenticationInfo`/`doGetAuthorizationInfo` 内的 `getSession().setAttribute` 或把业务用户对象放入 Session 的写法；搜索业务鉴权从 Session 读取当前用户（如 `getUserFromShiroSession`、`USER_SESSION`）；核对写入点是否位于凭据比对（`assertCredentialsMatch`）之前。
- **运行检测**：同一 Session 先成功登录、随后在登录接口返回失败后立刻成功访问受保护接口；登录日志短时间同一会话切换不同 username；认证失败响应之后紧跟 200 的敏感 API 请求。
