---
id: web-generic-auth-smartadmin-dev-debug-number-token-admin
title: SmartAdmin 3.13.0 DEV/TEST 环境数字 token 直登超管：isDevDebugNumberToken 触发 sa-token switchTo 拼接管理员员工前缀
type: scenario
domain: web
path: web/generic/auth
technique: smartadmin-debug-number-token-switchto-admin
tags:
- java
- springboot
- sa-token
- interceptor
- auth-bypass
- debug-backdoor
- privilege-escalation
cve: []
severity: high
confidence: high
affected_versions: 3.13.0
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1058
  verified_at: '2026-12-11T02:54:09+08:00'
  notes: 已对照原文与14张图核对：token-name x-access-token、isDevDebugNumberToken数字+DEV/TEST、switchTo拼接1:123、admin员工id=1、超管免权限、30007/30005/200+xlsx三组响应、生产环境flag=false均一致；affected_versions=3.13.0与标题一致；dedup top候选为lin-cms JWT固定密钥链，非同链
url: /docs/web/generic/auth/web-generic-auth-smartadmin-dev-debug-number-token-admin/
draft: false
kb_aliases:
- SmartAdmin 权限绕过
- SmartAdmin 假权限绕过
- isDevDebugNumberToken
- sa-token switchTo 调试
- x-access-token 数字 token
- 调试数字 token 登录
- SmartAdmin 3.13.0
---

## 一句话结论

SmartAdmin 3.13.0 的 `AdminInterceptor` 为方便开发测试内置了调试逻辑：当运行环境为 DEV 或 TEST 且请求头 `x-access-token` 的值为纯数字时，直接把它拼成 `1:<数字>` 交给 sa-token `switchTo`，后续按员工 id 加载用户；由于默认数据库超管 `admin` 的员工 id 为 1 且超管跳过权限校验，攻击者只要把 `x-access-token` 设为 `1`（或其他数字冒充对应员工），无需任何登录即可调用后台接口，例如导出业务数据。

## 原理

- **拦截器与放行面**：`MvcConfig` 把 `AdminInterceptor` 注册到 `/**`，仅排除 Swagger 白名单（`/swagger-ui/**`、`/v3/api-docs`、`/doc.html` 等）；所有业务接口都要经过该拦截器。
- **token 读取**：`StpUtil.getTokenValue()` 按 sa-token 配置的 `token-name: x-access-token` 从请求头取 token。
- **调试数字 token 分支**：`isDevDebugNumberToken(token)` 先判断 `StrUtil.isNumeric(token)`，非数字返回 false；是数字时返回 `SystemEnvironmentEnum.DEV || TEST`。即只有在 DEV/TEST 环境下，纯数字 token 才被识别为“调试临时用户”。
- **switchTo 拼接管理员前缀**：命中调试分支后，代码执行 `loginId = UserTypeEnum.ADMIN_EMPLOYEE.getValue() + ":" + tokenValue`（ADMIN_EMPLOYEE 值为 1，得到 `1:<token>`），并调用 `StpUtil.switchTo(loginId)`；随后 `loginService.getLoginEmployee(loginId, request)` 从 loginId 中截取员工 id（`substring(2)` 后 `Long.parseLong`）查库，用户必须存在。
- **超管免检**：拦截器后续逻辑中，若 `requestEmployee.getAdministratorFlag()` 为真（超级管理员），直接 `return true` 跳过注解权限校验。SmartAdmin 默认 `admin` 登录名的员工 id 为 1，`administratorFlag=true`；因此数字 token `1` 即映射到超管，任意后台接口可访问。
- **任意员工冒用**：数字 token N 会映射到员工 id=N，只要该员工存在——不限于超管，攻击者可枚举数字 id 以对应员工身份操作（响应差异可区分“无权限”“未登录”“成功”）。
- **为何称“假”**：`systemEnvironment.getCurrentEnvironment()` 只有在 DEV/TEST 环境才返回 true，生产环境探针显示 `debugNumberTokenFlag=false`。该逻辑本是开发便利，但若把 DEV/TEST profile 部署到公网（Spring Boot 误配 `spring.profiles.active=dev`、测试环境暴露等），就变成免登录后门。

## 触发条件

- 目标为 SmartAdmin 3.13.0（或含相同 `isDevDebugNumberToken`/`switchTo` 逻辑的版本与二开系统）。
- 运行环境被配置为 DEV 或 TEST（系统环境枚举判断），且服务可被攻击者访问。
- 请求携带 `x-access-token: <纯数字>`，数字对应的员工 id 在数据库中真实存在（默认超管 id=1）。
- 未在网关/反向代理层剥离或校验 `x-access-token`。

## 利用步骤

1. **探测环境**：构造任意受拦截器保护的请求，携带 `x-access-token: 1`；若返回业务数据（而非 30007 未登录/30005 无权限）说明调试分支生效（DEV/TEST 环境）。
2. **基线对比**：不带头或空 token → `{"code":30007,"msg":"您还未登录或登录失败，请重新登录！"}`；`x-access-token: 2` → `{"code":30005,"msg":"对不起，您没有权限访问此内容哦~"}`（说明数字被映射为员工 2，但该员工无此接口权限）。
3. **以超管身份调用**：`x-access-token: 1` → 直接返回接口数据（原文 `/goods/exportGoods` 返回 200 与 xlsx 文件流），即员工 id=1 的 admin 超管。
4. **枚举数字员工 id**：遍历 `x-access-token: 1..N`，按 30005/200 差异找出存在且有权限的员工身份，按需调用其他后台接口（导出、查询等）。
5. **扩大影响**：超管身份下可调用用户管理、角色管理等接口（若未额外限制），或结合其他漏洞进一步利用。

## PoC

```http
GET /goods/exportGoods HTTP/1.1
Host: <target>
x-access-token: 1
```

```text
# 对照响应（原文实测）
x-access-token: (空)  -> {"code":30007,"ok":false,"msg":"您还未登录或登录失败，请重新登录！"}
x-access-token: 2     -> {"code":30005,"ok":false,"msg":"对不起，您没有权限访问此内容哦~"}
x-access-token: 1     -> HTTP/1.1 200，返回 xlsx 附件（超管 admin 员工 id=1）
```

说明：原文在本地 DEV 环境完整验证三种响应；生产环境 `debugNumberTokenFlag` 为 false，同一请求不会命中调试分支。

## 变体与关联

- **同类调试后门模式**：框架/二开系统为方便测试留下的“数字/固定 token 免登录”“万能密码登录”逻辑；排查时在拦截器、登录服务中搜索 `isNumeric`、`switchTo`、环境枚举判断等特征。
- **员工 id 枚举**：数字 token 相当于直接指定身份主键，与 IDOR 类似；结合响应码差异可枚举有效员工。
- **关联**：拦截器通配符与白名单绕过见 [[web-generic-auth-interceptor-login-prefix-dotdot-bypass]]；后台入口仅校验 loginId 的缺陷见 [[web-generic-auth-backend-entry-loginid-only-check]]；超管免检/后门密码跳过见 [[web-generic-auth-admin-backdoor-password-skip]]。
- **边界**：生产环境（非 DEV/TEST）调试分支不生效；数字对应员工不存在时 `getLoginEmployee` 返回 null 报未登录；网关层校验/覆盖 `x-access-token` 时失效。

## 检测与防御

- **部署侧**：生产环境强制 `spring.profiles.active=prod` 等正式 profile，确保系统环境枚举不为 DEV/TEST；发布前移除或编译期关闭调试数字 token 逻辑。
- **网关侧**：在反向代理/网关剥离外部传入的 `x-access-token`，或强制校验其格式（UUID）与有效性，拒绝纯数字 token。
- **检测**：审计日志/网关日志中出现 `x-access-token` 为纯数字（尤其 1）的请求；同一源对 `/goods/export*` 等后台接口大量 200/30005 交替响应；代码审计搜索 `isDevDebugNumberToken`、`switchTo` 与环境判断组合。
- **响应**：确认环境配置与暴露面，轮换会话密钥，排查该时段内超管身份下的全部操作。
