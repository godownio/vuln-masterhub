---
id: web-generic-auth-dotnet-openapi-prefix-admin-identity-filter-missing
title: .NET MVC 身份解析只认 OpenApi 路由前缀与参数名存在、Security Filter 又只挂在 OpenApi 基类：/api/OpenApi/其他控制器/方法 免 token 取得管理员身份
type: scenario
domain: web
path: web/generic/auth
technique: dotnet-openapi-prefix-admin-identity-missing-controller-filter
tags:
- web
- auth
- dotnet
- aspnet-mvc
- api
- access-control
- route-bypass
- token
cve: []
severity: critical
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1128
  verified_at: '2026-12-13T07:12:36+08:00'
  notes: 已对照原文与11图核对：curloginUser按OpenApi前缀+四参数名存在即返回管理员、ApiSecurity仅挂OpenApiBaseApiController、CrmBaseController仅GET校验；修正特性名为MakeWebApiHelpInfo
url: /docs/web/generic/auth/web-generic-auth-dotnet-openapi-prefix-admin-identity-filter-missing/
draft: false
kb_aliases:
- GraspCRM OpenApi 未授权
- curloginUser 硬编码管理员
- ApiSecurityAttribute 漏挂
- /api/OpenApi 路由前缀绕过
- accesstoken 参数存在即通过
- MVC ApiController 鉴权错位
---

## 一句话结论

当 .NET MVC 应用把“当前用户是谁”的判定放在全局身份属性里——只要请求路径以 `OpenApi` 开头且查询串同时出现 `accesstoken/timestamp/nonce/signature` 四个参数名（完全不校验值）就返回 `TypeID=000000000、Name=管理员` 的 LoginUserInfo——而真正校验 token 的 `ApiSecurityAttribute` 只挂在 `OpenApiBaseApiController` 一个基类上时，访问 `/api/OpenApi/<未挂 Filter 的其他 ApiController>/<Action>` 会同时满足“前缀给管理员身份”和“目标控制器不执行 token 校验”，从而未授权调用任意 API。

## 原理

- **两条独立的访问控制逻辑**：系统有两套 API 基类。OpenApi 体系用 `[MakeWebApiHelpInfo(PrefixPath = "api/OpenApi")]` 统一路由前缀，`OpenApiBaseApiController` 上额外挂了 `[ApiSecurity]` 过滤器；其他业务 ApiController 同样继承 `ApiController`，但没有这个过滤器。
- **身份解析看前缀不看来源**：`GraspCRMLoginUser.curloginUser` 的 getter 在 `IsWebApiCall` 成立、且请求文本以 `OpenApi` 开头时，把 QueryString 的所有键收进字典，只要字典包含 `WebApiConst.AccessToken/TimeStamp/Nonce/Signature` 四个键，就直接构造 `new LoginUserInfo { TypeID = "000000000", Name = "管理员" }` 返回；四个值的内容完全没参与判断，缺失时才抛“OpenApi调用没有指定调用者身份信息”。
- **Filter 只保护自己的基类**：`ApiSecurityAttribute.OnActionExecuting` 会跳过 `GetToken` action，随后检查四个参数非空、`WebApiTokenCacheManager.Exists(accesstoken)`、`CRMCommonCacheManager.Exists(accesskey)`。但这套校验只存在于 `OpenApiBaseApiController` 的继承链上。
- **路由映射的错位**：MVC 的 `{controller}/{action}` 段允许在统一前缀 `api/OpenApi` 下解析到任意 ApiController。请求 `/api/OpenApi/CommonDict/Edit` 时，身份层因为 URL 里的 `OpenApi` 段返回管理员 LoginUserInfo，路由层却把请求交给没有 `[ApiSecurity]` 的 `CommonDictController`，token 校验整段被跳过。
- **为什么后续业务能跑**：`BaseController.CRMContext` 的 getter 只有在 `GraspCRMLoginUser.curloginUser != null` 时才返回 `GraspCRMContext.CurRequestInstance`。管理员身份一出，API 内的数据库上下文就正常初始化，未授权请求以管理员权限执行到底。
- **旁路细节**：传统 `Controller` 基类 `CrmBaseController.Initialize` 只对 GET 请求做登录/跳转检查，POST 可以绕过这一步；但该类 action 依赖 `base.CRMContext`，未登录时该值为 null，因此单纯 POST 绕过通常仍打不通业务，属于半条链，真正的入口是上面的 OpenApi 前缀错位。

## 触发条件

- 应用使用 ASP.NET MVC，存在统一 API 前缀（如 `api/OpenApi`）且身份解析信任该前缀。
- 身份逻辑只检查鉴权参数“是否存在”，不校验其值与签名。
- 安全过滤器绑定在某个 API 基类而非全局/控制器级注册，且存在其他未继承该基类的 ApiController。
- 目标未挂 Filter 的控制器提供有实际危害的接口（读取、修改、注入等）。

## 利用步骤

1. 枚举继承 `ApiController` 的控制器，找出没有继承 `OpenApiBaseApiController`（即不带 `[ApiSecurity]`）的业务控制器及其 action。
2. 按统一前缀构造路径：`/api/OpenApi/<控制器>/<方法>?accesstoken=1&timestamp=1&nonce=1&signature=1`（四个值任意，甚至可加无关的 `accesskey` 参数）。
3. 先调用只读或报错明显的接口验证身份：能读到管理员数据、或进入业务逻辑而不是返回“OpenApi调用没有指定调用者身份信息/TokenNotExists”，即绕过成功。
4. 把该入口当作管理员会话使用，继续调用敏感 API（如带 SQL 注入的字典编辑接口）完成后续利用。

## PoC

```http
POST /crm/api/OpenApi/CommonDict/Edit?accesstoken=1&timestamp=1&nonce=1&signature=1 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

enumType=69&data={"ID":"1","Name":"x"}
```

四个鉴权参数的值均为任意占位符；请求能进入 `CommonDict/Edit` 的业务逻辑即说明既拿到了管理员 LoginUserInfo，又跳过了 `ApiSecurityAttribute` 的 token 缓存校验。

## 变体与关联

- 变体：若应用把 token 校验写在 action 内部而非 Filter，则未覆盖到的 action 同理可达；若前缀判断使用 `Contains`/`StartsWith` 等宽松匹配，还可构造 `/xOpenApi/...`、编码后的路径段做前缀混淆。
- 关联：本入口可直接触达同系统的 SQL 注入与上传接口，见 [[web-generic-sqli-json-data-name-where-error-injection-xor-password-decrypt]]、[[web-generic-file-upload-uploadfileexttype-config-aspx-ashx-webshell]]。
- 边界：如果 token 校验改为全局 Filter、身份解析校验 token 值/签名、或 API 前缀与控制器路由强绑定，则此链不成立。

## 检测与防御

- 把认证/授权注册为全局 Filter 或中间件，默认拒绝，任何 ApiController 都必须经过同一入口。
- 身份信息只能由校验通过的 token/签名派生，禁止根据 URL 前缀或参数名存在与否直接返回管理员身份。
- 令牌校验必须比对缓存中的 token/accesskey 值，而不是仅判断参数名存在。
- 审计侧：检查 `register_global_filters`、基类特性继承链，以及 `/api/<前缀>/<其他控制器>` 形式的可达路由。
