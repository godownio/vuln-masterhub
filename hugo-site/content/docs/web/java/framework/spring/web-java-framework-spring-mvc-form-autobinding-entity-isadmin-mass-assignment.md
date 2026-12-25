---
id: web-java-framework-spring-mvc-form-autobinding-entity-isadmin-mass-assignment
title: Spring MVC 表单自动绑定实体（WebDataBinder）：追加表单外 isAdmin/userid 参数实现批量赋值提权
type: scenario
domain: web
path: web/java/framework/spring
technique: spring-mvc-form-autobinding-entity-mass-assignment
tags:
- java
- spring
- spring-mvc
- mass-assignment
- autobinding
- data-binding
- parameter-binding
- form
- webdatabinder
- privilege-escalation
- insecure-design
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1514
  verified_at: '2026-12-22T07:54:37+08:00'
  notes: 已对照原文核对：Spring MVC 表单 submit(User user) 自动绑定、User 实体含 userid/username/phone/email/isAdmin、前端表单只含 username/phone/email、追加表单外 isAdmin=true 或 userid=adminid 的请求、修复建议（专用 DTO/逐参数接收/@InitBinder setDisallowedFields）均与原文一致；原文案例中的真实平台与系统已按规则匿名化；原文无版本未设 affected_versions；dedup：top related 为 @RequestBody JSON 绑定、@SessionAttributes 会话对象绑定、嵌套属性枚举与 SSM updateUser 水平越权等卡，绑定通道/入口/PoC 不同，判 new 成立；PoC 未本机执行
url: /docs/web/java/framework/spring/web-java-framework-spring-mvc-form-autobinding-entity-isadmin-mass-assignment/
draft: false
kb_aliases:
- 自动绑定漏洞
- Spring MVC 自动绑定
- Spring MVC 表单参数绑定实体
- WebDataBinder 自动绑定
- 批量赋值 mass assignment
- 表单外字段追加
- isAdmin 参数注入
- userid 参数篡改
---

## 一句话结论

Spring MVC 控制器把用户实体直接声明为表单处理方法的参数（`submit(User user)`）时，`WebDataBinder` 会按请求参数名调用实体的 setter 自动填充所有可写属性；前端表单只提交 username/phone/email，但攻击者用 Burp 等工具额外追加表单外的 `isAdmin=true`、`userid=adminid`（或 `role=admin`、`id=...`）等参数，就能污染实体中本不应由客户端控制的字段。只要后续业务逻辑（权限判断、归属校验、入库更新）使用了被污染的属性，就造成垂直提权、水平越权或任意数据篡改。

## 原理

- 原文以 Spring MVC 的“自动绑定”为例：实体 `User` 含 `userid、username、phone、email、isAdmin` 及 getter/setter；控制器写成 `public String submit(User user) { userService.add(user); }`。
- Spring MVC 对非 `@RequestBody` 的 POJO 参数按模型属性处理：由 `WebDataBinder` 将请求中的参数名（Query String / form-urlencoded 的 key）与目标对象的属性名逐一匹配，匹配到就调用 setter 赋值。它只检查“目标对象有没有这个可写属性”，不检查“前端表单有没有这个输入项”。
- 前端表单没有 `isAdmin`、`userid` 字段不构成防护——攻击者可在请求体中手工追加这些参数。实体在进入 service 之前就已被污染；若 service/ORM 把整个对象插入或更新（如 `userService.add(user)`、`save(user)`），就会把管理员标记或指定 userid 落库。
- 危害不限于原文示例：任何被自动绑定的实体属性都可能被覆盖（是否管理员/角色、主键/归属 userid、余额、状态、审核标记等）。公开案例中，某代码托管平台曾因公钥上传接口自动绑定，允许用户把公钥写入任意组织进而修改其仓库；某 P2P 系统也曾因用户对象自动绑定导致可任意充值。
- 自动绑定并非 Spring 独有：凡提供“请求参数自动映射到对象”的框架/ORM 都可能出现同类逻辑问题。

## 触发条件

- 控制器处理器方法以实体（或含敏感可写属性的宽泛对象）作为参数接收表单/查询参数，而不是专用 DTO 或逐个 `@RequestParam`，且未显式限定绑定字段。
- 实体存在敏感属性及 public setter（`isAdmin`、`role`、`userid`、`id`、`status`、`balance` 等）。
- 未配置 `@InitBinder` 的 `setAllowedFields`/`setDisallowedFields` 白名单/黑名单。
- 后续代码直接将该对象交给 service/ORM 做 insert/update，或权限判断使用了被污染属性（若对象仅作内存中转、敏感属性未被使用，则无实际危害）。
- 接口对普通用户/未登录用户可达（注册、资料修改、地址维护等）。

## 利用步骤

1. 找到接受实体对象参数的表单接口（注册、资料修改、地址/收货信息、评论、下单等），确认前端正常提交的字段。
2. 从源码、接口回显、报错、JS 或建表语句中推测实体的隐藏属性名（`isAdmin`、`role`、`userid`、`id`、`status`、`balance` 等）。
3. 用 Burp 等工具在合法表单字段之外追加候选参数，例如 `isAdmin=true`、`userid=adminid`（布尔值也可试 `1/on/yes`），提交后观察是否被回显或在后续页面/接口生效。
4. 黑盒看不到源码时，对同一业务对象的多个表单做交叉对比：不同表单绑定字段的差集往往暗示实体上还存在哪些可绑定属性。
5. 验证影响：用被赋值 `isAdmin=true` 的账号访问管理接口；用改写的 `userid`/`id` 观察是否越权查看或覆盖他人资料；用被篡改的余额/状态确认业务逻辑生效。

## PoC

存在漏洞的控制器与实体（原文 demo）：

```java
public class User {
    private String userid;
    private String username;
    private String phone;
    private String email;
    private boolean isAdmin;
    // getters & setters
}

@RequestMapping(value = "/addUserInfo", method = RequestMethod.POST)
public String submit(User user) {
    userService.add(user);
    return "successPage";
}
```

前端表单只含 username/phone/email，攻击者直接追加表单外字段：

```http
POST /addUserInfo HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=attacker&password=pass&email=test@test.com&isAdmin=true
```

或覆盖主键/归属：

```http
POST /addUserInfo HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=attacker&password=pass&email=test@test.com&userid=adminid
```

修复示例（原文建议）：

```java
// 1) 专用 DTO，只包含允许用户编辑的字段
public class UserRegistrationFormDTO {
    private String username;
    private String password;
    private String email;
}

// 2) 控制器只声明允许的参数
@RequestMapping(value = "/addUserInfo", method = RequestMethod.POST)
public String submit(String username, String phone, String email) { ... }

// 3) @InitBinder 禁止/允许绑定字段
@InitBinder
public void initBinder(WebDataBinder binder, WebRequest request) {
    binder.setDisallowedFields("isAdmin");
    // 或 binder.setAllowedFields("username", "phone", "email");
}
```

## 变体与关联

- 同根因、不同绑定通道：`@RequestBody` 接收 JSON 时由 Jackson/HttpMessageConverter 逐属性赋值，是同一问题的 JSON 变体，见 [[web-java-framework-spring-requestbody-mass-assignment-privilege-escalation]]、[[web-java-framework-spring-requestbody-mass-assignment-admin-content-forgery]]。
- 同根因、会话对象变体：`@SessionAttributes` + `@ModelAttribute` 把请求参数绑定到会话中已有对象，见 [[web-java-framework-spring-sessionattributes-modelattribute-autobinding-password-reset]]；嵌套属性/集合（如 `profile.isAdmin`、`items[0].price`）也可被自动绑定，见 [[web-java-framework-spring-mvc-data-binding-nested-property-enumeration]]。
- 黑盒变体：看不到源码时，对同一实体的多个表单做字段交叉对比——A 表单有而 B 表单没有的常规字段之外，接口响应/实体定义暴露的额外属性就是追加参数的重点候选。
- 其他框架路线：凡“请求参数自动映射到模型对象”的框架/ORM 都有同根因问题，对应的防护是字段白名单/黑名单（如模型的 fillable/guarded、JSON 映射的字段视图注解、Gson exclude 等）。若业务采用逐字段 setter 更新（如 MyBatis 动态 SQL 只更新白名单列），危害面会相应缩小。
- 关联：通用批量赋值类卡片 [[web-generic-mass-assignment-order-status-quantity-refund]]、[[web-generic-auth-php-array-param-mass-assignment-admin-overwrite]]。

## 检测与防御

- 代码审计：控制器方法参数是否为实体/宽泛对象且未用 DTO；实体是否含敏感 setter（`isAdmin`、`role`、`userid`、`status` 等）；是否配置 `@InitBinder` 的 `setAllowedFields`/`setDisallowedFields`；绑定对象是否被直接交给 ORM insert/update；权限判断是否依赖可绑定属性。
- 黑盒检测：对注册/资料修改等表单接口，在原请求基础上追加 `isAdmin=true`、`role=admin`、`userid=<他人 id>`、`balance=...` 等参数，观察回显与后续行为；也可对参数名做 FUZZ 探测是否存在额外可绑定属性。
- 防御：默认使用只含允许字段的 DTO 或逐参数接收；在服务端保存前显式设置/覆盖敏感字段（如强制 `role=user`）；用 `@InitBinder` 或全局 `WebDataBinder` 配置允许字段；ORM 层使用字段白名单；对更新接口做字段级授权校验，而不是整体覆盖对象。
- 注意：仅靠前端不发送某字段或前端校验无效，攻击者可直接构造请求；黑名单（`setDisallowedFields`）容易被属性名大小写、嵌套路径等绕过，优先用白名单。
