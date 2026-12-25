---
id: web-java-framework-spring-sessionattributes-modelattribute-autobinding-password-reset
title: Spring MVC @SessionAttributes 会话对象自动绑定：向 @ModelAttribute 处理器追加 answer 请求参数改写会话中 User 对象的密保答案，绕过密保校验重置账号密码
type: scenario
domain: web
path: web/java/framework/spring
technique: spring-sessionattributes-modelattribute-autobinding
tags:
- spring
- spring-mvc
- java
- mass-assignment
- autobinding
- data-binding
- session
- password-reset
- security-question
- parameter-tampering
- account-takeover
- code-audit
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1497
  verified_at: '2026-12-22T01:48:13+08:00'
  notes: 已对照原文 Autobinding 小节核对：@SessionAttributes("user") 把 reset 第一步查到的 User 放入会话，/resetQuestion 的 @ModelAttribute User user 复用会话对象，GET 追加 answer=hehe 经自动绑定改写密保答案从而通过校验找回密码，机制与示例代码、修复建议（@InitBinder setAllowedFields/setDisallowedFields）均与原文一致；卡片未写入原文的演示项目/活动名。与既有 @RequestBody 绑定卡及 @ModelAttribute 水平越权卡的 dedup_review 差异成立。原文未给版本信息，未设 affected_versions。
url: /docs/web/java/framework/spring/web-java-framework-spring-sessionattributes-modelattribute-autobinding-password-reset/
draft: false
kb_aliases:
- Spring MVC 自动绑定漏洞
- Spring Autobinding
- Spring 数据绑定改 Session 对象
- '@SessionAttributes 会话对象篡改'
- '@ModelAttribute 密保答案改写'
- 会话属性自动绑定
- Spring 找回密码自动绑定
- SessionAttributes mass assignment
---

## 一句话结论

Spring MVC 控制器用 `@SessionAttributes("user")` 把找回密码流程中查到的 `User` 对象存入会话后，下一步处理器若以 `@ModelAttribute User user` 接收该对象，Spring 会把请求参数按属性名绑定到这个**会话里的同一个对象**上；攻击者在请求后追加 `answer=hehe` 之类的参数即可改写它的密保答案，随后用自己设定的答案通过校验并进入改密，接管任意指定账号。

## 原理

- **`@SessionAttributes` 做什么**：在控制器类上声明 `@SessionAttributes("user")` 后，该控制器中任何以 `"user"` 加入 `Model` 的对象都会在响应完成后转存到 HTTP Session；同一控制器的后续请求再从 Session 中取回同名对象，而不是重新从数据库加载。
- **第一步写入会话**：`/reset` 处理器用 `@RequestParam String username` 查库得到 `User user`，执行 `model.addAttribute("user", user)`——因为类上有 `@SessionAttributes("user")`，这个 `user` 对象被放进会话。
- **第二步的绑定目标就是会话对象**：下一步处理器参数写成 `@ModelAttribute User user`（未显式命名时按类型推断属性名 `user`）。Spring 初始化本次 Model 时会先把会话属性合并进来，参数解析发现 Model 里已有 `user`，直接复用该实例作为参数值；随后的 `ServletRequestDataBinder` 把本次请求的 query/form 参数按属性名绑定到它（调用 `setXxx`）。绑定发生在处理器方法体执行之前，而且绑定的是**会话里那个实例本身**，所以改动会留在会话中。
- **为什么能把答案改掉**：请求里多带一个 `answer=hehe`，`setAnswer("hehe")` 就把会话对象的密保答案覆盖为 `hehe`；攻击者不需要知道原来的答案。到最终校验步骤，服务端拿提交的答案与用户对象里的答案比较，提交 `answer=hehe` 即一致，校验通过，流程进入重置密码，攻击者设置新密码并登录。
- **根因**：Spring MVC 对 `@ModelAttribute` 对象的自动参数绑定（autobinding / mass assignment）没有字段限制，而该对象恰好是保存了敏感业务状态的会话属性。凡是把可被请求参数改写的字段（密保答案、角色、金额、审批状态、归属用户 ID 等）放在这类会话对象上的多步流程，都有同类风险。
- **审计线索**：搜索 `@SessionAttributes` 与 `@ModelAttribute` 注解；重点看多步骤业务（找回密码、转账、审批等）中，某一步放入会话的对象是否在后续步骤被当作校验或权限依据，以及是否存在 `@InitBinder` 的字段白名单。

## 触发条件

- Spring MVC 应用；控制器类声明 `@SessionAttributes("<名>")`，且某一步把带敏感字段的业务对象以该名字加入 Model（从而进入 Session）。
- 后续步骤的处理器用 `@ModelAttribute <类型> <变量>` 接收同一对象（属性名与 `@SessionAttributes` 匹配，或按类型推断后匹配）。
- 该对象有可写的敏感属性（有对应 setter），且其值被本流程后续步骤当作信任依据（如密保答案、角色、金额）。
- 没有通过 `@InitBinder` 的 `setAllowedFields`/`setDisallowedFields` 限制绑定字段，也没有在绑定后从数据库重新加载或显式重设这些字段。
- 请求参数能正常到达处理器（GET 查询串或 POST 表单均可；属性名可从实体类推断）。

## 利用步骤

1. 走找回密码第一步：提交目标用户名（如 `POST /reset`）。服务端查到该用户并把 `User` 以 `@SessionAttributes` 声明的名字放进会话；记住响应下发的会话 Cookie（如 `JSESSIONID`）。
2. 携带同一 Cookie 访问下一步（如 `GET /resetQuestion`），在查询串里附加 `?answer=hehe`。Spring 把 `answer` 绑定到会话里的 `User` 对象，其密保答案被改写为 `hehe`。
3. 走到密保校验步骤，提交 `answer=hehe`。服务端与已被改写的用户答案比对通过，流程进入重置密码。
4. 提交新密码后，用该新密码登录目标账号。

## PoC

存在问题的控制器（示意）：

```java
@Controller
@SessionAttributes("user")
public class ResetPasswordController {

    @RequestMapping(value = "/reset", method = RequestMethod.POST)
    public String resetHandler(@RequestParam String username, Model model) {
        User user = userService.findByName(username);
        if (user == null) {
            return "reset";
        }
        model.addAttribute("user", user);     // 类上有 @SessionAttributes("user")，该对象进入 Session
        return "redirect: resetQuestion";
    }

    @RequestMapping(value = "/resetQuestion", method = RequestMethod.GET)
    public String resetViewQuestionHandler(@ModelAttribute User user) {
        // 参数 user 取自 Session；?answer=xxx 会被绑定进这个会话对象
        return "resetQuestion";
    }
}
```

请求序列：

```http
POST /reset HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=victim

HTTP/1.1 302 Found
Set-Cookie: JSESSIONID=...; Path=/

GET /resetQuestion?answer=hehe HTTP/1.1
Host: target
Cookie: JSESSIONID=...
```

随后在密保校验处提交 `answer=hehe`，校验通过后按流程设置新密码。

## 变体与关联

- 变体：会话对象里的任何敏感字段（`role`、`balance`、`amount`、`status`、`userId` 等）都能以同样方式改写；转账、审批等多步流程把付款人、金额、审批结论放进会话对象时同理。
- 与 `@RequestBody` 大量赋值（JSON 绑定）的区别：本场景是 query/form 参数对 `@ModelAttribute` 会话对象的绑定，不需要 JSON 请求体。
- 关联卡片：[[web-java-framework-spring-requestbody-mass-assignment-privilege-escalation]]（`@RequestBody` 绑定实体导致的 mass assignment）、[[web-generic-auth-password-reset-session-set-before-security-check]]（另一种会话状态先于校验写入导致任意账号密码重置）。

## 检测与防御

- 检测：全局搜索 `@SessionAttributes`；对声明了它的控制器，检查后续处理器是否用 `@ModelAttribute` 接收同一对象、是否用 `@InitBinder` 设置字段白名单；确认会话对象的敏感字段是否被后续校验或权限判断直接信任。
- 防御：
  - 在控制器上用 `@InitBinder` 调 `WebDataBinder.setAllowedFields(...)` 或 `setDisallowedFields(...)` 限定可绑定字段；
  - 更彻底的做法：不要把敏感业务状态放进会被自动绑定的会话对象——每一步从数据库重新加载，用只含展示/提交字段的 DTO，校验时读取服务端存储的原值；
  - 对密保答案等字段设为服务端只写或只读，绑定后显式重设服务端决定的值；
  - 多步流程使用与用户会话绑定、不可篡改的一次性流程状态（服务端存储的 step token），不要把业务对象本身当作流程状态。
