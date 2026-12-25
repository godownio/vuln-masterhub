---
id: web-generic-ssti-ruby-mustache-method-chain-constantize-activerecord
title: Ruby Mustache 服务端模板注入：无参方法链 + ActiveSupport constantize 调任意类 → ActiveRecord 读/删客户数据
type: scenario
domain: web
path: web/generic/ssti
technique: ruby-mustache-ssti-method-chain-constantize-activerecord
tags:
- ruby
- mustache
- ssti
- constantize
- activesupport
- activerecord
- template-injection
- webhook
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1289
  verified_at: '2026-12-15T05:19:05+08:00'
  notes: 已对照原文与 img/01 核对：Mustache 点分方法链 + ActiveSupport constantize，{{incident.name.constantize.all.first}} 读出 ActiveRecord 记录与截图一致；原文无版本/CVE 声明，未设 affected_versions；shell 扩展原文未给 PoC；未本地复现。
url: /docs/web/generic/ssti/web-generic-ssti-ruby-mustache-method-chain-constantize-activerecord/
draft: false
kb_aliases:
- Ruby Mustache SSTI
- Mustache 模板注入
- constantize 方法链
- Mustache logic-less RCE
- ActiveSupport constantize 模板
- PagerDuty webhook 模板注入
---

## 一句话结论

Ruby 应用把用户可控的 Mustache 模板在服务端 `Mustache.render(template, ...)` 渲染时，即使 Mustache 自称“无逻辑”、变量名只允许字母数字和点，也仍可用无参方法链触达 Ruby 对象：`{{context}}` 会泄漏 `Mustache::Context` 对象；借 ActiveSupport 的 `#constantize` 把可控字符串转成常量类（`{{value.constantize.new}}`，value="Time"），再链上 ActiveRecord 的无参方法（`{{incident.name.constantize.all.first}}`）即可读出所有客户数据，`delete_all` 等还能批量删数据。

## 原理

- **Mustache 点分路径 = 方法调用链**：Mustache 语法 `{{user.name}}` 会沿 context 逐级取属性/调用方法；虽然“logic-less”，但每一步都是 Ruby 方法调用（无参数）。
- **变量名限制**：Mustache 变量名只允许字母、数字和点——不能写括号/引号/逗号传参；但**无参方法链**已足够危险。
- **信息泄漏**：`Mustache.render("{{context}}")` → `"#<Mustache::Context:0x00007ffa3b8ef638>"`，证明模板能触达 Ruby 对象；`{{value.class}}`（value="Rhys"）→ `"String"`。
- **constantize 任意类**：Rails 的 ActiveSupport 给 String 加了 `#constantize`（把字符串查成同名常量/类）。`{{value.constantize.new}}`（value 传 "Time"）→ `"2019-07-31 12:31:54 -0700"`；同理可控字符串可拿到应用里的任意类（ActiveRecord 模型等）。
- **打 ActiveRecord 模型**：PagerDuty webhook 未鉴权，攻击者可伪造事件使 `incident.name` 等字段可控；模板 `{{ incident.name.constantize.all.first }}`：
  1. `incident.name` 从伪造 webhook 取字符串（如 `Incident`）；
  2. `.constantize` 找到同名 ActiveRecord 模型类；
  3. `.all` 触发 `SELECT`、`.first` 取一条 → 渲染出 `#<Incident id: 8635, code: "x...", page_id: 231, name: "Build for 5/9/13", ...>`（截图）。
  - 无参的 `#delete_all` 也可达 → 删除所有客户数据；`#update` 这类需要参数的方法因变量名不允许括号而不可用。
- **根因**：不是 Mustache 库/语法漏洞，而是把客户端提供的模板在服务器端主应用实例上渲染（误用）；原文称可扩展为执行 shell 命令。

## 触发条件

- 应用允许终端用户控制 Mustache 模板内容（或模板变量来自可控的 webhook 字段/未鉴权接口）。
- 服务端用 Ruby mustache 库 `Mustache.render(user_template, ...)` 渲染。
- 环境有 ActiveSupport（Rails 默认）提供 `constantize`；或其它的方法链可达 ActiveRecord 模型。
- 变量名只能是 `[A-Za-z0-9.]`（不能带参数）。

## 利用步骤

1. 找到可控模板入口（原文：未鉴权的 PagerDuty webhook 集成，事件字段进入 Mustache 模板渲染）。
2. 探测：`{{context}}` 是否回显 `Mustache::Context` 对象；`{{value.class}}` 看类型方法。
3. 试 `{{value.constantize.new}}`（把可控字段设 "Time"）。
4. 猜/枚举 ActiveRecord 模型名（如 Incident）→ `{{x.constantize.all.first}}` 读记录。
5. 用 `{{x.constantize.delete_all}}` 等无参方法验证写/删能力。
6. 原文未给出把该原语扩展到 shell 的 PoC（“可能扩展”）。

## PoC

```text
{{ context }}                                     → #<Mustache::Context:0x...>
{{ value.constantize.new }}                       → Time 对象（value="Time"）
{{ incident.name.constantize.all.first }}         → #<Incident id: 8635, ...>
```

webhook 中 `incident.name` 设为模型名（如 `Incident`）即可（截图输出 ActiveRecord inspect 记录）。

## 变体与关联

- Ruby 其它 SSTI：[[web-generic-ssti-ruby-erb-percent-x-command-exec]]（ERB `%x{}` 命令执行）、[[web-generic-ssti-ruby-params-array-slice-length-bypass-erb]]、[[web-generic-ssti-sinatra-class-pollution-public-folder-templates]]。
- 模板引擎识别：[[web-generic-ssti-engine-identification-decision-tree-errors]]。
- 边界：Mustache 变量名不允许括号/引号/逗号 → 只能无参方法；应用若改做模板标签白名单（security list，原文称厂商已加）则失效。

## 检测与防御

- 修复：不要由用户完全控制模板（固定模板 + 变量转义）；把渲染放沙箱（如 AWS Lambda）；过滤/白名单模板变量；或换用不暴露 Ruby 点号语义的 JS 模板实现。
- 检测：模板/参数中出现 `{{...constantize...}}`、`{{context}}`、`.all.first`、`delete_all`、`.class` 方法链特征；未鉴权 webhook 入口。
- 防御：模板标签白名单（security list）；最小权限 DB 账号；webhook 验签。
