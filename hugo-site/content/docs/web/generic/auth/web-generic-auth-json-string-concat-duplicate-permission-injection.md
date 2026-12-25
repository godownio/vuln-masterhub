---
id: web-generic-auth-json-string-concat-duplicate-permission-injection
title: JSON 文本拼接注入：闭合 username 字符串注入重复 permission 键，解析器取第一个值提权
type: scenario
domain: web
path: web/generic/auth
technique: json-string-concat-duplicate-key-permission-injection
tags:
- json
- injection
- duplicate-key
- authz-bypass
- permission
- java
- jackson
- logic-flaw
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1222
  verified_at: '2026-12-14T06:09:25+08:00'
  notes: 已对照原文 Day7 源码与复现截图核对；拼接注入重复 permission 键、流式解析取第一个值提权与原文一致；未在本机复跑
url: /docs/web/generic/auth/web-generic-auth-json-string-concat-duplicate-permission-injection/
draft: false
kb_aliases:
- JSON 注入提权
- username 注入 permission
- 重复键权限提升
- 引号闭合 JSON
- JsonParser first-wins
- JSON 字符串拼接注入
---

## 一句话结论

当服务端用字符串拼接生成 JSON（如 `{"username":"<用户输入>","permission":"none"}`）且未转义引号时，提交 `foo","permission":"all` 可以闭合 username 字符串并注入一个同名 `permission` 键；随后读取该 JSON 的解析器按出现顺序取第一个 `permission`，得到 `all` 而不是服务端默认的 `none`，完成权限提升。

## 原理

- **拼接生成 JSON**：代码把用户输入直接放进 JSON 文本模板，没有用序列化器，也没有对 `"`、`\`、控制字符做转义。输入中的引号会提前结束字符串，后面的内容被解析为新的键值对。
- **注入重复键**：输入 `foo","permission":"all` 使生成的文档变成 `{"username":"foo","permission":"all","permission":"none"}`。攻击者控制的值排在服务端默认值之前。
- **解析器取第一个值**：流式解析器（示例为 Jackson `JsonParser` 按 `nextToken()` 顺序读取）在遇到第一个 `permission` 键时就取出 `all` 作为结果，后面的 `"permission":"none"` 不再影响读取；业务权限判断因此使用 `all`。
- **为什么成立**：JSON 规范不要求拒绝重复键，各实现行为不一（first-wins / last-wins / 报错）。拼接注入让攻击者能控制键的顺序，从而决定解析器取到哪个值；这是“检查/默认值”和“实际使用值”不一致的又一形态。
- 影响取决于被注入的键：权限、角色、额度、开关等，凡是后续从该 JSON 读取并用于安全决策的字段都可能被覆盖。

## 触发条件

- 服务端用字符串拼接/模板生成 JSON 文本，用户输入未经过 JSON 转义；
- 生成的文件/字符串随后被解析并用于权限、角色或业务决策；
- 解析器对重复键取第一个（或攻击者可控制顺序使目标值先被读到）；
- 攻击者能控制会写入该 JSON 的字段（如 username）。

## 利用步骤

1. 阅读写入逻辑，确认用户输入是否直接拼进 JSON 模板、引号是否被转义。
2. 判断读取逻辑使用的解析器及重复键优先级（发送含重复键的测试数据观察取值）。
3. 构造闭合 payload：`foo","permission":"all`（按需要注入的键名调整），使恶意键值对排在默认值之前。
4. 对 payload 做 URL 编码后提交（如 `username=foo%22%2C%22permission%22%3A%22all`）。
5. 触发读取接口，确认权限字段变为 `all`；用提升后的权限访问受保护功能。

## PoC

```text
# 正常写入的 JSON
{"username":"xxx","permission":"none"}

# 提交 username=xxx","permission":"all 后
{"username":"xxx","permission":"all","permission":"none"}
```

```http
POST /day7 HTTP/1.1
Host: target
Content-Type: application/x-www-form-urlencoded

username=foo%22%2C%22permission%22%3A%22all
```

```text
# 读取接口按顺序解析，输出第一个 permission
username: foo
permission: all
```

## 变体与关联

- 注入其它敏感键：`role`、`isAdmin`、`level`、`balance` 等，取决于读取端消费哪些字段。
- 若读取端取最后一个重复键，可把注入值放在默认值之后（需要能控制拼接位置，如追加型输入）。
- 若输入中的引号被转义但反斜杠未处理，可尝试 `\` 逃逸；若模板使用单引号或其它结构，按实际语法闭合。
- 关联：[[web-generic-json-duplicate-key-big-number-parser-differential]]（重复键 first-wins/last-wins 的解析差异与业务绕过）、[[web-generic-apisix-cve-2022-25757-request-validation-duplicate-key-bypass]]（重复键绕过请求校验）、[[web-generic-auth-hpp-duplicate-param-auth-data-mismatch]]（重复参数取值不一致）。
- 边界：使用 JSON 序列化器生成、对输入做完整 JSON 转义、解析器拒绝重复键（如 Jackson `STRICT_DUPLICATE_DETECTION`）或读取端只接受固定 schema 时失效。

## 检测与防御

- 防御：用 JSON 序列化器（Jackson `ObjectNode`/`writeValueAsString`）生成文档，禁止字符串拼接；对用户输入做严格类型与字符校验；解析时开启重复键拒绝。
- 防御：权限判断不要只依赖可写入的 JSON 缓存字段，服务端应有独立的权限来源与二次校验。
- 检测：写入字段中出现引号、逗号、花括号、反斜杠等 JSON 结构字符；JSON 文件中出现重复键；权限值不在允许集合内或与用户等级不符。
- 审计：搜索 `String.format`/`+` 拼接 JSON 的代码，以及把用户输入写入配置文件、缓存文件后再解析的路径。
