---
id: web-nodejs-class-validator-proto-key-validation-skip
title: 请求体带 __proto__ 键使 class-validator 校验整体跳过：NestJS 在校验前 delete value.__proto__ 修复
type: scenario
domain: web
path: web/nodejs/prototype-pollution
technique: class-validator-proto-key-validation-skip
tags:
- nodejs
- nestjs
- class-validator
- class-transformer
- validation-bypass
- proto
- dto
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1217
  verified_at: '2026-12-14T05:30:04+08:00'
  notes: 已对照原文与截图核对：__proto__键使class-validator校验跳过、NestJS补丁stripProtoKeys(delete value.__proto__)均与原文一致；原文未展开内部机理，卡片已标注机理不确定性并保持medium置信度；未复现
url: /docs/web/nodejs/prototype-pollution/web-nodejs-class-validator-proto-key-validation-skip/
draft: false
kb_aliases:
- __proto__ 绕过 class-validator
- class-validator 校验跳过
- NestJS ValidationPipe 绕过
- stripProtoKeys 修复
- DTO 校验绕过
---

## 一句话结论

在使用 class-validator/class-transformer 的 Node Web 框架（如 NestJS）中，JSON 请求体里只要出现 `__proto__` 键，DTO 校验就会被整体跳过，本应被拒绝的字段类型或多余字段直接进入业务逻辑；NestJS 官方修复是在校验前递归执行 `delete value.__proto__`（stripProtoKeys），从侧面证明该键足以让校验失效。

## 原理

- **`__proto__` 是 JSON 也能携带的键**：`JSON.parse('{"__proto__":{}}')` 会生成一个名为 `__proto__` 的自有数据属性（不会触发原型 setter），它随解析后的对象一起进入 `plainToClass/plainToInstance` 与 `validate` 流程。
- **校验依赖实例原型与元数据**：class-validator 通过对象所属类/原型上的校验元数据决定校验哪些字段、用什么规则。当请求对象携带 `__proto__` 自有属性时，转换/合并过程可能触发原型替换或使实例原型与元数据对不上，导致 `validate` 不再按 DTO 声明执行，整个请求体被视为“无需校验”而放行。
- **修复行为佐证**：NestJS 的补丁新增 `private stripProtoKeys(value){ delete value.__proto__; const keys = Object.keys(value); ... }`，在校验前把该键删掉，说明问题入口就是请求体中的 `__proto__` 键，而非某个具体字段。
- **机理不确定性**：原文只给出“Body 中存在 `__proto__` 键就会直接跳过验证”的行为和官方补丁，未展开 class-transformer/class-validator 内部细节；底层可能是原型被替换后校验元数据查找失败，具体触发条件随版本而异，需结合目标版本确认。
- **危害放大**：很多应用把 DTO 校验当作唯一的输入类型防线。校验被跳过之后，原本会被拒绝的对象、数组、操作符（如 MongoDB 的 `$ne`/`$gt`）、超长/特殊值都能进入下游查询或命令参数，把“校验缺陷”升级为注入、越权或 RCE。
- **为什么成立**：验证器默认信任“输入是普通数据对象”，而 `__proto__` 是 JS 语言层保留的特殊键；解析器允许它作为数据键存在，校验器却没有把它当作危险输入处理，安全边界被语言特性绕过。

## 触发条件

- 目标为 NestJS 或使用 class-validator/class-transformer 做 DTO 校验的 Node 服务，且版本未包含 `stripProtoKeys` 类修复。
- 校验通过 `ValidationPipe`/`validate` 对请求体自动执行，且 DTO 校验是下游逻辑的主要类型防线。
- 接口接受 `Content-Type: application/json`（或其他能构造出 `__proto__` 键的解析方式）。
- 下游存在可被“未校验类型”放大的操作（NoSQL 查询、命令拼接、模板渲染等）。

## 利用步骤

1. 确认目标用 class-validator DTO 校验请求体：发送类型错误的字段（如把声明为 string 的字段传成对象）应返回校验错误。
2. 在同一请求体中加一个 `__proto__` 键（值可为空对象 `{}`），其余字段保持本应被拒绝的类型/内容。
3. 再次发送：若不再返回 DTO 校验错误、业务继续处理，说明校验已被整体跳过。
4. 把原本会被 DTO 拦截的对象/操作符/额外字段送入下游注入点（如把 email 传成 `{"$ne":null}` 影响 MongoDB 查询）。

## PoC

```http
POST /api/register HTTP/1.1
Content-Type: application/json

{"__proto__":{},"username":123,"password":{"$ne":""}}
```

说明：`username`/`password` 按 DTO 应被声明为字符串，正常情况下会返回类型校验错误；携带 `__proto__` 后校验被跳过，字段原样进入业务层。具体字段名与下游利用按目标 DTO 调整，原文未给出完整 payload（该技巧在原文的 NestJS 相关场景中被使用）。

## 变体与关联

- 同层手法：[[web-nodejs-prototype-pollution-filter-bypass]]（constructor.prototype、嵌套键、Unicode 转义等污染过滤绕过）、[[web-nodejs-prototype-pollution-express-validator-sanitizer-lodash-set-path-bypass]]（express-validator + lodash.set 畸形键绕过）、[[web-nodejs-prototype-pollution-qs-inherited-ip-validation-bypass-command-injection]]（继承属性绕过 Object.keys 校验后进入命令拼接）。
- 相邻：[[web-generic-sqli-mongodb-expr-function-json-injection-blind]]（class-validator 不拒绝未知字段，`$expr` 随对象进入查询）、[[web-nodejs-mongodb-bson-unknown-bsontype-empty-query-takeover]]（未校验对象进入 MongoDB 查询后制造空条件）。
- 变体：用 `constructor`/`prototype` 键或 `__proto__` 的 Unicode 转义形态尝试绕过仅过滤字面量的防护；不同 class-validator/class-transformer 版本行为可能不同。
- 边界：已打补丁（校验前 strip `__proto__`）、额外使用 zod/Joi 严格 schema 或 `forbidNonWhitelisted`、在解析层直接拒绝危险键时，本手法失效。

## 检测与防御

- 在请求解析/校验前递归删除或直接拒绝 `__proto__`、`constructor`、`prototype` 等危险键（NestJS 修复即 stripProtoKeys 思路）；对 JSON 解析结果做键名白名单。
- DTO 校验开启 `whitelist: true` 与 `forbidNonWhitelisted: true`，并对每个字段声明严格类型；不要依赖“未知字段默认忽略”的宽松行为。
- 关键业务再加一层独立 schema 校验（zod/Joi）与类型强转，校验结果不作为唯一安全边界。
- 检测：请求体出现 `__proto__`/`constructor`/`prototype` 键；本应返回 400 的请求突然通过校验；同一接口出现“类型异常但业务成功”的日志。
