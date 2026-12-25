---
id: web-nodejs-express-query-param-object-array-type-confusion-traversal
title: Express 查询参数对象/数组类型混淆：绕过 typeof string 守卫与逐字符过滤，for..of 元素拼接实现路径穿越读文件
type: scenario
domain: web
path: web/nodejs
technique: express-query-param-object-array-type-confusion-traversal
tags:
- nodejs
- express
- qs
- type-confusion
- array
- path-traversal
- file-read
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1248
  verified_at: '2026-12-14T12:33:46+08:00'
  notes: 已对照原文核对：Express extended qs 下 name[filename] 重复键成数组、typeof req.query.name==='string' 守卫被对象跳过、JSON.parse 与 /^key$/ 正则不执行、for..of 对数组迭代元素使 '../' 整元素过 !='/' 与 !='.' 过滤、+= 拼回 ../flag 后 readFileSync('/etc/'+filename) 读到 /flag，与原文 exp 与源码逐行一致；qs 各组合语义表与原文相符。未验证点：PoC 未复跑；原文无组件版本，未 set-versions。
url: /docs/web/nodejs/web-nodejs-express-query-param-object-array-type-confusion-traversal/
draft: false
kb_aliases:
- Express 参数对象化
- typeof string 绕过
- qs 对象数组混淆
- for..of 数组迭代绕过
- 查询参数类型混淆路径穿越
- name[filename] 数组
---

## 一句话结论

Express（默认 extended qs 解析）会把 `?name[filename]=../&name[filename]=f&...` 解析成“对象里的数组”：应用用 `typeof req.query.name === "string"` 作为守卫，对象类型直接跳过整个 JSON.parse 与 filename 正则校验；随后 `name.filename` 是数组，`.length`、`for...of` 迭代与 `+=` 拼接对数组/字符串语义不同——`for...of` 迭代数组**元素**而非字符，元素 `../` 不等于 `"/"`/`"."` 通过过滤，`+=` 把数组还原成字符串，最终 `fs.readFileSync("/etc/" + filename)` 读到 `/etc/../flag`。

## 原理

- **qs 括号语法**：Express 4 默认 `query parser: 'extended'`（qs 库），`name[filename]=a` 生成对象 `{filename: 'a'}`；同名重复键 `name[filename]=../&name[filename]=f` 生成数组 `{filename: ['../','f',...]}`。
- **类型守卫被绕过**：代码 `if (typeof(req.query.name) === "string") { JSON.parse...; if (!/^key$/im.test(name.filename)) return 500; }` 只在字符串分支做 filename 白名单校验；传对象时整个分支被跳过，校验完全不执行。
- **数组 vs 字符串的迭代语义**：`for (let c of filename)` 对字符串逐字符迭代，对数组逐元素迭代。过滤 `if (c !== "/" && c !== ".")` 是整元素比较，数组元素 `'../'` 既不等于 `'/'` 也不等于 `'.'`，整段通过并被 `filename += c` 追加。
- **拼接语义**：`filename` 初值为 `""`，`+=` 与字符串相加时数组元素逐个转字符串（元素本身是字符串，直接拼接），最终得到 `../flag`；`"/etc/" + "../flag"` 经文件系统路径解析落到 `/flag`。
- **为什么成立**：应用把 HTTP 参数默认为字符串，但 qs 允许对象/数组；typeof 守卫与逐字符过滤都建立在“值是字符串”的假设上，类型一变语义全变，过滤器名存实亡。

## 触发条件

- Express 使用默认 extended query parser（qs），参数可被 `name[...]=` 数组/对象化。
- 代码用 `typeof === "string"` 或类似类型判断划分校验分支，非字符串分支跳过安全检查。
- 过滤/遍历逻辑按字符处理（`for...of`、`charAt`、下标访问），且对数组元素做整值比较。
- 路径拼接后直接 `fs.readFile`/`sendFile`，未做规范化与目录前缀校验。

## 利用步骤

1. 探测 qs 解析：`?name[x]=1` 观察是否被当作对象（行为差异/报错），`?name[a]=1&name[a]=2` 确认同名键变数组。
2. 构造对象+数组：`name[filename]=../&name[filename]=f&name[filename]=l&name[filename]=a&name[filename]=g`，使 `req.query.name` 为非字符串对象，跳过 JSON.parse 与正则校验。
3. `filename` 数组的 `.length > 3` 成立；`for...of` 迭代元素，`../` 通过 `!== "/" && !== "."` 过滤；`+=` 拼成 `../flag`。
4. 请求触发 `fs.readFileSync("/etc/" + filename)`，得到 `/flag` 内容；按需把数组元素替换为目标路径分段。

## PoC

```text
GET /admin23333_interface?name[filename]=../&name[filename]=f&name[filename]=l&name[filename]=a&name[filename]=g HTTP/1.1
Host: target
Cookie: <admin 会话>
```

服务端等价逻辑：

```javascript
if (req.query.name === undefined) return res.sendStatus(500);
else if (typeof(req.query.name) === "string") {          // 对象直接跳过
    if (req.query.name.startsWith('{') && req.query.name.endsWith('}')) {
        req.query.name = JSON.parse(req.query.name);
        if (!/^key$/im.test(req.query.name.filename)) return res.sendStatus(500);
    }
}
let filename = "";
if (req.query.name.filename.length > 3) {
    for (let c of req.query.name.filename) {             // 数组迭代元素，不是字符
        if (c !== "/" && c !== ".") filename += c;       // '../' 整元素通过
    }
}
const content = fs.readFileSync("/etc/" + filename);     // /etc/../flag
```

## 变体与关联

- 同目录其它 Express 类型混淆：数组 `toString` 参与哈希登录校验见 [[web-nodejs-express-array-concat-hash-login-bypass]]；同名 query 数组配合 `includes/slice/path.resolve` 穿越见 [[ctf-web-ezlog-prototype-inherited-nonce-query-array-traversal]]；对象触发 `toString` TypeError 进 catch 见 [[ctf-web-express-query-param-object-tostring-catch-flag]]。
- 变体：`name[a]=1&name=b` 得到 `{a:'1', b:true}`；`name[][a]=...` 得到嵌套数组；可用对象替代数组（`filename` 为对象时 `.length` 为 undefined，需按目标逻辑调整）。
- 关联 HPP：Spring/ASP 多同名参数以逗号拼接，语义与 qs 数组不同，见 [[web-dotnet-iis-aspx-hpp-comma-join-waf-bypass]]。
- 边界：`query parser: 'simple'` 不解析括号；代码先 `String()`/`Array.isArray` 校验；路径使用 `path.basename` 或白名单时本路径失效。

## 检测与防御

- 检测：查询串中出现 `name[`、`name[]=` 等括号/数组语法且值含 `/`、`..`；请求参数类型与代码预期不符（对象进入字符串分支）；`fs.readFile` 路径中出现 `..`。
- 防御：对 `req.query` 值显式类型校验（`typeof v === 'string'` 或 `Array.isArray` 时拒绝/规范化）；校验前统一 `String(v)` 并拒绝对象/数组；文件名使用白名单或 `path.basename`；拼接后 `path.resolve` 并校验前缀目录；Express 可配置 `query parser: 'simple'` 降低对象化面。
