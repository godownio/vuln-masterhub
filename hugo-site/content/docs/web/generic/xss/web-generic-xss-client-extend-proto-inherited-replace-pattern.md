---
id: web-generic-xss-client-extend-proto-inherited-replace-pattern
title: 客户端 extend 复制 __proto__ 替换配置对象原型 + String.replace 的 $` 替换模式闭合属性造成 XSS
type: scenario
domain: web
path: web/generic/xss
technique: client-extend-proto-inherited-value-replace-pattern-xss
tags:
- web
- xss
- prototype-pollution
- javascript
- client-side
- replace
- dom-xss
- filter-bypass
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1220
  verified_at: '2026-12-14T05:59:24+08:00'
  notes: 已对照原文与 10 张图片核对：extend 对 __proto__ 赋值替换配置对象原型、delete 后回读原型值、replace 替换模式 $` 展开闭合属性生成 onerror payload 与最终输出一致；未在浏览器复现
url: /docs/web/generic/xss/web-generic-xss-client-extend-proto-inherited-replace-pattern/
draft: false
kb_aliases:
- String.replace $` 注入
- replace 替换模式 XSS
- __proto__ 设置对象原型
- extend 浅拷贝 __proto__
- delete 后原型继承取值
- 客户端原型链污染 XSS
- 图片源过滤绕过 onerror
---

## 一句话结论

当客户端用 `for...in` 浅拷贝（extend 风格）把用户 JSON 合并进配置对象时，`__proto__` 键经 `obj[prop]=source[prop]` 赋值会触发原型 setter，把配置对象的原型整体换成攻击者对象；代码随后 `delete` 掉不合法的同名字段，属性访问再从原型取回攻击者值；该值最终进入 `String.replace('占位符', 值)` 拼接的 HTML 模板时，值中的 `$`` 会在替换时展开为「匹配子串左侧文本」（如 `<img src="`），在攻击者不提供任何引号的情况下复制并闭合属性，配合 `onerror` 触发 XSS。

## 原理

- **原型链基础**：JS 对象访问属性时先查自身，再沿 `__proto__` 指向的原型向上查找；函数有 `prototype`，实例的 `__proto__` 指向构造函数的 `prototype`，链顶是 `Object.prototype`，再向上为 `null`。
- **extend 的污染路径**：`for (var prop in source) { obj[prop] = source[prop]; }`。当 `source` 来自 `JSON.parse` 且含 `"__proto__"` 自有键时，`prop='__proto__'` 的赋值不是普通键值写入，而是调用 `Object.prototype` 上的 `__proto__` setter，把 `obj` 的 `[[Prototype]]` 换成 `source['__proto__']` 指向的对象（本例为 `{source: "$` onerror=prompt(1)<!--"}`）。注意这与递归 merge 污染全局 `Object.prototype` 不同：这里只替换了该配置对象的原型，属于「对象级」原型链污染。
- **delete 后的继承取值**：默认 `config.source` 是合法图片地址；攻击者同时提交 `source:"%"`（不满足 `/[^\w:\/.]/` 检查）触发 `delete config.source` 删除自有属性；随后读取 `config.source` 时沿原型链找到攻击者对象上的 `source`，完成「过滤删除 → 原型兜底」的绕过。
- **replace 替换模式**：`String.prototype.replace(search, replacement)` 中 replacement 为字符串时，`$`` 表示「匹配子串左侧的文本」、`$'` 表示右侧文本、`$&` 表示匹配本身、`$$` 表示字面 `$`。模板 `'<img src="{{source}}">'.replace('{{source}}', source)` 的匹配左侧正是 `<img src="`；攻击者值 `$` onerror=prompt(1)<!--` 展开后与前后文本拼成 `<img src="<img src=" onerror=prompt(1)<!--">`，`src` 属性在第二个引号处闭合，`onerror` 成为独立属性，加载失败即执行脚本。
- **为什么能绕过引号过滤**：`config.source.replace(/"/g,'')` 只删除值中的引号；攻击者载荷本身不含引号，闭合所需的引号来自 `$`` 复制出的模板左侧文本，因此过滤失效。
- **与传统原型污染的区别**：无需污染全局 `Object.prototype`（不影响其他对象），只要目标对象的原型被替换即可；触发面更小，也更隐蔽。

## 触发条件

- 客户端存在 `for...in` 浅拷贝/合并，把用户可控 JSON 合入配置对象（Underscore `_.extend` 风格、自写 extend 等），且 JSON 经 `JSON.parse` 进入（`__proto__` 是自有可枚举键；对象字面量中的 `__proto__` 则不会成为普通键）。
- 合并后的对象存在「先 delete 再读取」的过滤逻辑（或读取一个不存在的字段），使属性访问回落到被替换的原型。
- 被读取的值进入 `String.replace(固定占位符, 值)`，且替换结果被当作 HTML 插入（innerHTML、模板字符串拼接等）。
- 攻击者能控制输入 JSON（API 参数、postMessage 数据、URL 参数解析后的 JSON 等）。

## 利用步骤

1. 定位客户端的合并函数与后续 `replace` 模板拼接点，确认字段过滤逻辑（如正则不通过就 `delete`）。
2. 构造 JSON：给被过滤字段一个非法值以触发 `delete`，同时在 `__proto__` 对象中放置同名键与攻击载荷。
3. 载荷使用 `$`` 复制模板左侧文本闭合属性（如 `$` onerror=prompt(1)<!--`），不携带任何引号。
4. 提交后 `replace` 展开 `$``，输出中形成独立的事件属性，触发脚本。

## PoC

```js
function extend(obj) {
  for (var i = 1; i < arguments.length; i++) {
    var source = arguments[i];
    for (var prop in source) { obj[prop] = source[prop]; }   // prop='__proto__' 触发 setter
  }
  return obj;
}
var input  = '{"source":"%","__proto__":{"source":"$` onerror=prompt(1)<!--"}}';
var config = extend({source: 'http://placehold.it/350x150'}, JSON.parse(input));
if (/[^\w:\/.]/.test(config.source)) { delete config.source; }  // 删掉自身 source
var source = config.source.replace(/"/g, '');                   // 从原型取回攻击者值
'<img src="{{source}}">'.replace('{{source}}', source);
// => <img src="<img src=" onerror=prompt(1)<!--">
```

## 变体与关联

- 深合并递归 merge 污染全局 `Object.prototype` 见 [[web-nodejs-prototype-pollution-merge-json-parse]]。
- 客户端原型污染经 `for...in` 继承键 + `.html()` 渲染的 XSS 见 [[web-generic-xss-client-proto-pollution-forin-html-sink]]。
- 键名归一化绕过 `__proto__` 黑名单见 [[web-generic-xss-client-prototype-pollution-normalization-bypass]]。
- replace 模式变体：`$'` 复制匹配右侧文本（如复制 `">` 闭合标签）、`$&` 复制占位符本身、`$$` 输出字面 `$`；服务端 JS 模板、日志拼接同样适用。
- 同类「替换模式展开」问题也见于 PHP `preg_replace` 的反向引用（不同语言、同机理）。

## 检测与防御

- 合并时拒绝 `__proto__`/`constructor`/`prototype` 键（用 `Object.create(null)`、`hasOwnProperty` 检查或键名黑名单）。
- 不要用字符串 `replace` 做模板拼接；改用不解释替换模式的方式（`split/join`、函数型 replacement `() => value`），并对输出做 HTML 实体转义。
- 过滤逻辑不要「删除后回读」：删除前把合法值固化到局部变量，或直接拒绝整个请求。
- 审计前端代码时同时关注 `for...in` 合并、`delete` 后属性读取与 `replace(占位符, 用户值)` 三类模式。
