---
id: web-generic-xss-with-scope-escalation-global-location
title: 'with 作用域链中的变量升级：块内缺失属性赋值落到全局改写 location 触发 javascript: XSS，及 __proto__/window/constructor 泄露'
type: scenario
domain: web
path: web/generic/xss
technique: with-scope-escalation-global-assignment-xss
tags:
- xss
- dom-xss
- with-statement
- variable-scope
- prototype-pollution
- function-constructor
- javascript
- code-audit
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1197
  verified_at: '2026-12-14T00:05:16+08:00'
  notes: 已对照原文with一节与图片06-09核对，admin模型缺location时块内赋值改写全局location、ContentUser正常分支及__proto__/window/constructor泄露原语均与原文一致；示例属演示性质故confidence=medium
url: /docs/web/generic/xss/web-generic-xss-with-scope-escalation-global-location/
draft: false
kb_aliases:
- with 语句作用域链
- with 变量升级
- with 改写全局 location
- with 原型链泄露
- with 构造器泄露
- with 块内赋值升级
---

## 一句话结论

`with(obj){ ... }` 会把 `obj` 加入作用域链：块内对一个 `obj` 上**不存在**的属性赋值时，标识符解析越过 `obj` 落到外层/全局对象，等于隐式创建或改写全局变量。某前端用 `with` 统一给不同角色模型赋属性，当 admin 模型缺少 `location` 字段时，`with(ContentAdmin){ location = values }` 直接改写全局 `window.location`，把 hash 中的 `javascript:` URI 当作跳转目标执行；同一作用域链特性还可通过 `with(obj){return __proto__}`、`with(window){return alert}`、`with(fn){return constructor}` 分别泄露原型对象、全局函数与 Function 构造器。

## 原理

- **with 的作用域扩展**：`with(expr)` 把 `expr` 求值得到的对象放在作用域链最前端；块内标识符解析先查该对象属性，找不到再沿外层作用域查找，最终到全局对象。
- **赋值不是声明**：块内 `location = values` 若 `obj` 没有 `location` 自有属性，解析结果不是“给 obj 加属性”，而是沿链找到全局 `location`（window.location）并赋值；非严格模式下对完全未声明的标识符赋值还会在全局对象上创建属性。
- **本例 XSS 链**：`init(ContentUser,values)` 时 `with(ContentUser){ title=...; page=...; location=values; }`，`ContentUser` 有 `location` 属性，正常写入模型；`init(ContentAdmin,values)` 时 `ContentAdmin` 只有 `title/page`，没有 `location`，赋值落到全局 `window.location`，值为 `location.hash.slice(1)`——攻击者传 `#javascript:alert(1)` 即在同源上下文执行脚本。
- **同类泄露原语**：
  - `with(obj){ return __proto__ }`：返回对象的原型，攻击者拿到 `Object.prototype` 后写入属性即原型污染（`foo(aa).name='admin'` 后 `"".name==='admin'`）；
  - `with(window){ return alert }`：把全局函数作为返回值带出，可在调用点执行 XSS；
  - `with(fn){ return constructor }`：函数对象的 `constructor` 即 `Function`，拿到后可 `Function("return ...")()` 在宿主上下文执行代码（沙箱逃逸/RCE 的常见 gadget）。
- **为什么成立**：`with` 让“对象属性访问”与“变量访问”共用同一标识符，开发者以为在给对象赋值，实际可能改的是全局；这也是 `with` 被弃用、严格模式直接禁用它的原因。

## 触发条件

- 页面/脚本为非严格模式且使用了 `with`。
- `with` 的对象在不同分支下属性集合不一致（如不同角色模型），攻击者能触发缺少目标属性的分支。
- 缺少的属性名恰好是全局敏感名（`location`、`name`、`alert`、`constructor`、`__proto__` 等）。
- 赋值来源可控（hash/search/参数）。

## 利用步骤

1. 审计 `with` 用法，列出各分支对象的属性集合，找出缺失的属性名与对应全局对象。
2. 构造输入触发缺少属性的分支，并让赋值值进入全局敏感属性：
   - 全局 location：`test.html?role=admin#javascript:alert(1)`；
   - 全局函数/原型/构造器：结合返回语句 `with(obj){return X}` 取回后调用。
3. 观察执行：`window.location` 被改为 javascript: URI 时脚本执行；`__proto__` 被返回时可写入 `Object.prototype` 污染所有对象；`constructor` 被返回时可构造 `Function` 执行任意代码。

## PoC

```javascript
// 角色模型属性不一致导致 with 块内 location 赋值升级为全局 location
function init(Content, values='index.html'){
    with (Content) {
        title = 'XSS Demo';
        page = values;
        location = values;      // Content 无 location 时改写 window.location
    }
}
let ContentAdmin = { title:'', page:'' };      // 无 location 属性
let ContentUser  = { title:'', location:'' };
init(ContentAdmin, location.hash.slice(1));    // 触发分支
```

```text
访问：/test.html#javascript:alert(1)
效果：全局 location 被赋值为 javascript:alert(1)，浏览器执行脚本。
```

```javascript
// 作用域链泄露原语
function foo(obj) { with (obj) { return __proto__ } }
aa = { name: 'boy' }; foo(aa).name = 'admin'; console.log("".name); // admin（原型污染）

function genevil(o) { with (o) { return alert } }
genevil(window)`/xss/`;                                            // 调用全局 alert

function anonymous() { with (par) return constructor }
function par(a) { console.log(123); }
anonymous`` `return <payload>` ``                                  // 取得 Function 构造器执行代码
```

## 变体与关联

- 变体：缺失属性为 `name` 时改写 `window.name`（配合 DOM clobbering/iframe 可持久化注入）；缺失属性为 `top/self/parent` 可影响窗口关系。
- 关联：[[web-generic-xss-implicit-global-whitelist-bypass-window-open]]（同一“变量升级”根因的另一形态：未声明变量直接成为全局）；[[web-nodejs-n8n-with-scope-constructor-ast-bypass-cve-2026-1470]]（with(function(){}) 作用域链 + 裸 constructor 绕过 AST 黑名单的沙箱逃逸实例）；[[web-nodejs-prototype-pollution-undeclared-identifier-function-rce]]（标识符解析沿原型链落到全局对象上的属性）。
- 边界：严格模式/ES module 下 `with` 直接语法错误；对象始终具备目标属性时赋值落在对象上；现代代码规范（ESLint no-with）基本消除此类问题。

## 检测与防御

- 检测：代码审计检索 `with (` 用法与属性缺失分支；前端监控 `window.location` 被 `javascript:` 赋值；CSP 报告内联脚本执行。
- 防御：禁用 `with`（严格模式 + ESLint no-with）；用显式对象字段赋值替代；对 hash/search 输入做协议白名单校验；对敏感全局名（location、name、top）做防护性检查。
