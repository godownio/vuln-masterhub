---
id: web-generic-xss-client-prototype-pollution-normalization-bypass
title: 客户端原型污染黑名单归一化绕过：先查后剥离 [] 的解析器用 __pro[]to__ 还原 __proto__ 污染原型触发 DOM XSS
type: scenario
domain: web
path: web/generic/xss
technique: client-prototype-pollution-key-normalization-bypass
tags:
- web
- xss
- prototype-pollution
- client-side
- filter-bypass
- normalization
- dom-xss
- query-parser
cve: []
affected_versions: Jira Service Management 4.16.0、4.18.0
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1160
  verified_at: '2026-12-13T13:43:25+08:00'
  notes: 已对照原文与7张图片核对：__pro[]to__ 先黑名单后剥离[]归一化的绕过与 backbone.queryparams 代码片段一致，affected_versions 按原文 Jira Service Management 4.16.0 与 4.18.0 标注；7图为控制台基础演示无利用截图，confidence medium 合理
url: /docs/web/generic/xss/web-generic-xss-client-prototype-pollution-normalization-bypass/
draft: false
kb_aliases:
- __pro[]to__ 绕过
- 原型污染黑名单归一化绕过
- backbone.queryparams 原型污染
- 客户端原型链污染 XSS
- __proto__ 过滤绕过
- 参数解析器先查后归一化
---

## 一句话结论

当客户端参数解析库先用**原始键名**匹配黑名单拦截 `__proto__`/`constructor`/`prototype`，之后又在赋值函数里删除键名中的 `[]`/`%5B%5D` 并按 `.` 拆分时，键名 `__pro[]to__` 能通过黑名单检查、归一化后变成 `__proto__` 写入共享原型；攻击者借此向 `Object.prototype` 注入 `onmousemove`、`src`/`onerror` 等继承属性，页面把继承属性当作配置或事件处理器消费时触发 DOM XSS。

## 原理

- **check-then-normalize 顺序缺陷**：解析流程先遍历查询串，命中修复逻辑时按原始参数名做字面量比较：`if (name == '__proto__' || name == 'constructor' || name == 'prototype') return;`；通过检查后调用 `_setParamValue(name, value, data)`，其中先执行 `key = key.replace('[]',''); key = key.replace('%5B%5D','');`，再 `key.split('.')` 逐级写入对象。
- **为什么能绕过**：黑名单看到的字符串是 `__pro[]to__`，不等于 `__proto__`，直接放行；归一化阶段删除 `[]` 后得到 `__proto__`，`split('.')` 也把它当作合法的一段路径，最终赋值落到 `data['__proto__']`（即对象的原型），等价于向 `Object.prototype` 写属性。安全校验检查的是“未规范化输入”，实际使用的是“规范化结果”，这是与 PHP/Java 参数解析归一化差异同类的经典缺陷。
- **层级与载荷**：参数名用点号编码层级，如 `__pro[]to__.div=<img src onerror=...>` 归一化后为 `__proto__.div`，把 HTML 写进 `Object.prototype.div`；页面模板/脚本若把继承属性当配置项渲染或拼进 DOM，即执行脚本。
- **事件属性变体**：`__proto__.onmousemove=alert(1)//` 把事件处理器写到所有对象的继承属性上，页面将继承属性映射为 DOM 事件处理时执行。
- **修复为何被再次绕过**：初始修复只在解析入口加了三字面量比较，未考虑同一库后面还会剥离 `[]`/`%5B%5D` 并拆分点号；4.18.0 即是对该黑名单修复的绕过。
- **为什么参数名写法有效**：`[]`、`.` 等层级语法不是 JavaScript 语言提供的，而是应用/库自定义的解析约定；攻击者按库的归一化规则构造键名即可。

## 触发条件

- 客户端通过 query/hash 解析参数并写入对象（deparam、backbone.queryparams 类库），且存在“先按原始键名做黑名单、后做 `[]` 剥离/点号拆分”的顺序。
- 解析结果被递归合并/赋值到普通对象，危险键最终以 `__proto__` 路径进入 `Object.prototype`。
- 页面后续存在消费被污染属性的 DOM sink（配置渲染、属性映射、事件处理器），或 JavaScript gadget 读取继承键。
- CSP 未禁止内联事件脚本（若通过 `onerror`/`onmousemove` 等事件属性触发）。

## 利用步骤

1. 确认页面使用的参数解析库与版本，先在 URL 中测试 `?__proto__[x]=1`、`?__proto__.x=1` 是否被拦截。
2. 被拦截时改用归一化变体：`__pro[]to__.key=value`（或 `%5B%5D` 编码），使原始键名不等于黑名单字面量。
3. 用点号表达层级，把目标属性写到原型上：`?__pro[]to__.div=<img src onerror=alert(1)>`。
4. 在页面控制台执行 `Object.prototype.div` 验证污染是否生效；再观察页面渲染/事件路径是否消费该属性。
5. 事件处理器路线：`?__proto__.onmousemove=alert(1)//&__proto__.onmousemove=1`（原文载荷），移动鼠标触发。
6. 若目标对 `[]` 过滤，尝试 `%5B%5D`、拼接多层键、点号与括号混合等写法。

## PoC

原文描述的客户端载荷形态（目标为使用 backbone.queryparams 的注册/客服页面）：

```text
# 直接污染原型属性与事件处理器
https://target/servicedesk/customer/user/signup?__proto__.id=xxx&__proto__.id=xxx&__proto__.isFresh=xxx&__proto__.onmousemove=alert(1)//&__proto__.onmousemove=1

# 归一化绕过：__pro[]to__ 通过黑名单，剥离 [] 后成为 __proto__
https://target:8080/servicedesk/customer/user/signup?__pro[]to__.div=1&__pro[]to__.div=<img src onerror=alert(/xss/)>&__pro[]to__.div=1
```

验证污染（浏览器控制台）：

```javascript
Object.prototype.div      // 应输出注入的 HTML 字符串
Object.prototype.onmousemove
```

说明：`[]`/`.` 层级语义由应用解析器定义，不同库的归一化规则（删除哪些字符、按什么拆分）决定可用的变体。

## 变体与关联

- 变体：`constructor[prototype]` 路径——当 `__proto__` 被拦而 `constructor`/`prototype` 未全拦时，用 `a[constructor][prototype][onerror]=alert(1)` 直达共享原型（客户端 canJS-deparam 案例即此形态）；通用原理见 [[web-nodejs-prototype-pollution-filter-bypass]]。
- 变体：`%5B%5D` 编码、多层嵌套键、点号与括号混用；把 payload 拆在多个同名参数中等。
- 关联：污染属性被库消费形成 XSS 的 gadget 见 [[web-generic-xss-client-prototype-pollution-library-wrapmap-gadget]]（jQuery/Zepto/Sprint）；客户端 deparam 库本身成为污染源（如 CVE-2021-20087 jQuery-deparam 把任意键值对写入对象）。
- 边界：解析器改为先归一化再校验、使用 `Object.create(null)`/`Map` 作为容器、或禁止原型键时失效；严格 CSP 会阻断事件属性执行（但若污染的是 `src`/脚本类 gadget 仍可能生效）。

## 检测与防御

- 修复：在归一化之后、对所有层级的键做规范化校验（统一解码 `%5B%5D`、去除 `[]`、拆分点号后再比较），拒绝 `__proto__`/`constructor`/`prototype`；用 `Object.create(null)`/`Map` 承载解析结果；升级修复版本的解析库。
- 检测：请求参数名中出现 `__pro[]to__`、`%5B%5D`、`__proto__`、`constructor`、`prototype` 的拆分/编码变体；同一参数名重复出现且值含 HTML/事件处理器；客户端监控对 `Object.prototype` 的危险写入与异常继承事件属性。
- 审计：定位“黑名单检查位置”与“键名归一化位置”的先后关系，这是判断能否绕过的核心；只查字面量、不处理编码与层级拆分的过滤视为不完整。
