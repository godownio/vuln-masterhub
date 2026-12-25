---
id: web-generic-xss-json-eval-regex-valueof-self-function-call
title: JSON-eval 安全正则绕过：self 属性赋值 valueOf，eval 求值与字符串拼接两次隐式调用触发函数
type: scenario
domain: web
path: web/generic/xss
technique: json-eval-regex-valueof-implicit-call
tags:
- xss
- javascript
- eval
- json
- valueof
- prototype
- type-coercion
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: verifier-V1310
  verified_at: '2026-12-15T20:58:52+08:00'
  notes: "已对照原文 RFC4627 题核对：白名单正则 /[^,:{}\\[\\]0-9.\\-+Eaeflnr-u \n\r\t]/ 剥离字符串后仍放行 self、self[\"函数名\"] 字符串内不受检、{\"valueOf\":self[...]}+0,{...} 在 eval 与 ''+val 两次隐式 valueOf 调用 alert(0)/alert(1)（图 18/19 控制台 Alert: 0）均与原文一致；无版本声明；无未验证点"
url: /docs/web/generic/xss/web-generic-xss-json-eval-regex-valueof-self-function-call/
draft: false
kb_aliases:
- RFC4627 eval 绕过
- valueOf 隐式调用
- JSON 白名单正则绕过
- eval JSON valueOf self
- 对象相加触发 valueOf
---

## 一句话结论

“字符串外只含 JSON token 字符就可安全 `eval('('+text+')')`”的 RFC4627 式检查不成立：其白名单字符类 `[^,:{}\[\]0-9.\-+Eaeflnr-u \n\r\t]` 仍放行 `self` 等标识符字母，且引号内字符串完全不受检查；提交 `{"valueOf":self["函数名"]}+0,{"valueOf":self["函数名"]}`，eval 求值时对象 `+0` 触发 `valueOf`、随后 `''+val` 字符串化再触发一次 `valueOf`，两次隐式调用执行全局函数（示例函数 `alert(i++)` 第二次即 alert(1)）。

## 原理

- **被绕过的校验代码**：
  ```js
  if (! (/[^,:{}\[\]0-9.\-+Eaeflnr-u \n\r\t]/.test(text.replace(/"(\\.|[^"\\])*"/g, '')))) {
      var val = eval('(' + text + ')');
      console.log('' + val);
  }
  ```
  先用正则剥掉所有双引号字符串字面量，再检查剩余字符是否都在 JSON token 字符集内（注释自称 RFC4627 的安全 JSON eval 条件）。字符集范围 `Eaeflnr-u` 包含 a、e、f、l、n、r、s、t、u 等字母，恰好允许标识符 `self`。
- **字符串内容不受检**：`self["任意函数名"]` 的函数名写在双引号里，剥离字符串后正则看不到，任意全局函数（`window.the_easy_but_expensive_way_out = function(){ alert(i++) }` 这种挂在 window 上的回调）都能被引用。
- **隐式转换触发的执行面**：eval 的表达式 `{"valueOf":self["fn"]}+0,{...}` 中，对象参与 `+` 运算会调用自身 `valueOf` 属性指向的函数（ToPrimitive）；返回 `undefined` 后结果为 NaN 并继续计算逗号表达式。整个 eval 结果赋给 `val` 后，`console.log('' + val)` 再做字符串拼接，再次对对象调用 `valueOf`。于是目标函数被调用两次（第一次 alert(0)，第二次 alert(1)）。
- **本质**：所谓“JSON 文本可安全 eval”的假设只考虑词法字符集，忽略了 JS 语义——对象字面量在运算/字符串化时会触发可被攻击者赋值的 `valueOf`/`toString` 方法；即便把非法字符挡死，隐式类型转换仍可驱动函数调用。

## 触发条件

- 代码用“剥离字符串后的白名单字符正则 + `eval('(' + text + ')')`”解析 JSON 文本（旧式 JSON.parse polyfill、配置解析、JSONP 数据校验）。
- 全局存在名字在字符串内可任意引用、调用会产生敏感行为（alert、跳转、改写 DOM、发请求）的函数/回调对象。
- 正则允许标识符字母（如 self/this/window）且不限制原型方法名。
- 用户输入可进入该 eval 分支（非白名单直接拒绝的路径需先满足正则）。

## 利用步骤

1. 确认输入走该 eval 分支，并观察环境里可调用的全局函数名（示例 `the_easy_but_expensive_way_out`）。
2. 构造表达式对象：`{"valueOf":self["函数名"]}`，利用字符串内的函数名绕开字符检查，`self` 满足字符集。
3. 让对象出现在算术运算中触发第一次 valueOf：`{...}+0`；再让 eval 结果（第二个对象）被 `'' + val` 拼接触发第二次 valueOf（或让函数只需一次调用，则一个对象即可）。
4. 提交完整 payload：`{"valueOf":self["函数名"]}+0,{"valueOf":self["函数名"]}` → console 输出 Alert: 0 即是第一次命中，第二次为 alert(1)。

## PoC

```
{"valueOf":self["the_easy_but_expensive_way_out"]}+0,{"valueOf":self["the_easy_but_expensive_way_out"]}
```

（示例中 `self['the_easy_but_expensive_way_out']` 即 `window` 上的 `alert(i++)` 函数：eval 求值 `+0` 触发一次 alert(0)，`''+val` 触发第二次 alert(1)。）

## 变体与关联

- 字符串外的白名单若放行 `constructor`/`__proto__` 等标识符，还可构造更直接的调用；`toString` 同样可被赋值触发。
- 与“客户端 JSON 合并原型污染 + 替换模式 injection”等卡不同：本卡是 JSON 文本直接进 eval 时的正则+类型转换绕过。
- 防御方向：任何“白名单正则 + eval”都不可作为安全边界，JSON 解析必须用 `JSON.parse`（不会执行 valueOf）。

## 检测与防御

- 不要用 eval 解析 JSON：使用 `JSON.parse(text)`；若需校验，用 JSON.parse 后的结构 schema 校验（Ajv 等）。
- 若遗留代码必须用正则（不推荐）：同时禁止标识符（只允许数字/字符串/JSON 标点），但这只是补丁，根本还是换解析器。
- 检测：反射参数含 `valueOf`/`self[`/`+0,` 等 JSON 运算表达式；对 eval 类接口做输入来源白名单与 CSP。

