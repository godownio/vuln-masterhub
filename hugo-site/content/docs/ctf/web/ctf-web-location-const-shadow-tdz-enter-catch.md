---
id: ctf-web-location-const-shadow-tdz-enter-catch
title: try 内 return location 短路下的注入：const 声明同名 location 制造 TDZ 错误进入 catch 执行注入表达式
type: scenario
domain: ctf
path: ctf/web
technique: const-location-shadow-tdz-enter-catch
tags:
- ctf
- web
- xss
- javascript
- scope
- shadowing
- tdz
- try-catch
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-14'
verification:
  verified_by: V1197
  verified_at: '2026-12-14T00:05:20+08:00'
  notes: 已对照原文代码与图片02-05核对，try内return location短路、解析错误不能进catch、注入const location制造TDZ使try抛错并在catch的alert(1)求值后抛错，payload alert(1);换行const location=1;与原文一致；比赛与题目名称未写入卡片
url: /docs/ctf/web/ctf-web-location-const-shadow-tdz-enter-catch/
draft: false
kb_aliases:
- location 变量遮蔽
- const location 进入 catch
- TDZ 错误绕过 return
- try return 短路绕过
- JS 作用域遮蔽 XSS
- 解析错误与运行时错误区别利用
---

## 一句话结论

当注入点位于 `try{ return location='/?...'; <注入> }catch(err){ return location='/?error='+<注入> }` 这类结构中，`try` 里的 `return location=...` 会短路后续注入；但注入 `alert(1);\nconst location=1;` 后，`const location` 在 try/catch 块内形成暂时性死区（TDZ）遮蔽全局 `location`，`return location = ...` 在 PutValue 时抛 ReferenceError 进入 catch，而 catch 的 `'/?error='+alert(1)` 会先求值右侧执行注入代码、再因同一 TDZ 赋值抛错——`alert(1)` 已执行，达成 XSS。

## 原理

- **return 短路**：`try` 块第一句 `return location = '/?i_said_no_xss_4_u_:)'` 会立即返回，后面的注入语句永远不可达；要执行注入代码，必须让这条 return 语句本身抛错并进入 catch。
- **解析错误 vs 运行时错误**：`try..catch` 只能捕获运行时错误（runtime error/exception）；注入不平衡的花括号等造成的是解析期错误（parse-time error），整段脚本直接不执行，无法进入 catch。因此不能用“制造语法错误”的办法。
- **const 遮蔽 + TDZ**：注入的 `const location=1;` 与 `location` 引用位于同一块作用域，`const` 声明会被提升到块顶并进入暂时性死区；块内任何对 `location` 的读取/赋值在初始化前都会抛 `ReferenceError: Cannot access 'location' before initialization`。
- **赋值求值顺序**：`location = '/?error=' + alert(1)` 先解析左侧引用、再求值右侧表达式、最后 PutValue；右侧 `'/?error='+alert(1)` 求值时先执行 `alert(1)`，随后 PutValue 命中 TDZ 抛错。因此在 catch 中 XSS 已达成，抛出的 ReferenceError 是否被捕获都不影响结果。
- **为什么 try 会进 catch**：`return location = '/?...'` 的 PutValue 同样命中 try 块的 TDZ 绑定，抛 ReferenceError，被同一 try 的 catch 捕获，从而把执行流引到含注入表达式的 catch 分支。
- **注入位置要求**：同一段注入代码会被原样回显到 try 与 catch 两处（题目模板如此），因此一个 payload 同时完成“让 try 抛错”和“在 catch 中执行”。

## 触发条件

- 服务端把可控输入原样嵌入 JS 代码的两个位置：一个在 `try` 中 `return location=...` 之后（不可达），一个在 `catch` 的表达式/字符串拼接中（可执行）。
- 输入过滤未拦截 `;`、换行、`const`、`=`、`alert` 等字符（例如只过滤了 `| / { }`）。
- 页面允许内联脚本执行（无 CSP），`alert`/任意 JS 可用。
- 目标浏览器支持 ES6 `const`/TDZ（现代浏览器均支持）。

## 利用步骤

1. 阅读回显模板，确认注入点在 `try` 与 `catch` 中的上下文与过滤字符集。
2. 先验证“语法错误不能进 catch”：注入不平衡括号观察页面直接失效；确认必须走运行时错误。
3. 构造 payload：先写要执行的代码，再声明 `const location=1;` 遮蔽全局 location；用换行分隔，例如 `alert(1);%0a+const+location=1;`（`+` 为空格）。
4. 发送请求，浏览器执行：try 的 `return location=...` 因 TDZ 抛错 → catch 中 `'/?error='+alert(1)` 先执行 alert → XSS 达成。

## PoC

```text
注入模板（服务端把 xss 原样回显两处）：
try{
    return location = '/?i_said_no_xss_4_u_:)';
    nodice=<xss>;
}catch(err){
    return location = '/?error='+<xss>;
}
```

```text
payload：xss=alert(1);%0a+const+location=1;
解码后注入内容：
alert(1);
 const location=1;
```

```javascript
// 展开后的关键语义
try {
  return location = '/?i_said_no_xss_4_u_:)'; // TDZ ReferenceError → 进入 catch
  nodice = alert(1);
  const location = 1;
} catch (err) {
  return location = '/?error=' + alert(1);    // 先执行 alert(1)，再因 TDZ 抛错
  const location = 1;
}
```

说明：原文实测 payload 在 Chrome 中成功弹窗（截图可见 `alert(1)` 弹出）。

## 变体与关联

- 变体：目标名换成其他全局敏感标识符（如 `name`、`top`）同样可用 TDZ 制造运行时错误；执行代码可换成 `fetch`、外带 Cookie 等。
- 变体：若 catch 中注入位于字符串字面量内，可用 `'+alert(1)+'` 闭合；若过滤引号则需换模板字符串或注释技巧。
- 关联：[[web-generic-xss-implicit-global-whitelist-bypass-window-open]]（同一“JS 变量作用域”主题：隐式全局导致校验失效）；[[web-generic-xss-with-scope-escalation-global-location]]（with 作用域链改写全局 location）。
- 边界：CSP 禁止内联脚本；服务端对输入做 HTML/JS 转义；注入点只出现在 try 内不可达位置；目标浏览器不支持 const/TDZ。

## 检测与防御

- 检测：请求参数中出现 `const`、`alert`、换行、`location` 等 JS 关键字；页面响应把同一参数回显到 script 上下文多处；CSP 报告内联脚本执行。
- 防御：不要把用户输入嵌入 `<script>`；必须输出时使用 JSON 编码 + 转义 `</script>`；对回显内容做上下文相关的 JS 字符串编码；部署 CSP 禁止 inline script；用 `let/const` 严格模式并不能阻止此技巧，根本仍是输出编码缺失。
