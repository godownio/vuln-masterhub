---
id: web-generic-xss-quote-strip-after-keyword-replace-rejoin
title: 过滤顺序缺陷：先 replace(prompt→alert) 再删单引号，prom'pt(1) 在引号被删后重新拼回 prompt(1)
type: scenario
domain: web
path: web/generic/xss
technique: keyword-replace-before-quote-strip-rejoin
tags:
- xss
- filter-bypass
- filter-order
- quote-strip
- keyword-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1343
  verified_at: '2026-12-17T03:29:24+08:00'
  notes: 已对照原文代码与 payload 核对：encodeURIComponent 后 replace(/prompt/g,alert) 再 replace(单引号为空)、payload prom 加单引号 pt(1) 拼回 prompt(1) 输出进 script，与原文一致；反向顺序（先删引号再替换）与 toString 进制还原等关联思路已在变体与关联中表述。原文未写受影响版本，未设 affected_versions 正确。无来源字段，无平台/赛事名。
url: /docs/web/generic/xss/web-generic-xss-quote-strip-after-keyword-replace-rejoin/
draft: false
kb_aliases:
- 删引号 拼接 绕过关键字替换
- prom'pt(1)
- 关键字替换 过滤顺序 绕过
- encodeURIComponent 单引号 拼接
- 先替换后删字符 绕过
---

## 一句话结论

当代码先 `input.replace(/prompt/g, 'alert')` 把关键字替换掉、之后才 `replace(/'/g, '')` 删单引号时，两者顺序给了一个绕过口：`prom'pt(1)` 在关键字替换阶段不含子串 `prompt`（被 `'` 拆开），随后引号被删又拼回 `prompt(1)`，原样输出进 `<script>` 即可执行。通用规律是——**任何「先做关键字替换或黑名单检测、再删某字符」的过滤器，都可以用这个将被删除的字符把关键字拆开**。

## 原理

- **过滤代码的顺序**（例）：
  ```js
  input = encodeURIComponent(input).replace(/prompt/g, 'alert');
  input = input.replace(/'/g, '');
  return '<script>' + input + '</script>';
  ```
- **关键字替换先于引号删除**：`prom'pt(1)` 在第一步只被 `encodeURIComponent` 处理——`encodeURIComponent` 不编码 `'`（`'` 属于不转义字符），字符串仍是 `prom'pt(1)`，其中没有连续的 `prompt`，正则不替换；第二步删掉 `'` 后变成 `prompt(1)`，关键字在检测之后才被拼出来。
- **结果**：`<script>prompt(1)</script>` 直接执行。
- **通用性**：被删字符不限于 `'`，任何之后会被删除/替换成空或被实体解码回来的字符（空白、注释片段、`\`、`%` 等）都能插进关键字中间实现「检测时分开、执行时拼合」。

## 触发条件

- 过滤器先做关键字黑名单/替换、后做字符删除（或多次处理顺序可被利用）。
- 被删除的字符在关键字中插入后不影响最终 JS 语义（`prom'pt(1)`、`al'ert(1)` 等）。
- 输出在 `<script>` 上下文（或属性/事件里）且编码后字符形态不变（`encodeURIComponent` 不改 `'`）。

## 利用步骤

1. 阅读过滤顺序：确认 `replace(/prompt/g, ...)` 在前、`replace(/'/g, '')` 在后。
2. 在关键字中间插入会被删掉的字符：`prom'pt(1)`。
3. 确认 `encodeURIComponent` 等前置编码不会改变 `'`（`encodeURIComponent("'") === "'"`）。
4. 提交后输出 `<script>prompt(1)</script>`，括号和数字未被过滤，直接执行。

## PoC

```js
// 过滤逻辑
input = encodeURIComponent(input).replace(/prompt/g, 'alert');
input = input.replace(/'/g, '');
return '<script>' + input + '</script>';
```

```text
payload: prom'pt(1)

// 步骤1: encodeURIComponent -> prom'pt(1)  （单引号不编码）
// 步骤2: replace(/prompt/g,'alert') -> 不变（不含连续 prompt）
// 步骤3: replace(/'/g,'') -> prompt(1)
// 输出: <script>prompt(1)</script>
```

## 变体与关联

- 变体：`al'ert(1)` 或 `ale'rt(1)` 绕过删 `'` 的顺序；若删的是空格则 `prom pt(1)`；双引号/反斜杠同理；替换 `alert`→`prompt` 时用 `al'ert` 反着钻。
- 关联：[[web-generic-xss-keyword-tag-split-blacklist-order]]（先黑名单后去标签的拆分重组）、[[web-generic-xss-eval-blacklist-length-filter-bypass]]（`prompt` 被替换时用 `toString(30)` 构造）、[[web-generic-xss-js-global-object-bracket-property-comment-concat-bypass]]（注释拼接绕关键字）。
- 边界：若过滤器先删引号再替换关键字（正确顺序）则失效；若 `'` 被编码（如 `encodeURIComponent` 换成 `escape` 会把 `'` 编码为 `%27`）则需换字符。

## 检测与防御

- 防御：过滤顺序改为「先做所有规范化/删除，再做关键字检测（或直接输出编码）」；根本解法是对输出做上下文相关的 HTML/JS 编码，而不是黑名单替换。
- 检测：代码审计中 grep 相邻的 `replace(...关键字...)` 与 `replace(...字符..., '')` 调用，检查顺序；对 `prom'pt`、`al'ert` 一类拆开的关键字做告警。
