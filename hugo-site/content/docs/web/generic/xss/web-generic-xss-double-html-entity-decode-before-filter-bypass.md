---
id: web-generic-xss-double-html-entity-decode-before-filter-bypass
title: 输入在过滤前被 HTML 解码一次：单次实体编码被还原命中 javascript 黑名单，二次 HTML 实体编码在评论区绕过并存储型执行
type: scenario
domain: web
path: web/generic/xss
technique: double-html-entity-encode-after-one-decode-pass
tags:
- web
- xss
- stored-xss
- filter-bypass
- html-entity
- double-encoding
- iframe
- javascript-scheme
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-22'
updated: '2026-11-22'
verification:
  verified_by: verifier-V1009
  verified_at: '2026-11-22T22:54:07+08:00'
  notes: '已对照原文全文与图01-08核对：输入在提交前已被 wangEditor 预览/序列化链路 HTML 解码一次（图06）、单层实体编码被还原后 javascript/script 被关键字过滤删成 .:%3C.%3Ealert(1)…（图03/05）、二次整段 src 实体编码提交前仍为实体（图07）、提交后源码还原为 javascript:%3Cscript%3Ealert(1)%3C%2Fscript%3E（图08）均与原文一致。原文未给站点/组件版本，affected_versions 留空正确。关联的四张卡均存在。未验证点：未在真实站点复现；原文截图未直接展示 alert 弹窗，存储型 XSS 结论按图08还原的 javascript: iframe 推断。dedup 与 srcdoc/通用编码绕过卡非同一链，独立保留。'
url: /docs/web/generic/xss/web-generic-xss-double-html-entity-decode-before-filter-bypass/
draft: false
kb_aliases:
- 二次 HTML 编码绕过 XSS
- 双重 HTML 实体编码
- 评论区 iframe javascript XSS
- wangEditor 存储型 XSS
- 解码一次后再过滤绕过
---

## 一句话结论

评论框/富文本编辑器会把输入先做一次 HTML 实体解码再提交，服务端黑名单过滤看到的已是解码后的字符串；因此单次 HTML 实体编码的 `javascript:` 会被还原并命中 `javascript`/`script` 关键字过滤，而把整个 `src` 值再做一层 HTML 实体编码后，第一次解码后过滤器看到的仍是 `j&#x61;vasc&#x72;ipt:...`（不含完整关键字），内容入库后浏览器渲染时再解码还原成 `javascript:`，iframe 内执行 `<script>alert(1)</script>` 形成存储型 XSS。

## 原理

- **解码发生在过滤之前**：文章的评论区使用 contenteditable 富文本编辑器（wangEditor），在预览/序列化提交时浏览器已把输入中的 HTML 实体解码一次；抓包看到的是解码后的 HTML，而不是页面里看到的实体文本。
- **单次实体编码必然失败**：攻击者先用 HTML 实体编码隐藏 `javascript:` 与 `<script>` 关键字（如 `j&#x61;vasc&#x72;ipt:'%3Cscript%3E...'`），但编辑器先解码，服务端过滤看到的就是完整 `javascript`/`script`，如图中过滤后只留下 `.:'%3C.%3Ealert(1)%3C%2F.%3E'`——关键字被删除，payload 被破坏。
- **二次编码形成“过滤时仍为实体”的状态**：把 `src` 的整个值（包括第一层实体里的 `&`）再 HTML 实体编码一次后，第一次解码只把外层实体还原成“单层实体字符串”`j&#x61;vasc&#x72;ipt:&#x25;&#x33;...`，服务端黑名单匹配不到 `javascript`/`script` 明文，内容通过并入库。
- **渲染时第二次解码还原**：页面输出该评论时，浏览器按 HTML 规则再次解码属性值，得到 `javascript:'%3Cscript%3Ealert(1)%3C%2Fscript%3E'`；`javascript:` 伪协议在 iframe 的上下文执行，其中的 `%3Cscript%3E...` 由 URL/JS 解析阶段解码为 `<script>alert(1)</script>` 并执行。
- **为什么用 iframe**：目标站点放行 `<iframe>` 标签（仅过滤 javascript/script 关键字），`src=javascript:` 提供了无需事件属性的执行入口；实体编码可省略分号（`&#x61` 等价 `&#x61;`），进一步规避按字符串匹配的规则。
- **本质**：过滤与浏览器解析之间多了一次解码，等价于强制攻击者多编码一层；“同一输入在不同阶段被解码几次”决定关键字过滤是否有效。

## 触发条件

- 评论/留言/富文本等用户可写入口，编辑或提交链路存在一次 HTML 实体解码（编辑器预览、序列化、后端 `html_entity_decode` 等）。
- 服务端对提交内容按关键字黑名单过滤（`javascript`、`script` 等），但允许 `<iframe>` 等可承载伪协议的标签。
- 过滤针对解码后的字符串执行，且没有对属性值再做规范化/白名单解析。
- 内容可存储并被其他用户/管理员浏览（存储型），或立即回显。

## 利用步骤

1. 找到评论入口，输入一个无害的 HTML 实体（如 `&lt;b&gt;x&lt;/b&gt;`），在提交前查看 DOM/抓包，确认内容是否已被解码一次。
2. 构造第一层 payload：`<iframe src="javascript:'%3Cscript%3Ealert(1)%3C%2Fscript%3E'"></iframe>`，并把 `javascript`/`script` 字母及 URL 编码部分写成 HTML 实体（如 `j&#x61;vasc&#x72;ipt:'&#x25;&#x33;...&#x27;`），确认这一层会被解码后命中过滤（图中被删成 `.:'%3C.%3E...`）。
3. 对整个 `src` 值再做一次 HTML 实体编码（把 `&` 也编码为 `&#x26;`/`&amp;`），得到二次编码 payload。
4. 提交评论；在页面源码中确认存储后的 iframe `src` 已还原为 `javascript:'%3Cscript%3E...'`，说明第二层解码发生在渲染阶段。
5. 访问评论所在页面/等待管理员查看，`alert(1)` 执行；将 payload 换成读取 Cookie/发起请求的代码完成利用。

## PoC

第一层（会被编辑器解码一次后被过滤）：

```html
<iframe src="j&#x61;vasc&#x72;ipt:'&#x25;&#x33;&#x43;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x25;&#x33;&#x45;&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;&#x25;&#x33;&#x43;&#x25;&#x32;&#x46;&#x73;&#x63;&#x72;&#x69;&#x70;&#x74;&#x25;&#x33;&#x45;'"></iframe>
```

二次编码（对整段 src 再实体编码一层，节选；每个字符如 `j` → `&#x6a;`、`&` → `&#x26;`）：

```html
<iframe src="&#x6a;&#x26;&#x23;&#x78;&#x36;&#x31;&#x76;&#x61;&#x73;&#x63;&#x26;&#x23;&#x78;&#x37;&#x32;&#x69;&#x70;&#x74;&#x3a;&#x27;&#x26;&#x23;&#x78;&#x32;&#x35;&#x3b;&#x26;&#x23;&#x78;&#x33;&#x33;&#x3b;...&#x27;"></iframe>
```

```text
提交后源码（图中）：
<iframe src="javascript:'%3Cscript%3Ealert(1)%3C%2Fscript%3E'">
→ iframe 文档创建，javascript: 协议内 URL 编码的 script 解码执行
```

## 变体与关联

- 变体：解码次数不同则编码层数不同——后端再 `html_entity_decode` 一次、或前端多次 `innerHTML` 赋值，都可能需要三层编码；用递增层数探测。
- 变体：入口从 `iframe src=javascript:` 换成 `srcdoc`、`href=javascript:`、`on*` 属性等同样在渲染时解码的属性；也可用 `data:text/html` iframe（注意不透明源限制，见 [[web-generic-xss-srcdoc-html-entity-keyword-filter-bypass]]）。
- 同族：[[web-generic-xss-filter-bypass-encoding-obfuscation]]（单次实体编码绕过关键字替换的通用手法；本卡强调“过滤前已有一次解码”导致必须二次编码）。
- 同族：[[web-generic-xss-decode-order-html-url-js-svg-entity]]（浏览器 HTML→URL→JS 三段解码顺序；本卡是“应用层额外一次解码”改变过滤结果）。
- 关联：[[web-generic-xss-jizhicms-article-title-entity-edit-redecode-stored]]（实体编码入库后被另一条写入路径二次解码恢复标签的存储型 XSS）。
- 同类观察点：任何“编辑器预览/序列化先解码、后端再过滤”的留言板、工单、富文本评论系统。

## 检测与防御

- 防御：过滤前先把输入解码到规范形态（实体解码 + URL 解码一次或按业务上限循环解码），再执行关键字检查；对属性值做语义白名单，而不是关键字黑名单。
- 防御：使用成熟的 HTML 净化器（DOMPurify 等）按标签/属性/协议白名单清洗，禁止 `iframe` 或至少禁止 `javascript:` 协议与事件属性。
- 防御：输出侧按上下文编码；评论渲染区加 CSP（禁止 inline script / 限制 frame-src），降低 XSS 影响。
- 检测：评论内容中出现多层 HTML 实体（`&#x26;#x`、`&amp;#`）、`javascript:` 的实体变体、`iframe src` 含 `%3Cscript%3E`；同一用户提交的评论在存储后与提交内容解码层级不一致。
- 检测：审计时对比“编辑器里看到的字符串 / 抓包提交的字符串 / 数据库存储的字符串 / 页面输出后的 DOM”四个阶段，定位解码发生在哪一步。
