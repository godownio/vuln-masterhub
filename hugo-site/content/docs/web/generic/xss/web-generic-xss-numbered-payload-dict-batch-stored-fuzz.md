---
id: web-generic-xss-numbered-payload-dict-batch-stored-fuzz
title: 存储型 XSS 编号化 payload 字典批量盲测：整份字典一次注入，按弹窗 alert 编号反查命中 payload
type: scenario
domain: web
path: web/generic/xss
technique: xss-numbered-payload-dict-batch-fuzz
tags:
- xss
- stored-xss
- fuzz
- payload
- wordlist
- testing-methodology
- web
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1328
  verified_at: '2026-12-16T17:30:06+08:00'
  notes: 已对照原文核对（content.md 全文 + 10 张图，含 easyXssPayload 编号字典截图、网页邮箱 <html> 模式切换、粘贴后弹窗 1075 定位、彩蛋 alert(1) 三张打码弹窗）：编号化 payload 字典整段注入+按 alert 编号反查的流程与原文一致；原文无受影响版本、无 CVE，未设 affected_versions；PoC 为手工流程与字典片段，符合原文形态。
url: /docs/web/generic/xss/web-generic-xss-numbered-payload-dict-batch-stored-fuzz/
draft: false
kb_aliases:
- XSS Fuzz
- 存储型 XSS 批量测试
- 编号 payload 字典
- alert 编号定位 payload
- XSS 字典盲测
- easyXssPayload
---

## 一句话结论

面对有过滤的存储型 XSS 输入点，与其逐字符 fuzz 后再手工拼 payload，不如把一份“每条 payload 的 alert 编号各不相同”的 payload 字典（如 easyXssPayload，1699 行、alert(1)…alert(N) 编号唯一）整段批量插入，观察页面弹窗里出现的编号，再回字典里按编号反查，就能直接定位是哪条 payload 生效；富文本编辑器需先切回非 HTML 编辑模式避免原有标签干扰。

## 原理

- **痛点**：存储型 XSS 的输入处（邮件正文、留言、BBS、在线客服、投稿、新建 xxx 等）会保存用户输入并再次渲染。常规 fuzz 只能测出哪些字符被过滤，再据此拼出有效 payload 需要经验、耗时。
- **编号字典法**：预先准备涵盖各种标签触发、属性事件、大小写混写、HTML 实体/编码绕过等的 payload 列表，每条 payload 的 JS 统一用 `alert(N)` 且 **N 唯一**（原文 easyXssPayload 共 1699 行/104 KB，如 `<script\x20type="text/javascript">javascript:alert(1);</script>`、`<img src=10 href=10 onerror="javascript:alert(10)"></img>`、`<svg onResize svg onResize="javascript:alert(17)"></svg>` … `<script>alert(1085)</script>`）。把整份字典粘进可存储字段并提交，服务端渲染时只要任意一条 payload 被执行，弹出的数字 N 就唯一对应字典里的那一条，直接定位。
- **为什么可行**：blog/邮箱类页面会把用户内容原样渲染到 HTML，过滤通常只按黑名单/正则删掉部分片段；只要字典里有一条恰好逃逸了该上下文的过滤，就会弹窗。积木式“预先备好大量 payload、批量插入、观察反应、定位有效 payload”把“构造”变成“检索”。
- **编辑模式**：网页邮箱等富文本编辑器要先从 HTML 模式切回普通/纯文本编辑（原文点击 `<html>` 切换按钮），避免编辑器自动插入的标签干扰 payload 拼接。
- **边界**：这种方式挖掘存储型 XSS 的速度胜过用工具扫、人工绕过，但难以尝试真正新颖的绕过手法，字典也需要经常更新保证时效性；若页面把整段输入拦截/整体转义，则全部 payload 均不生效。

## 触发条件

- 目标存在会回显/渲染用户输入的存储型输入点（留言、邮件、BBS、在线客服、投稿、新建等）。
- 输出端未对输入整体做安全转义，过滤采用不完整的黑名单/正则，允许字典中至少一条 payload 逃逸。
- 输入字段长度足以容纳字典（可整段或分段投递）。
- 测试者能看到执行结果（弹窗数字或等价的可观察回显）。

## 利用步骤

1. 准备编号化 payload 字典：每条 payload 用唯一的 `alert(N)` 编号（如 easyXssPayload 文本）。
2. 找到存储型输入点；若为富文本编辑器，先切换到非 HTML 编辑模式（原文受测网页邮箱点击 `<html>` 开关）。
3. 把整段字典粘贴到可存储字段（如邮件正文）并提交保存/发送。
4. 打开会渲染该内容的页面（收件箱/详情页等），观察弹窗显示的编号 N。
5. 在字典里搜索 `alert(N)`，即得到命中的 payload；随后可针对该上下文精简、变形或替换为利用载荷。
6. 可换其他输入点/分段重复；原文“彩蛋”还给出了在其它站点看到存储型 `alert(1)` 弹窗的案例。

## PoC

无代码 PoC（原文为手工流程 + payload 字典）。字典样例（原文截取）：

```text
<script\x20type="text/javascript">javascript:alert(1);</script>
<script\x3Etype="text/javascript">javascript:alert(2);</script>
<img src=10 href=10 onerror="javascript:alert(10)"></img>
<svg onResize svg onResize="javascript:alert(17)"></svg>
<audio src=11 href=11 onerror="javascript:alert(11)"></audio>
<video src=12 href=12 onerror="javascript:alert(12)"></video>
...
<script>alert(1085)</script>
"><scRiPt>alert(1076);</scRiPt>
```

手动流程（原文）：

```text
1) 打开存储型输入点（例：企业邮箱写信页）
2) 编辑器切到非 HTML 模式（点击 <html> 开关）
3) 粘贴全部 payload 行，发送/保存
4) 页面弹出 alert(1075)（或 1076 等编号）
5) 在字典中定位该编号对应的 payload，即为有效 payload
```

## 变体与关联

- 编号思路可迁移：无弹窗环境把 `alert(N)` 换成 `console.log(N)`、写 DOM 标记或回连带 N 的请求，即可自动化区分命中项。
- 字典跑完仍无弹窗时说明过滤更严，需转按标签/属性/事件/编码维度继续 fuzz（见 `web-generic-xss-waf-component-fuzz-uncommon-tags-js-escape`、`web-generic-xss-waf-cold-event-comma-operator-truncation`）。
- 局限：只能命中字典已有绕过；payload 字典需长期维护时效性。

## 检测与防御

- 防御：输出端按上下文做 HTML 转义（HTML 实体编码），配合 CSP 限制脚本执行；富文本用白名单净化。
- 检测：输入中出现连续大量 payload 特征行（多行 `<script`、`onerror=`、`onload=`、`javascript:alert(`、编码混写）可作为 XSS 字典扫描行为特征；WAF 可对批量 payload 模式告警/拦截。
- 测试视角：该法只适合快速筛选（先定位一条可用 payload），之后仍需按上下文做针对性构造与验证。
