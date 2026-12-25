---
id: ctf-web-bot-screenshot-data-url-host-filter-bypass-iframe-negative-top
title: 'bot 截屏题：data: URL 的 host 为空串绕过 host/includes 过滤并可自带标签 XSS，再用 iframe top:-1500px + height:10000 把视口外内容移进截屏范围'
type: scenario
domain: ctf
path: ctf/web
technique: bot-screenshot-data-url-host-filter-bypass-iframe-negative-top
tags:
- ctf
- web
- xss
- bot
- screenshot
- data-url
- iframe
- filter-bypass
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1391
  verified_at: '2026-12-19T18:49:59+08:00'
  notes: 已对照原文及图07/08 核对：pug 模板注入读 process.env.FLAGFILENAME 得随机 .txt 名、文件需本地(bot)读取、提交 URL 的 host 过滤用 data 协议使 host 为空串(includes 为真)绕过、data:text/html 内嵌 iframe style top:-1500px height=10000 把底部 flag 移入截屏范围；payload 与原文一致，图08 截屏可见底部 flag。dedup 无重复。
url: /docs/ctf/web/ctf-web-bot-screenshot-data-url-host-filter-bypass-iframe-negative-top/
draft: false
kb_aliases:
- data: URL 绕过 host 过滤
- bot 截屏 host 过滤绕过
- host 为空串 includes 为真
- iframe top:-1500 截屏
- 截屏读视口外内容
- data:text/html XSS bot
---

## 一句话结论

“提交 URL 给 bot 截屏”的接口对 URL 的 host 做了 `includes` 类过滤；用 `data:text/html,...` 提交时 URL 解析出的 host 为空串，原文称此时 `includes` 为真被放行，而且 data: 页面内容完全由攻击者控制（可直接写任意标签/JS）。截屏只覆盖视口，当目标文本在页面底部看不到时，在 data: 页面里嵌一个 iframe 并给它 `position:absolute; top:-1500px; height:10000`，把原本在截图范围之外的内容整体上移进截图。

## 原理

- bot 截屏服务通常校验提交的 URL（限制 host/协议）；原文的校验是 host 相关的 includes 判断。对 `data:` 协议 URL，解析出的 host 为空字符串，原文实测「用 data 协议绕过，使 host 为空串，includes 为真」→ 过滤放行；同时 `data:text/html,...` 的正文就是攻击者给的 HTML，等于一个自带 XSS 的页面（可直接插 `<iframe>` 等标签）。
- 截屏只有视口大小：目标文本（flag）在页面很靠下的位置，直接截屏看不到 → 在 data: 页面里放 iframe 并把 iframe 内容整体上移：`style='position:absolute;left:0;top:-1500px;background:white;' width=100% height=10000`，如此原本在下方约 1500px 的内容进入截图范围。
- 原文获取文件名的方式：pug 模板注入（原文称只允许字母数字和点，但 `process` 对象可读）直接读 `process.env.FLAGFILENAME` 得到随机 .txt 文件名，并确认读取该文件需要本地（bot）环境 → 于是把地址填进 iframe 的 src 交给 bot 截图。

## 触发条件

- 有“提交 URL → bot 访问并截图”的接口，其 URL 过滤对 host 用 includes/子串判断（对空 host 判真）。
- bot 浏览器允许 `data:` 顶层导航（可直接提交 data URL）。
- 目标内容需要从浏览器本地视角加载，且位于截图视口之外（或需真实浏览器渲染）。

## 利用步骤

1. 摸清接口的 URL 校验方式（原文：host 的 includes 过滤，data 协议 host 为空串通过）。
2. 找到用真实浏览器才能读的目标（原文经 pug 模板注入读 `process.env.FLAGFILENAME` 拿到随机文件名）。
3. 构造 data: 页面：`data:text/html,<iframe style='position:absolute;left:0;top:-1500px;background:white;' width=100% height=10000 src="目标文本地址"></iframe>`。
4. 提交给截屏 bot → bot 打开 data 页面 → 截图里出现被上移的文本内容 → 读 flag。

## PoC

```text
data:text/html,<iframe style='position:absolute;left:0;top:-1500px;background:white;' width=100% height=10000 src="flag.txt 地址"></iframe>
```

## 变体与关联

- data: 页面里还能直接写 JS 执行 XSS；把 iframe 负偏移换成其他定位（transform: translateY(-1500px)、超大 body 高度 + 滚动等）同理。
- 相关 bot 题卡：`[[ctf-web-bot-urlblocklist-backslash-path-encoded-param-bypass]]`（URL blocklist 绕过）、`[[ctf-web-bot-report-javascript-scheme-xss-exfil]]`（javascript: scheme 打 bot 回传）。
- host 校验若改为精确解析比对或白名单协议，data: 旁路即失效。

## 检测与防御

- 防御：提交 URL 用 URL 解析后**协议白名单**（只许 http/https）+ host 精确比对（不是 includes）；禁 `data:`/`file:`/`javascript:`；bot 页面加 CSP（frame-src/script-src）并限制 iframe 到允许域；敏感文件只由服务端校验而非靠“本地访问”隐式信任。
- 检测：提交记录里出现 `data:text/html`、`<iframe`、负 `top`/超大高度的样式。
