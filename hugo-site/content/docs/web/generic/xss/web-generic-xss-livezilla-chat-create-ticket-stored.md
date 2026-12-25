---
id: web-generic-xss-livezilla-chat-create-ticket-stored
title: LiveZilla 访客聊天消息存储型 XSS：管理员在聊天窗口 Create Ticket 时消息未转义渲染，8.0.1.1 补丁不完整至 8.0.1.2 以 htmlEntities 修复
type: scenario
domain: web
path: web/generic/xss
technique: livezilla-chat-create-ticket-stored-xss
tags:
- php
- livezilla
- xss
- stored
- chat
- admin-panel
- product
cve: []
severity: medium
confidence: medium
status: verified
affected_versions: LiveZilla Server before 8.0.1.2（8.0.1.0 及更低；8.0.1.1 补丁不完整）
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1287
  verified_at: '2026-12-15T05:25:10+08:00'
  notes: 已对照原文及 23 张图核对：图14 Guest 聊天消息 "><svg/onload=prompt(2)><、图15 管理面板访客会话 Create Ticket 菜单、图16 8.0.1.2 补丁 lzm_commonTools.htmlEntities(inputText) 均与原文一致；8.0.1.1 补丁不完整、至 8.0.1.2 修复与原文时间线一致。affected_versions 初稿 before 8.0.1.2（8.0.1.0 及更低；8.0.1.1 补丁不完整）与原文一致未改动；dedup rec=new，候选为其它产品客服消息存储型 XSS；无 sources 字段，路径合法。未验证点：PoC 未复跑。
url: /docs/web/generic/xss/web-generic-xss-livezilla-chat-create-ticket-stored/
draft: false
kb_aliases:
- LiveZilla XSS
- FG-VD-19-085
- LiveZilla 聊天 XSS
- chat.php Create Ticket XSS
- 访客聊天存储型 XSS
- Create Ticket 弹窗 XSS
---

## 一句话结论

LiveZilla Server 8.0.1.0 及更低的 Guest Live Chat 中，访客可在聊天消息里输入 XSS payload（如 `"><svg/onload=prompt(2)><`）；内容落库后被后台管理员在聊天窗口触发“Create Ticket”时，会在新的聊天记录弹窗中未经转义地渲染，从而在管理员浏览器执行任意 JS。8.0.1.1 的补丁不完整（可被额外 payload 绕过），8.0.1.2 才在渲染处用 `lzm_commonTools.htmlEntities()` 完成修复。

## 原理

- **攻击面是访客聊天窗口**：Guest Live Chat 不要求访客身份，聊天消息内容由攻击者完全控制；例子 payload 为 `"><svg/onload=prompt(2)><`（原文截图为聊天窗口内 Guest 消息 `"><svg/onload=prompt(2)><`）。
- **触发点在管理员侧**：管理员在管理面板查看访客会话，对该会话右键/菜单选 “Create Ticket（创建工单）”时，聊天内容被放进一个新的聊天记录弹出窗口展示，而渲染函数没有对消息文本做 HTML 实体转义 → payload 被当 HTML 解析执行（存储型 XSS 打管理员）。
- **补丁演进**：8.0.1.1 的过滤不完整（原文称通知厂商并提供了可绕过 8.0.1.1 补丁的额外 payload）；8.0.1.2 在渲染处调用 `lzm_commonTools.htmlEntities(inputText)`（补丁截图在 `HighlightSearchKey` 调用链附近可见）后修复。
- **为什么成立**：聊天内容跨信任边界（访客 → 管理员后台）传输并复用同一渲染函数，前端转移 HTML 时未做实体编码。

## 触发条件

- LiveZilla Server before 8.0.1.2（8.0.1.0 及更低；8.0.1.1 仍可绕）。
- 目标开启 Guest Live Chat 且可匿名发起会话。
- 管理员会查看该聊天并在聊天窗口执行 Create Ticket（或查看对应消息历史弹窗）。

## 利用步骤

1. 打开目标站点的 Guest Live Chat 窗口。
2. 作为访客发送 XSS payload：`"><svg/onload=prompt(2)><`。
3. 管理员在后台会话窗口看到该消息；当其对该访客会话执行 Create Ticket 时，聊天内容被渲染进新的聊天记录弹窗，JS 在管理员浏览器执行。
4. 将 `prompt(2)` 换成窃取会话 cookie/发起后台操作等的 JS 即形成对管理员的攻击。
5. 修复验证：8.0.1.2 对输出做 htmlEntities，payload 只显示为文本。

## PoC

```text
"><svg/onload=prompt(2)><
```

发送位置：Guest Live Chat 输入框（访客消息）；触发：管理员聊天窗口菜单 “Create Ticket”。

## 变体与关联

- 同产品其他 XSS：[[web-generic-xss-livezilla-mobile-accept-language-header]]（Accept-Language 反射进 JS）、[[web-generic-xss-livezilla-ticket-subject-placeholder]]（ticket.php 的 $subject 占位符）。
- 同类“访客消息/聊天内容 → 后台渲染”存储型 XSS：见 [[web-generic-xss-chattermate-widget-message-stored-xss]]（ChatterMate widget 聊天消息落库后在后台会话查看触发）、[[web-generic-xss-html-entity-decode-innerhtml-support]]（客服对话 HTML 实体解码 + innerHTML 存储型 XSS 窃取客服 Cookie）。
- 边界：管理员不触发 Create Ticket/不查看会话时不会执行；8.0.1.2 后 htmlEntities 转义。

## 检测与防御

- 修复：对聊天消息等用户输入在输出时统一 HTML 实体编码（如 `lzm_commonTools.htmlEntities`）；升级 LiveZilla 至 8.0.1.2+；8.0.1.1 补丁不完整。
- 检测：聊天消息中出现 `<script`、`<svg`、`onload=`、`onerror=`、引号闭合等特征；管理员端异常 JS 执行或会话外传。
- 防御：聊天窗口输出层编码 + CSP；管理员操作前确认弹窗/会话来源。
