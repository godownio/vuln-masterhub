---
title: 点击劫持
weight: 1
---

# 点击劫持

## 这层是什么

透明 iframe 覆盖、UI Redress 与框架嵌入防御。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Chrome 扩展 web_accessible_resources 配成 "*"：扩展页面/资源可被任意站点 iframe 嵌入，含特权操作的扩展页可被点击劫持](web-generic-clickjacking-chrome-extension-web-accessible-resources-wildcard/) | verified | low | 2026-12-20 |
| [Nginx 去 X-Frame-Options 的 location /iframe_safe/ 被 /iframe_safe/..;/任意路径 绕过：Tomcat 把 ..; 归一化为父目录，任意页面可被 iframe 嵌入点击劫持](web-generic-clickjacking-nginx-proxy-hide-header-dotdot-semicolon-tomcat/) | verified | medium | 2026-12-17 |
| [X-Frame-Options: ALLOW-FROM 白名单放行可被劫持子域：在被接管子域页面嵌目标站 iframe 实施点击劫持](web-generic-clickjacking-allow-from-hijacked-subdomain/) | verified | low | 2026-12-20 |
| [X-Frame-Options: SAMEORIGIN 只比对顶层 frame：借同源可嵌入组件（链接预览 player card）作中介层，套嵌同源敏感页（OAuth 授权页）实施点击劫持](web-generic-clickjacking-sameorigin-ancestor-check-embed-widget-bypass/) | verified | medium | 2026-12-21 |
| [点击劫持放大 iframe 同坐标多步点击：iframe 绝对定位并 scale 50 倍平移，把两步交互压成原地连续点击](web-generic-clickjacking-scaled-iframe-same-cursor-multi-step/) | verified | medium | 2026-12-14 |
| [点击劫持组合 Self-XSS 与剪贴板劫持（XSSJacking）：iframe 嵌入回填页 + copy 事件替换剪贴板，诱导受害者粘贴执行](web-generic-clickjacking-clipboard-hijack-self-xss/) | verified | high | 2026-12-14 |
| [点击劫持遇 JS frame-busting 的绕过：onbeforeunload 挽留弹窗阻断 top.location 跳转、location 遮蔽/__defineSetter__ 重写、双层框架 parent.location 失效与 filter 正则 fuzz](web-generic-clickjacking-js-frame-busting-bypass-methods/) | verified | medium | 2026-12-21 |
| [点击劫持遇「全页黑层」防 JS 失效的绕过：目标在 top!=self 时写入 9999×9999 半透明黑层并 onClick 跳转；攻击页用 21800px 超大 iframe + window.scrollTo 把黑层移出可见点击区](web-generic-clickjacking-black-layer-oversized-iframe-scrollto-bypass/) | verified | medium | 2026-12-21 |
| [点击劫持：透明 iframe 覆盖目标页面诱导用户点击执行敏感操作](web-generic-clickjacking-transparent-iframe-ui-redress/) | verified | high | 2026-11-07 |
| [第三方一键登录 web widget 点击劫持：诱饵按钮叠在登录 iframe 上，访客一次点击把邮箱/姓名/头像/idToken 交给攻击者站点（One-Tap 式登录控件的设计取舍）](web-generic-clickjacking-one-tap-login-widget-identity-leak/) | verified | medium | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
