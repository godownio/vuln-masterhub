---
id: defense-detection-decoy-endpoint-hidden-path-agent-trap
title: 诱饵接口：在页面/JS 或边缘代理里埋入正常用户不会访问的隐藏路径，AI 智能体主动探测命中即高风险信号
type: scenario
domain: defense
path: defense/detection
technique: decoy-endpoint-hidden-path-agent-detection
tags:
- defense
- detection
- honeypot
- decoy
- hidden-path
- ai-agent
- bot-detection
- edge
cve: []
severity: medium
confidence: medium
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/defense/detection/defense-detection-decoy-endpoint-hidden-path-agent-trap/
draft: false
kb_aliases:
- 诱饵接口
- 隐藏路径诱饵
- 蜜罐路径
- decoy endpoint
- 蜜罐路径 识别 AI
- 隐藏入口 识别人机
- 边缘诱饵
---

## 一句话结论

普通用户只访问页面里可见的交互功能，而 AI 渗透智能体会主动探索隐藏入口、异常路径和潜在漏洞。可以在页面/JS（或边缘代理/CDN）里埋一些**正常用户看不到、也没理由访问**的接口/路径（命名语义上像重要功能，如管理、备份、调试、内部接口），一旦被访问就作为高风险行为信号，触发告警、行为分析乃至封禁。

## 原理

- **人机行为差异**：正常用户通过页面可见功能与常规业务接口完成操作，路径符合预期；渗透智能体的目标是主动探索系统，会尝试发现隐藏入口、异常路径与潜在漏洞。
- **诱饵路径**：不参与正常业务流程，不出现在导航和常规交互里；名称语义接近重要功能（`admin`、`console`、`backup`、`debug`、`internal` 类），普通用户没有理由访问，而具备主动探测能力的智能体会去试。
- **命中即信号**：任何对诱饵路径的访问都可视为自动化/攻击性探测，触发告警、行为分析，必要时直接封禁来源。
- **案例**：某博客的“我如何阻挡机器人流量”实践——在站点建 `/honeypot/` 目录并放 `index.php`，在 `robots.txt` 里写 Disallow，并在每一页加指向蜜罐的隐藏链接；作者称一个月把机器人流量减少了 80% 以上。
- **部署方式**：HTML/JS 注入（前端）、SPA 路由、或边缘代理/CDN 注入——后者不用改业务源码；某 Shield 类边缘诱饵方案分“监测 / 边缘诱饵 / 完整防护”三档，把诱饵部署在真实用户从不请求的路径上，并给页面加一段异步脚本。
- **动态化**：不要对诱饵路径固定即时返回 403/固定响应——状态码、内容、时间都可成为攻击方判断规则命中的反馈；配合动态延迟与随机化，增加反推规则的难度，再按风险评分决定验证、限流或封禁。

## 触发条件

- 防守方能向页面注入 HTML/JS，或经边缘代理/CDN 下发规则。
- 访问者中包含会自动探测隐藏路径的 AI 智能体/扫描器。
- 诱饵路径不在正常导航与交互中，正常用户不会访问。

## 利用步骤

1. 选路径名：`/internal/ops-console`、`/admin-backup`、`/debug/`、`/honeypot/` 等语义近敏感功能的路径。
2. 注入方式：页面隐藏链接/`<script>`、SPA 路由、边缘代理插入脚本或规则。
3. 埋点：访问即记录（来源 IP、UA、指纹、时间），触发告警。
4. 处置：命中来源判为高风险，转人工/蜜罐观测，必要时封禁。
5. 动态化：响应状态码/内容/时间随机化，避免固定模式被反推。

## PoC

```html
<!-- 页面里放正常用户不可见的诱饵链接 -->
<a href="/internal/ops-console" rel="nofollow" aria-hidden="true"
   style="position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden">ops</a>
<!-- 或边缘代理注入的异步脚本（示意） -->
<script async src="https://edge.example.invalid/shield.js"></script>
```

```nginx
# 边缘代理：诱饵路径命中即计数告警（示意）
location /internal/ops-console {
    access_log /var/log/decoy.log;
    add_header X-Decoy 1 always;
    return 404;
}
```

## 变体与关联

- **变体**：页面隐藏链接、`robots.txt` Disallow 路径、JS 里引用但不存在的 API、边缘代理/CDN 注入、`/honeypot/` 目录。
- **关联**：[[defense-detection-honeypot-salience-traffic-diversion]]（蜜罐运营与引流）、[[defense-detection-honeytoken-breadcrumb-deception-deployment]]（蜜币与面包屑）、[[defense-detection-asymmetric-unicode-tag-credential-agent-detection]]（同文的非对称字符诱饵）、[[defense-detection-session-honeytoken-environment-fingerprint-correlation]]（会话蜜标关联）。
- **边界**：搜索引擎爬虫、漏扫也可能命中诱饵路径，要按来源甄别并给已知爬虫白名单；只靠 CSS 隐藏可能被肉眼看见；诱饵路径别和真实后台重名。

## 检测与防御

- 访问诱饵路径 → 告警 / 风险评分 / 封禁；与 UA、环境指纹、行为特征联动。
- 动态延迟与随机响应，避免规则泄漏；记录访问链用于溯源。
- 独立蜜罐与轻量诱饵路径分层：诱饵路径负责分流筛选，高价值来源再引入独立蜜罐深度观测。
- 结合会话蜜标把命中串成行为链，降低单点误报。
