---
title: XPath 注入
weight: 1
---

# XPath 注入

## 这层是什么

XPath 查询拼接注入、认证绕过、节点遍历与盲注数据提取。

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
| [XPath 布尔盲注逐字符提取 XML 节点数据](web-generic-xpath-blind-boolean-extraction/) | verified | medium | 2026-11-05 |
| [XPath 注入闭合谓词实现登录认证绕过与全节点遍历](web-generic-xpath-auth-bypass/) | verified | high | 2026-11-05 |
| [登录口 XPath 盲注：SQL 式 payload 不通、命中时回显 ???；用 substring(name(parent::*[position()=1]),pos,1) 逐字符枚举父节点名，再用 //user[1]/*[2] 与 /text() 取子节点名与值](web-generic-xpath-login-blind-parent-name-positional-child-oracle/) | verified | medium | 2026-12-21 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
