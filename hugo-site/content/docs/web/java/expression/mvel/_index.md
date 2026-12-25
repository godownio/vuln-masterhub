---
title: MVEL
weight: 1
---

# MVEL

## 这层是什么

MVEL 表达式注入。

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
| [Apache Unomi CVE-2020-13942 MVEL 分支：condition 参数值 script:: 前缀触发 MVEL 求值，已实例化 Runtime 绕过 SecureFilteringClassLoader](web-java-expression-mvel-unomi-cve-2020-13942-script-prefix-runtime/) | verified | high | 2026-11-20 |
| [泛微 e-cology 后台 outter_encryptclassOperation.jsp 反射调用 MVEL ShellSession.exec：RASP 绕过并写 JSP](web-java-expression-mvel-weaver-outter-encryptclass-shellsession-rce/) | verified | high | 2026-11-07 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
