---
title: Nmap
weight: 1
---

# Nmap

## 这层是什么

扫描、脚本与规避。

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
| [nmap OS 指纹识别原理：16 个探针、SEQ/OPS/WIN/T/ECN/U1/IE 属性与 MatchPoints 加权匹配](tools-nmap-os-detection-probes-fingerprint-matchpoints/) | verified | high | 2026-11-14 |
| [改 nmap 源码/数据文件重编译绕过 ET 公开 IDS 规则：tcpip.cc 窗口常量、osscan2.cc 的 CCCC 填充改随机、service-probes 关键词、NSE UA 与 sqlspider/heartbleed 载荷逐项去特征](tools-nmap-source-patch-bypass-emerging-threats-ids/) | verified | medium | 2026-12-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
