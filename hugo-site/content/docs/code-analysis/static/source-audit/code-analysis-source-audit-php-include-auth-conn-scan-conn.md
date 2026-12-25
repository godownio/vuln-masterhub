---
id: code-analysis-source-audit-php-include-auth-conn-scan-conn
title: PHP 系统按 include 判鉴权：全局对比 require conn.php 与 scan_conn.php 的入口文件，筛出未授权接口
type: scenario
domain: code-analysis
path: code-analysis/static/source-audit
technique: php-include-auth-conn-scan-conn-audit
tags:
- code-analysis
- audit
- php
- authentication
- unauth
- include
- sqli
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1060
  verified_at: '2026-12-11T02:50:19+08:00'
  notes: 已对照原文与全部17张图片核对；conn.php鉴权与scan_conn.php无校验的对比审计思路与原文一致；属审计方法卡
url: /docs/code-analysis/static/source-audit/code-analysis-source-audit-php-include-auth-conn-scan-conn/
draft: false
kb_aliases:
- conn.php 鉴权审计
- scan_conn.php 未授权
- include 鉴权对比
- PHP 未授权入口审计
- 包含 conn.php 即鉴权
---

## 一句话结论

老式 PHP 系统常把登录/权限校验写进公共 `inc/conn.php`（未登录跳 login.php），审计时先确认这个“鉴权 include”，再全局对比所有入口文件的 `require/include`：没有包含它的文件（或改包含 `scan_conn.php` 这类只建连不校验的专用连接文件）就是未授权攻击面，在其中继续找 SQL 拼接、上传、文件操作 sink 即可批量产出未授权漏洞。

## 原理

- PHP 没有强制统一的 Filter/中间件时，鉴权靠“每个受保护文件顶部 `require_once("../inc/conn.php")`”的约定实现；conn.php 内部读取 session（manager/auth_permission 等）并在缺失时输出跳转 login.php 的脚本后 `exit`。
- 该约定有两个天然缺口：
  1. 新加的接口/老接口重构时漏写 include，文件照常执行；
  2. 系统为 ajax、扫描端、打印端等功能另建了连接文件（如 `scan_conn.php`），它只负责连库、不包含登录校验，使用它的入口同样不受保护。
- 因此“入口文件引入了哪个公共文件”直接决定鉴权状态：包含 conn.php = 有校验；包含 scan_conn.php 或什么都不包含 = 无校验。这一特征可被静态检索，先缩小范围再人工看 sink，比逐个页面点开快一个量级。
- 原文的实证：`PHPExcel/excel_project.php` 第 5 行 `require_once("../inc/conn.php")`，未登录访问会跳 login.php；`repair_show_print.php` 未包含该文件，可直接未授权访问；`ajax/loaduser.php` 包含 `../inc/scan_conn.php`，未登录直接回显 SQL 报错。三者在同一系统内验证了“include 关系 = 鉴权状态”。

## 触发条件

- 拿到目标源码（泄露、备份、供应链交付、白盒项目）。
- 系统为过程式 PHP 老架构，鉴权由公共 include 承担而非统一入口。
- 能使用 grep/ripgrep/IDE 全局搜索；能识别 PHP SQL/文件/命令 sink。

## 利用步骤

1. 任选一个已知受保护页面，确认其顶部 `require_once(".../conn.php")`；打开 conn.php，确认其中包含 session/权限判断与未登录跳转（即“鉴权 include”）。
2. 全局列出所有入口文件的包含关系：
   `grep -rn --include=*.php -E "require(_once)?|include(_once)?" . | grep -E "conn\.php|scan_conn|check|common"`
   统计被 include 的公共文件，区分“带鉴权”（conn.php）与“只建连/无校验”（scan_conn.php 等）。
3. 反向筛选：`grep -rLn --include=*.php "conn.php" .` 得到所有未包含鉴权文件的 PHP，再人工排除纯库文件/模板片段。
4. 在候选文件中搜 sink：`select_one`/`select_all`/`where`/`$_GET`/`$_POST` 拼接、`move_uploaded_file`、`file_put_contents`、`exec/system`。
5. 未登录浏览器直接访问候选入口验证：回显业务页面/SQL 报错即未授权成立，再按参数构造注入或上传 PoC。

## PoC

```text
# 定位鉴权文件（原文系统中为 inc/conn.php）
grep -rn --include=*.php "session\|auth_permission\|login.php" inc/conn.php

# 反向找未包含 conn.php 的入口
grep -rLn --include=*.php "conn.php" /var/www/app | grep -v "/inc/"

# 原文实证
PHPExcel/excel_project.php  -> require ../inc/conn.php -> 未登录 302 login.php（有鉴权）
repair_show_print.php       -> 无 conn.php include   -> 未登录直接输出工单页面（未授权）
ajax/loaduser.php           -> include ../inc/scan_conn.php -> 未登录回显 SQL 报错（未授权）
```

## 变体与关联

- 变体：鉴权文件名不固定（`check.php`、`common.php`、`init.php`、`global.php`），先找“被最多入口 include 且含 session/跳转逻辑”的文件即可。
- 变体：有的系统 `conn.php` 只建连，鉴权在另一个 include；需分别确认职责，不能只看文件名。
- 变体：ASP/ASPX 的 `<!--#include file="conn.asp"-->`、JSP 的 `<%@ include file="common.jsp"%>` 同理。
- 关联：[[code-analysis-source-audit-jsp-legacy-oa-include-auth-filter]]（JSP 老 OA 的同思路审计）、[[web-generic-sqli-php-unauth-username-concat-repair-print-loaduser]]（本方法在本系统的产出：两处未授权注入）、[[code-analysis-source-audit-java-auth-config-unauth-endpoint-enumeration]]（新框架从鉴权配置枚举未授权接口）。
- 差异：本卡针对 PHP 过程式系统，且强调“另一种连接文件 scan_conn.php 绕过鉴权”这一具体模式。

## 检测与防御

- 防守方：用统一入口/中间件做鉴权并默认拒绝，禁止以“每个文件 include 连接文件”作为安全边界；连接与鉴权拆分时，任何入口都必须显式引入鉴权层。
- CI/审计基线：检查每个对外入口是否引入鉴权 include；对 `scan_conn`/`ajax_conn` 类文件同样要求登录校验。
- 对审计方：把 include 反向筛选作为 PHP 老系统审计的第一步，再对候选做 sink 复核，避免仅凭关键字误报。
