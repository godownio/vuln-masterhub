---
id: code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit
title: 日志驱动的动态审计 fuzz：Burp Intruder 把正常/畸形/PoC 数据（公开 fuzzing 字典）批量打进 web api，再聚合数据库日志、危险函数参数日志、auditd 日志、DNS 日志、Web 报错日志找潜藏漏洞
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: burp-intruder-fuzz-multi-log-aggregation-audit
tags:
- code-analysis
- vuln-discovery
- dynamic-analysis
- fuzzing
- burp-intruder
- log-aggregation
- audit
- sqli
- xss
- path-traversal
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1435
  verified_at: '2026-12-20T18:40:55+08:00'
  notes: 已对照原文核对：正常/畸形/poc/…数据经 web api 汇入数据库日志、危险函数参数日志、auditd 日志、dns 日志、Web 报错日志的五路图（img 13）、Burp Intruder Payloads 54 条/108 请求与示例 payload 列表（img 14）、wooyun fuzzing 数据来源及原文自记待解问题均一致；属方法级聚合卡，未复现
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-burp-intruder-fuzz-multi-log-aggregation-audit/
draft: false
kb_aliases:
- 日志驱动 fuzz
- 多日志聚合动态审计
- Burp Intruder fuzzing 数据
- 动态代码审计 fuzzing
- 正常/畸形/PoC 数据全投放
- fuzzing 字典找漏洞
---

## 一句话结论

为提效，把「正常数据、畸形数据、PoC 数据」等各类测试用例（可用公开 fuzzing 字典，原文用的是 GitHub 上的 wooyun fuzzing 数据）经 Burp Intruder 批量发给 web api，同时从五路日志看结果——数据库日志、危险函数参数日志（模块 hook）、auditd 日志、DNS 日志、Web 报错日志——哪条数据在哪路日志留下异常（syntax error、hook 入参、`../` 路径、DNS 解析、报错堆栈）就对应哪类漏洞线索（SQLi、XSS、路径穿越、SSTI、SSRF 等）。

## 原理

- **出发点**：一个人要对多个产品做代码审计，把 fuzz 数据全量投给 web api，再用多路观测把「输入 → 危险操作」映射出来（原文 img 13 流程图：正常数据/畸形数据/poc数据/……数据 → web api → 数据库日志、危险函数参数日志、auditd日志、dns日志、Web报错日志）。
- **五路日志各管一类漏洞面**：
  - 数据库日志（general log + grep ERROR）→ SQL 注入；
  - 危险函数参数日志（PYTHONPATH 模块 hook）→ SSTI / pickle 反序列化 / 命令执行；
  - auditd 日志（PATH 记录）→ 任意文件上传/创建/读取/删除；
  - DNS 日志 → SSRF / XXE / 命令执行 / 隐藏的定时任务；
  - Web 报错日志 → 500/异常栈，提示出错请求。
- **Burp Intruder 负责批量投放**：img 14 的 Payloads（Simple list）包含 `'`、`xsstest`、`</foo>`、`../../../../etc/passwd`、`..\..\..\boot.ini` 等通用 fuzz 串（Payload count 54，Request count 108）。
- **字典来源**：公开的 wooyun fuzzing 测试用例（GitHub 仓库，如 `xinali/wooyun`），原文建议再按自己的业务类型定制。
- **要自己处理的问题**：按业务定制测试用例；处理产生的大量日志；其他（性能、兼容）。

## 触发条件

- 有可访问的 web api 与 Burp Suite（Intruder 可用）；
- 已部署至少一部分观测：DB general log、模块 hook 日志、auditd 规则、DNS 日志、Web 错误日志；
- 有测试授权且目标可承受请求量。

## 利用步骤

1. 准备 payload 字典：公开 fuzzing 数据 + 按业务增补（登录/查询/上传/URL 参数等）。
2. 配好观测：DB 开 general_log（或 log_statement='all'）；目标 web 用 PYTHONPATH 模块 hook 记危险函数参数；auditctl 配 PATH/execve 规则；准备可观测 DNS；收集 Web 错误日志。
3. Burp Intruder：设置 Target 与 Positions，Payloads 选 Simple list 粘贴字典（如 `'`、`xsstest`、`</foo>`、`../../../../etc/passwd`、`..\..\..\boot.ini`），开始攻击（原文示例 54 payload → 108 请求）。
4. 聚合查看五路日志：DB 的 ERROR 行、hook 日志入参、audit.log 的 PATH 记录、DNS 记录、Web 报错。
5. 有异常就把对应 payload 与日志对回去，归类漏洞（SQLi/XSS/路径穿越/RCE/SSRF/XXE 等）。
6. 迭代：增补用例、做日志处理（去噪/聚合/平台化），原文展望是自动化部署客户端与开发日志处理平台。

## PoC

无 PoC（原文为流程图与 Burp Intruder 配置截图）。原文 payload 列表样例（img 14）：

```text
'
xsstest
</foo>
../../../../etc/passwd
..\..\..\boot.ini
```

```text
# img 14 的 Intruder Payloads 面板
Payload set: 1    Payload count: 54
Payload type: Simple list    Request count: 108
```

## 变体与关联

- 同文其他动态审计观测手段（本卡聚合的每一路）：[[code-analysis-dynamic-tracing-python-path-module-hijack-fcn-hook-args-log]]、[[code-analysis-dynamic-tracing-auditd-path-rule-file-op-audit]]、[[code-analysis-dynamic-tracing-db-general-log-grep-error-sqli-discovery]]、[[code-analysis-vuln-discovery-http-blind-dns-probe-ssrf-xxe-cmdi]]。
- 库内相近的挖掘方法卡：[[code-analysis-vuln-discovery-llm-blackbox-rce-adaptive-probe-loop]]、code-analysis/dynamic/fuzzing 下的 AFL 系列卡（覆盖率引导 fuzz，与本卡的 web api 字典 fuzz 互补）。
- 变体：把 Burp Intruder 换成 wfuzz/ffuf 等对参数 fuzz；日志侧用 ELK/SIEM 聚合；字典换成 SecLists/WAF 绕过字典；对响应做差分（长度/状态码）辅助。
- 边界：原文未给完整的日志聚合实现；「wooyun fuzzing 数据」为公开仓库，实际要去获取。

## 检测与防御

- 检测：Web 访问日志同一来源短时出现混合恶意 payload（`xsstest`、`</foo>`、`../../etc/passwd`）；数据库短时大量 syntax error；auditd PATH 出现 `../`；DNS 出现异常子域名解析；WAF 告警。
- 防御：生产环境不开放 general_log/auditctl 给非审计人员；参数化查询/输出编码/输入白名单；WAF 与速率限制；测试环境与生产隔离，避免 fuzz 影响线上。
- 备注：这类「多日志聚合 fuzz」属审计/攻击方方法，防守方用同一套日志做检测思路相同。
