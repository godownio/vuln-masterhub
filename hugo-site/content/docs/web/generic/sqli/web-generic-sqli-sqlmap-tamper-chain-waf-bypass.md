---
id: web-generic-sqli-sqlmap-tamper-chain-waf-bypass
title: sqlmap 多 tamper 串联绕过 WAF：按数据库类型组合大小写、注释、编码与等价改写
type: scenario
domain: web
path: web/generic/sqli
technique: sqlmap-tamper-chain-waf-bypass
tags:
- sqli
- sqlmap
- tamper
- waf-bypass
- sql-injection
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-16'
updated: '2026-11-16'
verification:
  verified_by: verifier-V876
  verified_at: '2026-11-16T21:02:29+08:00'
  notes: 已对照原文核对：三类 tamper 组合（通用/MSSQL/MySQL）逐字一致，原理为多特征维度串联覆盖，未在真实WAF复测；dedup 无同一利用链候选（均为单tamper或改queries.xml案例）
url: /docs/web/generic/sqli/web-generic-sqli-sqlmap-tamper-chain-waf-bypass/
draft: false
kb_aliases:
- sqlmap tamper 组合
- sqlmap 绕 WAF tamper
- tamper 链
- sqlmap tamper= 列表
---

## 一句话结论

单个 tamper 通常只改变一类特征（大小写、空格、引号），而 WAF 规则往往对多类特征叠加匹配；按后端数据库类型选择并串联互补的 tamper（如 randomcase + space2comment + charencode + equaltolike），可让 sqlmap 自动生成同时改变多种形态、且对目标 DBMS 仍然合法的 payload，从而绕过基于特征匹配的 WAF。

## 原理

- tamper 是 sqlmap 发送 payload 前的插件式变换层，每个脚本实现一个 `tamper(payload, **kwargs)` 函数，按顺序对 payload 做字节级改写。
- 不同 tamper 覆盖不同绕过维度：
  - 大小写随机（`randomcase`）破坏关键字精确匹配；
  - 空格替换（`space2comment`、`space2plus`、`space2randomblank`、`space2hash`、`space2mssqlblank` 等）破坏「空格+关键字」的规则；
  - 编码（`charencode`、`charunicodeencode`、`chardoubleencode`、`percentage`、`base64encode`）破坏明文特征；
  - 等价改写（`equaltolike` 把 `=` 换成 `LIKE`，`greatest` 改写比较）避开操作符特征；
  - 注释/版本包装（`versionedkeywords`、`modsecurityversioned`、`modsecurityzeroversioned`、`commentbeforeparentheses`、`space2comment`）利用 DBMS 注释语法拆分关键字；
  - 特殊绕过（`apostrophemask`、`apostrophenullencode`、`unmagicquotes`、`nonrecursivereplacement`、`sp_password` 等）针对引号/魔术引号/日志规避。
- 串联的意义：WAF 若只匹配一种固定形态（如小写关键字+普通空格），任一维度被改写即可绕过；多 tamper 串联覆盖更多维度，同时必须保证变换后 SQL 对目标 DBMS 语法合法（注释符、字符集、版本注释支持各不相同），所以组合要按 DBMS 选择，sqlmap 用 `--dbms` 指定后端也有助于选择正确语法。
- 注意 tamper 顺序会影响结果（后一个处理前一个的输出），实战中常先小组合验证有回显/延时，再逐步加长组合。

## 触发条件

- 注入点存在，但 sqlmap 默认 payload 被 WAF/IPS 拦截（报 `heuristics detected that the target is protected by some kind of WAF/IPS` 或请求被丢弃/超时）；
- 能推断或指定后端数据库类型（MySQL/MSSQL/Oracle 等），以便选择语法兼容的 tamper；
- WAF 基于静态特征（关键字、空格、编码形态）匹配，而非严格的 SQL 语法语义分析。

## 利用步骤

1. 不加 tamper 直连确认被拦截，记录拦截形态（响应码、拦截页、超时）。
2. 用 `--random-agent`、`--delay` 降速，先试单个 tamper（如 `--tamper=space2comment`）验证是否放行。
3. 按 DBMS 选择组合，从小组合开始逐步加长；保持 `--dbms=<类型>` 让 sqlmap 生成兼容语法。
4. 若组合仍被拦，检查拦截规律（是否匹配 union/select/引号），针对性替换对应维度的 tamper，或自写 tamper（见关联卡）。
5. 打通注入类后恢复标准流程拖库；注意组合 tamper 可能改变报错/回显细节，必要时限定 `--technique`。

## PoC

原文给出的三类组合（按后端数据库选择）：

```bash
# 通用 / 普通 tamper 搭配
--tamper=apostrophemask,apostrophenullencode,base64encode,between,chardoubleencode,charencode,charunicodeencode,equaltolike,greatest,ifnull2ifisnull,multiplespaces,nonrecursivereplacement,percentage,randomcase,securesphere,space2comment,space2plus,space2randomblank,unionalltounion,unmagicquotes

# MSSQL（SQL Server）
--tamper=between,charencode,charunicodeencode,equaltolike,greatest,multiplespaces,nonrecursivereplacement,percentage,randomcase,securesphere,sp_password,space2comment,space2dash,space2mssqlblank,space2mysqldash,space2plus,space2randomblank,unionalltounion,unmagicquotes

# MySQL
--tamper=between,bluecoat,charencode,charunicodeencode,concat2concatws,equaltolike,greatest,halfversionedmorekeywords,ifnull2ifisnull,modsecurityversioned,modsecurityzeroversioned,multiplespaces,nonrecursivereplacement,percentage,randomcase,securesphere,space2comment,space2hash,space2morehash,space2mysqldash,space2plus,space2randomblank,unionalltounion,unmagicquotes,versionedkeywords,versionedmorekeywords,xforwardedfor
```

```bash
python2 sqlmap.py -u "http://target/?id=1" --batch --random-agent --delay=1 \
  --dbms=mysql --tamper=randomcase,space2comment,charencode,equaltolike
```

说明：组合清单为原文整理，未在真实 WAF 上复测；tamper 列表过长会拖慢扫描且可能引入语法错误，建议先小组合验证。

## 变体与关联

- **组合裁剪**：按拦截特征只保留相关 tamper（如只拦空格就仅用 space2comment/space2plus），减少对 payload 结构的破坏。
- **自写 tamper**：针对业务自定义编码（Base64、AES-CBC 加密参数等），需编写专用 tamper 与中转/加密逻辑配合（见 [[web-generic-sqli-aes-cbc-encrypted-param-sqlmap-custom-tamper]]）。
- **与中转脚本叠加**：中转脚本里的 `str_replace` 编码可作为 sqlmap tamper 之后的第二层变换（见 [[web-generic-sqli-sqlmap-relay-waf-ssl-bypass]]）。
- **关联**：[[web-generic-sqli-semantic-waf-layerwise-bypass]]（语义 WAF 的分层绕过思路）；[[web-generic-sqli-safedog-inline-comment-newline-info-schema]]、[[web-generic-sqli-mssql-scientific-notation-efrom-waf-bypass]] 等具体 WAF 绕过案例。
- **边界**：WAF 基于 SQL 语法树/语义归一化分析时，单纯字节级 tamper 效果有限；目标 DBMS 不支持所引用的注释/版本语法时会直接语法报错。

## 检测与防御

- **检测**：WAF 日志出现同一源在短时间送入大量关键字变体、注释穿插、双重 URL 编码的参数；SQL 错误日志出现被注释拆散的关键字；请求 UA 为 sqlmap 或随机 UA 但行为呈自动化扫描特征。
- **防御**：WAF 采用语义分析/参数化特征检测并对输入做归一化解码后再匹配，而非仅字符串黑名单；数据库侧参数化查询消除注入入口；对异常扫描行为做速率限制与告警。
