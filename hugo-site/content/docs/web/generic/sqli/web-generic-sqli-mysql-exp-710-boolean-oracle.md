---
id: web-generic-sqli-mysql-exp-710-boolean-oracle
title: exp(710-条件) 溢出与否做布尔盲注 oracle：WAF 下反斜杠闭合 + rlike 十六进制正则滚动爆破（Hatenum 题解）
type: scenario
domain: web
path: web/generic/sqli
technique: mysql-exp-overflow-boolean-oracle
tags:
- sqli
- mysql
- blind
- boolean
- exp
- rlike
- waf-bypass
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V896
  verified_at: '2026-11-17T08:18:29+08:00'
  notes: 已对照原文核对：exp(710-(cond)) 真→exp(709) 不溢出、假→exp(710) 溢出的布尔 oracle 原理与原文一致；login.php 以 conn->error 区分 error/fail 的响应差分（图02/03、config.php 源码）一致；反斜杠转义 admin\ 闭合、||exp(...)# 、rlike binary 十六进制、chr(0x0c) 代替空格、4 字符长度限制致 3 字符滚动窗口与原文/脚本一致；图04 为 rlike 无锚点匹配演示、图05 为万能密码 POST 得 flag。原文未标注 MySQL 版本，affected_versions 未设置。dedup 与 mysql8-table-keyword-exp-error-bypass 为 related 非同链。未复跑。
url: /docs/web/generic/sqli/web-generic-sqli-mysql-exp-710-boolean-oracle/
draft: false
kb_aliases:
- exp(710) 盲注
- exp 溢出布尔 oracle
- exp(710-(rlike))
- Hatenum exp 盲注
- rlike 十六进制正则盲注
---

## 一句话结论

把布尔条件写进 `exp(710-(条件))`：条件为真时算式变成 `exp(709)` 不溢出，条件为假时 `exp(710)` 抛出 DOUBLE 溢出错误；当应用把「SQL 报错」和「SQL 正常但业务失败」映射成不同响应（如 error / fail）时，错误与否即构成布尔盲注 oracle，可在无联合回显、甚至报错内容不回显数据的环境下逐字符注出数据（2021 Finalweb Hatenum 即用此手法爆破登录验证码）。

## 原理

- `exp(709)` 在 DOUBLE 范围内（8.2e307），`exp(710)` 超上限报错，两者相差一个布尔取值：`exp(710-(cond))` 中 cond 为真（1）→ 709 不报错；cond 为假（0）→ 710 报错。
- 应用层配合：题目 login 逻辑 `if($this->conn->error) return 'error'; else ... return 'fail'`，SQL 报错返回 error、不报错但匹配失败返回 fail，二者可区分，故 `exp()` 的错误信号等价于条件真假。
- 条件本身用 `rlike binary 0x...` 正则匹配实现：`code rlike binary <hex>`，hex 解码后在数据库层被当作字符串，正则可写 `^` 与待猜字符的组合，实现逐字符判断；hex 编码同时绕过引号被过滤的问题。
- WAF 绕过链条（Hatenum 题）：
  - 黑名单过滤 `union|select|or|and|'|"|sleep|benchmark|regexp|...|=|>|<|空格|,|;` 等，但漏掉反斜杠与括号；
  - username 传 `admin\` 用反斜杠转义掉闭合引号，使 `password` 字段逃逸为表达式上下文：`password='||exp(710-(...))#'`；
  - 引号被过滤无法直接写 `'^abc'`，用十六进制字符串 `0x5e...` 代替；空格用 `chr(0x0c)` 等替代；
  - 题目限制 password 中匹配串长度不超过 4（超过报 Huge num），无法带 `^` 定位首位，改为 3 字符滚动窗口：先爆破前 3 位，再用第 1-3 位爆第 4 位、第 2-4 位爆第 5 位……并用已知明文「去重」排除循环段（原文实测 gh2 后接 u、第二个 gh2 后接 3）。

## 触发条件

- 存在字符串上下文 SQL 注入，且表达式可进入（此处利用反斜杠转义使 password 成为可拼接表达式）。
- 应用对「SQL 报错」与「SQL 正常结果」有可区分的响应（状态、文案或重定向）。
- 目标 MySQL 的 exp 溢出行为可用（DOUBLE 上限固定，5.5+ 常见版本一致）。
- 正则匹配（rlike/regexp）可用且字符集可枚举。

## 利用步骤

1. 探测过滤：确认单引号、union/select、空格、逗号等被拦，反斜杠、括号、`||`、`exp`、`rlike` 未被拦。
2. 构造基础 payload：`username=admin\`、`password=||exp(710-(code rlike binary 0x...))#`，观察 error/fail 响应差分。
3. 将待匹配正则（含 `^` 与猜测字符）转 hex 填入；用脚本逐字符遍历字符集，命中时页面返回 fail（条件真、不报错）。
4. 若存在匹配串长度限制，改为 3 字符滚动窗口推进；遇到重复片段（如 gh2）按已知串裁剪去重。
5. 得到完整验证码后以 `username=admin\&password=||1#&code=<code>` 万能密码登录，读取后台/flag。

## PoC

```text
username: admin\
password: ||exp(710-(code rlike binary 0x5e65))#
code: 1
```

```python
import requests
def str2hex(s):
    return '0x' + ''.join(hex(ord(c))[2:] for c in s)
payload = '||exp(710-(code rlike binary {0}))#'
# 3 字符滚动窗口：先爆前 3 位，再以 name[z-3:z] + guess 继续
postdata = {'username': 'admin\\', 'password': payload.format(str2hex(name + j)).replace(' ', chr(0x0c)), 'code': '1'}
r = requests.post(url, data=postdata, allow_redirects=False)
if 'fail' in r.text:
    name += j
```

说明：payload 结构与脚本骨架取自原文；空格用 `chr(0x0c)` 替换、正则串 hex 编码以绕过黑名单。只做结构说明，不访问原文目标。

## 变体与关联

- oracle 变体：`if(cond, exp(710), 1)` 是等价写法，见 [[web-generic-sqli-mysql8-table-keyword-exp-error-bypass]]；达梦用 `exp(710)`/`1/0` 做同类错误 oracle 见 [[web-generic-sqli-dameng-dmsql-error-boolean-oob-systables]]。
- 报错回显方向（错误信息带数据）见 [[web-generic-sqli-error-based-extraction]]。
- 盲注中正则/过滤绕过：hex 字符串替代引号、`chr(0x0c)` 替代空格、反斜杠转义闭合等。

## 检测与防御

- 检测：同一参数短时间内出现 `exp(71`、`rlike binary 0x` 与递增 hex 串；响应在 error/fail 间有规律交替；WAF/日志出现反斜杠结尾的 username。
- 防御：参数化查询；错误与业务失败统一响应；WAF 覆盖 `exp(`、`rlike binary`、`||` 与 `0x` 长串组合；数据库账号最小权限。
