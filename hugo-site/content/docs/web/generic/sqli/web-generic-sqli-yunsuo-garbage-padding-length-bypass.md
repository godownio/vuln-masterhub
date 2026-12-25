---
id: web-generic-sqli-yunsuo-garbage-padding-length-bypass
title: 云锁 WAF 检测长度限制绕过：超长垃圾数据填充使 POST/GET 注入数据越过检查范围
type: scenario
domain: web
path: web/generic/sqli
technique: yunsuo-garbage-padding-length-bypass
tags:
- sqli
- waf-bypass
- yunsuo
- length-limit
- padding
- sqlmap
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1194
  verified_at: '2026-12-13T22:50:47+08:00'
  notes: 已按原文文字核对（证据截图均为外部图床未下载）：约1万字符垃圾填充（排除#与*）、POST放行、GET去前缀1微调、#截断猜测、sqlmap测试触发WAF均与原文一致；云锁版本仅见于截图正文未给出，未填affected_versions；未复测
url: /docs/web/generic/sqli/web-generic-sqli-yunsuo-garbage-padding-length-bypass/
draft: false
kb_aliases:
- 云锁垃圾数据绕过
- 垃圾数据填充 bypass
- 云锁检测长度
- WAF 长度绕过
- yunsuo garbage data bypass
---

## 一句话结论

云锁 WAF（增强防护开启）对 HTTP 流量只检测有限长度，超过检测长度的数据包会被直接转发到后端；在注入参数前填充大量随机垃圾字符（避开 `#` 与 `*`）即可让恶意 payload 落在检测范围之外，POST 与 GET 注入都能绕过，配合 sqlmap 使用时把填充逻辑放进 tamper 即可继续自动化注入。

## 原理

- WAF 为避免检测开销与缓冲区压力，只检查请求的前 N 字节；超长请求被截断检查后放行。垃圾数据填充把 payload 推到检查窗口之外，后端仍按完整请求解析，形成「WAF 看到的数据 ≠ 后端处理的数据」。
- POST body 长度宽松：原文生成约 1 万个随机可见字符（排除 `#` 与 `*`——`#` 会注释 URL 后续内容、`*` 影响 sqlmap 取数）放在 body 前部，合法注入 payload 放后部即通过。
- GET 受 URL 长度限制：填充量需在长度上限内，且原文发现去掉 payload 前多余的 `1`、或减少垃圾数据后又会触发拦截，说明垃圾数据量与位置会扰乱云锁的正则匹配，需微调。
- 原文另发现带 `#` 的 payload 可直接绕过，猜测云锁把 `#` 之后内容当注释不再检测（注意 GET 请求中 `#` 之后内容不会发送到服务器，需编码使用）。
- 与 ngx_lua_waf 的「参数只查前 100 个 / body 只读 4KB」同属有界检查类问题，但云锁是按报文/检测长度上限截断。

## 触发条件

- 云锁 WAF 保护下的 SQL 注入点（原文开启增强防护；测试版本见原文截图，正文未给出明确版本号）。
- 后端接受长请求体或较长 URL，且 PHP `max_input_vars`、`post_max_size`、Web 服务器 URI 长度等限制不会先一步截断或拒绝。
- 注入 payload 位于填充数据之后仍被后端解析执行（参数顺序/解析规则与后端一致）。

## 利用步骤

1. 先提交正常注入请求确认被云锁拦截；在参数前加约 1 万随机字符（排除 `#`、`*`）再发，观察是否放行。
2. POST：垃圾数据放 body 前部，注入 payload 放后部；GET：在 URL 长度限制内填充，必要时去掉多余前缀字符微调。
3. 使用 sqlmap 时把垃圾数据填充逻辑做成 tamper/脚本，让每个请求都携带足量前缀（原文用 sqlmap 测试并触发 WAF 检测，需按此调整）。
4. 确认放行后按正常注入流程拖库；若再次被拦，增加/调整填充数据与位置。

## PoC

```python
# 生成垃圾数据（原文脚本，排除 # 与 *）
import random
ls = [chr(i) for i in range(33, 125)]
ls.remove("#")  # 防止 URL 被注释
ls.remove("*")  # 方便 sqlmap 取数
s = ""
for i in range(10000):
    s = s + random.choice(ls)
print(s)
```

```text
POST body 结构：<10000 字符垃圾数据>&id=1' and /*!11440updatexml*/(...)--+
GET 结构：?<垃圾数据>&id=1' ... （在 URL 长度上限内填充）
```

原文实测：带约 1 万字符垃圾数据的 POST 注入通过；GET 下 `&id=1' and ...` 去掉前缀 `1` 后通过，减少垃圾数据后被拦。

## 变体与关联

- 同属有界检查绕过：ngx_lua_waf 参数数量/body 4KB 截断见 [[web-generic-waf-ngx-lua-truncated-args-body-inspection-bypass]]；chunked/Content-Encoding 使 WAF 与后端解析不一致见相关 HTTP 走私卡。
- 云锁的语法变形绕过（版本注释拆关键字、updatexml 括号拆分）见 [[web-generic-sqli-yunsuo-versioned-comment-nested-keyword-split-bypass]]；本卡是长度维度，二者可叠加。
- 安全狗同类语法绕过见 [[web-generic-sqli-safedog-mysql-union-all-oddchar-versioncomment-bypass]]。

## 检测与防御

- 防御：WAF 对超过检测长度的请求直接拒绝或分块完整检测，而不是截断后放行；限制请求体/URL 最大长度并对超限请求告警。
- 检测：日志中同一来源出现「超长参数 + 注入关键字」、Content-Length 明显大于业务正常值的 POST、URL 长度接近上限且前段为随机串的请求。
- 边界：后端若先按自身长度限制截断/拒绝（如 post_max_size、max_input_vars），或 WAF 已升级为全量检测，则该手法失效；实战需按目标 WAF 版本重新验证。
