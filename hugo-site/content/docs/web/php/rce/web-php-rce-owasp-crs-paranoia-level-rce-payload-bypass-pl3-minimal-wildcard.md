---
id: web-php-rce-owasp-crs-paranoia-level-rce-payload-bypass-pl3-minimal-wildcard
title: ModSecurity OWASP CRS 3.0 paranoia level 下的 RCE 拦截差异：PL1/PL2 靠 930120 与 920270-920272 字符范围、通配符可过；PL3 重复 ? 触发元字符异常，用 3 个 ? 的 /?in/cat /et?/passw? 绕过；PL4 字符集收窄到字母数字与 &,-.:=_ 基本无解
type: scenario
domain: web
path: web/php/rce
technique: owasp-crs-paranoia-level-rce-bypass-pl3-minimal-wildcard
tags:
- modsecurity
- owasp-crs
- waf-bypass
- paranoia-level
- command-injection
- rce
- wildcard
- character-range
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:14:46+08:00'
  notes: 已对照原文核对：920270-920274 各 PL 的字符范围与原文摘录一致、PL1/PL2 930120 拦 /bin/cat /etc/passwd 而 /???/??t /???/??ss?? 200（图09）、PL3 重复 ? 触发元字符异常后改用 /?in/cat /et?/passw? 仅 3 个 ? 200（图10）、PL4 920273 字符集无空格与 / 基本无解、PL0 直通（图08）均一致；未复测
url: /docs/web/php/rce/web-php-rce-owasp-crs-paranoia-level-rce-payload-bypass-pl3-minimal-wildcard/
draft: false
kb_aliases:
- OWASP CRS paranoia level 绕过
- tx.paranoia_level
- 920270 920271 920272 920273 920274
- 930120 OS File Access Attempt
- PL3 重复问号绕过
- /?in/cat /et?/passw?
- ModSecurity 分级测试
---

## 一句话结论

OWASP CRS 3.0 的 paranoia level（`tx.paranoia_level` 0–4）决定协议强制规则 920270–920274 的允许字符集：PL0 规则全关，`/bin/cat /etc/passwd` 直接通过；PL1/PL2 字符范围仍含 `?`、`/`、空格，而 OS 文件访问规则 930120 只认字面量，换成 `/???/??t /???/??ss??` 即被放行；PL3 的 920272 去掉 `%` 并用“元字符异常——重复非字符”规则拦大量 `?`，把问号压到 3 个（`/?in/cat /et?/passw?`）就能继续读 passwd；PL4 的 920273 只允许 `& , - . 0-9 : = A-Z _ a-z`，空格与 `/` 都被禁，基本无法绕过。

## 原理

- **paranoia level**：CRS 以 `SecAction ... setvar:tx.paranoia_level=N` 分级，级别越高启用越严格的规则（误报也越多）。原文用同一份 PHP 靶页（`echo 'ok'; print_r($_GET['c']); system($_GET['c']);`）对 ModSecurity + OWASP CRS 3.0 逐级实测。
- **920270–920274 的字符范围（原文摘录 REQUEST-920-PROTOCOL-ENFORCEMENT.conf）**：
  - 920270 PL1：REQUEST_URI / REQUEST_HEADERS / ARGS / ARGS_NAMES，ASCII 1–255（除 NUL）；
  - 920271 PL2：同上，ASCII 9,10,13,32–126,128–255（去控制字符）；
  - 920272 PL3：REQUEST_URI / REQUEST_HEADERS / ARGS / ARGS_NAMES / REQUEST_BODY，ASCII 32–36,38–126（可见 ASCII 去掉 `%`(37)）；
  - 920273 PL4：ARGS / ARGS_NAMES / REQUEST_BODY，仅 38,44–46,48–58,61,65–90,95,97–122，即 `& , - . 0-9 : = A-Z _ a-z`（无空格、无 `/`、无 `?`）；
  - 920274 PL4：REQUEST_HEADERS（不含 User-Agent/Referer/Cookie），32,34,38,42–59,61,65–90,95,97–122。
- **PL1/PL2 为什么通配符能过**：`?`(0x3F)、`/`(0x2F)、空格(0x20) 都在 920271/920272 的允许范围内；PL1/PL2 里真正拦“读文件”的是 930120（OS File Access Attempt），它依赖 `cat`、`/etc/passwd` 等字面量，通配符 payload 不含这些字面量 → 放行。原文实测：`/bin/cat /etc/passwd` 被 930120 拦；`/???/??t /???/??ss??` 返回 200 并输出 passwd。
- **PL3 的变化与最小化绕过**：920272 仍允许 `?`，但大量重复的 `?` 会触发“元字符异常检测警报——重复非字符”类规则而被拦截（原文未给具体规则号）；把通配符减到 3 个：`/?in/cat /et?/passw?`（`/?in`→`/bin`、`/et?`→`/etc`、`/passw?`→`/passwd`）即可通过并读出 passwd。
- **PL4 为什么挡得住**：920273 把参数可用字符收窄到 `& , - . 0-9 : = A-Z _ a-z`，空格(32) 与 `/`(47) 都被禁，而执行外部命令读文件几乎必需空格或斜杠 → 原文结论是 PL4 基本无法绕过。
- **边界**：原文靶页为作者自己的 PHP 页面，不代表真实站点；PL3“重复非字符”阈值原文未给具体数字；是否对 URL 解码后的参数检查、以及 CRS 后续版本的规则号/字符表可能变化。

## 触发条件

- ModSecurity + OWASP CRS 3.0，可用 `tx.paranoia_level` 在 0–4 间切换（原文用 PL0 的 SecAction 逐级配置）。
- 存在可回显的命令注入点（原文为 PHP `system($_GET['c'])`）。
- 请求参数以 URL 编码提交，WAF 对解码后的值套用上述规则。

## 利用步骤

1. 准备靶页并确认连通（`?c=echo+ok`）。
2. 逐级设置 `setvar:tx.paranoia_level=0/1/2/3/4` 并观察返回（403/200）。
3. PL0：`/bin/cat /etc/passwd` 直接 200。
4. PL1/PL2：该 payload 被 930120 拦 → 换 `/???/??t /???/??ss??`（通配符）。
5. PL3：大量 `?` 被“重复非字符”拦 → 换 `/?in/cat /et?/passw?`（仅 3 个 `?`）。
6. PL4：确认 `?`、空格、`/` 均不在 920273 允许字符集内，无法构造读文件命令。

## PoC

```text
# 原文切换级别用的配置（N = 0..4）
SecAction "id:999, phase:1, nolog, pass, t:none, setvar:tx.paranoia_level=N"
```

```text
/?c=/bin/cat+/etc/passwd      → PL0: 200 输出 passwd；PL1/PL2: 被 930120 拦截
/?c=/???/??t+/???/??ss??      → PL1/PL2: 200 输出 passwd
/?c=echo+/???/??ss??          → 200 输出 /etc/passwd（echo 展开 glob 验证字符集放行）
/?c=/?in/cat+/et?/passw?      → PL3: 200 输出 passwd（仅 3 个 ?）
```

## 变体与关联

- 通配符手法细节：[[web-php-rce-bash-wildcard-glob-command-path-waf-bypass-long-ip-reverse-shell]]。
- 既有字面量/黑名单绕过：[[web-php-rce-command-string-path-literal-filter-split-normalize-bypass]]、[[web-php-rce-command-name-blacklist-equivalent-rewrites]]。
- 变体：不同 CRS 版本（3.0 → 3.x/4.x）规则号与字符表可能变化；920272 禁 `%` 后直接用原始 `?`（不 URL 编码 `%3f`）反而能过字符集检查。
- 变体：其他“重复非字符”计数类规则可用缩短负载（更少的 `?`/引号/括号）来规避。

## 检测与防御

- **WAF 配置**：外网业务通常 PL2 起步，高敏业务上 PL3/PL4（接受误报）；对参数先 URL 解码/归一化再匹配；对重复元字符做告警；930120 之外补充解码后再判定的字面量规则。
- **根因**：应用侧禁止拼接 shell（`escapeshellarg` / 参数数组），从源头消除命令注入。
- **观测**：930120、920272/920273、“重复非字符”告警可作为攻击探测信号；对同一 IP 连续触发不同 paranoia 规则的请求做关联告警（说明在分级探测）。
