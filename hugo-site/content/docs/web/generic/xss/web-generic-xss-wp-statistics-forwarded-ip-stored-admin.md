---
id: web-generic-xss-wp-statistics-forwarded-ip-stored-admin
title: WP Statistics 存储型 XSS：插件按 X-Forwarded-For 取访客 IP 且不校验，header 中的 payload 入库后在管理后台访客模块渲染执行
type: scenario
domain: web
path: web/generic/xss
technique: proxy-header-ip-stored-xss
tags:
- web
- xss
- stored-xss
- wordpress
- plugin
- x-forwarded-for
- ip-spoofing
- waf
- admin
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: < 12.6.7（修复版本 12.6.7）
verification:
  verified_by: V1263
  verified_at: '2026-12-14T17:41:09+08:00'
  notes: 已对照原文核对：get_IP 取 header 后按逗号遍历、filter_var 校验失败保留原值、修复 diff sanitize_text_field→esc_html 均与原文及截图一致；affected_versions <12.6.7 与原文修复版本 12.6.7 一致；原文未给出具体 payload 与 CVE，卡片已注明
url: /docs/web/generic/xss/web-generic-xss-wp-statistics-forwarded-ip-stored-admin/
draft: false
kb_aliases:
- WP Statistics XSS
- X-Forwarded-For 存储型 XSS
- 访客 IP 存储型 XSS
- header 取 IP 未校验 XSS
- WP Statistics get_IP 漏洞
---

## 一句话结论

WP Statistics 在 12.6.7 之前的版本中，当站点把插件配置为用 `X-Forwarded-For` 等 HTTP header 识别访客 IP 时，`get_IP()` 不会把 header 值校验为合法 IP，而是把未通过 `FILTER_VALIDATE_IP` 的原值直接当作访客 IP 存储；攻击者在 header 中构造的 XSS payload 因此进入统计库，并在管理后台的 Top Visitors、在线用户、最近访问者等模块渲染时执行，构成未认证存储型 XSS（默认使用 `REMOTE_ADDR` 的配置不受影响）。

## 原理

- 使用 WAF/代理的站点无法从连接地址得到真实访客 IP，通常改为信任防火墙写入的 header（如 `X-Forwarded-For`、`X-Sucuri-ClientIP`）；WP Statistics 的设置页提供 `Use HTTP_X_FORWARDED_FOR` 等选项，选中后 `$ip_method` 即为对应 `$_SERVER` 键。
- `class-wp-statistics.php` 的 `get_IP()` 逻辑：先 `$this->ip = $_SERVER[$ip_method]`（原文漏洞版本未做 IP 校验/转义），随后把该值按逗号分隔逐段 `trim` 并用 `filter_var(..., FILTER_VALIDATE_IP)` 校验；**只有校验通过才会用该段覆盖 `$user_ip`**。当 header 只含一段非法值（如 XSS payload）时，`filter_var` 返回 false，`$user_ip` 保持原始 payload，最后经 `else` 分支赋给 `$this->ip` 并返回。
- 该 IP 值作为访客信息写入统计表；后台页面在渲染 Top visitors、online users、最近访问者时把 IP 直接拼进 HTML，未做输出转义。攻击者的 payload 随 IP 一起入库，管理员打开统计页面即触发。
- 利用前提是攻击者能控制到达站点的 forwarded 值：要么 WAF 可被绕过（请求不经 WAF 直达站点），要么 WAF 被配置为原样保留已存在的 forwarded header。多层代理下 `X-Forwarded-For` 会累积多个 IP，插件遍历取最后一个合法 IP，非法段不会被选中——因此 payload 需以单个非法段形式出现。
- 修复（12.6.7）：对取到的 header 值做输出转义（原文 diff 为 `sanitize_text_field` 改为 `esc_html`），并在渲染前过滤，payload 在页面输出时失效。

## 触发条件

- WP Statistics < 12.6.7。
- 插件被配置为使用 header 取访客 IP（如 `HTTP_X_FORWARDED_FOR`），而非默认 `REMOTE_ADDR`。
- 攻击者的 forwarded header 能原样到达站点（WAF 可绕过或被配置为保留已有 header）。
- 管理员会查看统计后台（Top Visitors/在线用户/最近访问者）页面。
- 默认 `REMOTE_ADDR` 配置不受影响。

## 利用步骤

1. 探测/确认插件设置：访问插件设置页或探测统计页面，确认站点使用 `X-Forwarded-For` 等 header 识别 IP。
2. 构造请求，在 header 中放入单段非法 IP 形式的 XSS payload（保证 `filter_var` 校验失败、原值被保留），如：
   `X-Forwarded-For: <payload>`
3. 请求被插件记录为访客 IP 并写入统计表。
4. 管理员打开 Top Visitors、在线用户或最近访问者页面，payload 在后台页面渲染执行（可结合后台权限发起 CSRF/操作）。

## PoC

```bash
# 前提：插件设置为 Use HTTP_X_FORWARDED_FOR；payload 为单段非法 IP 值
curl -s http://target/ -H 'X-Forwarded-For: <xss-payload>'
# 管理员访问统计后台后触发；WAF 需可绕过或保留原始 header
```

无通用成品 payload（原文未给出具体弹窗字符串），实际 payload 需按后台输出位置的上下文构造。

## 变体与关联

- 关联：后台盲打型存储 XSS 的通用手法见 [[web-generic-xss-admin-blind-stored-registration]]；本卡的特有入口是“代理 header 取 IP”。
- 关联：同样因信任 `X-Forwarded-For` 导致防护失效的案例见 [[web-generic-auth-login-rate-limit-bypass-cookie-xff]]（IP 限速绕过）；本卡把该信任问题落到存储型 XSS。
- 变体：`HTTP_CLIENT_IP`、`HTTP_X_FORWARDED`、防火墙自定义字段（如 `X-Sucuri-ClientIP`）在插件中同样是可选 IP 来源，配置对应选项时具有相同问题；多层代理场景需注意非法段会被合法段覆盖的取值逻辑。
- 边界：WAF 覆盖/清除 forwarded header、插件保持默认 `REMOTE_ADDR`、或已升级到 12.6.7+ 时不可利用。

## 检测与防御

- 检测：Web 日志中出现 `X-Forwarded-For` 等 header 含 HTML/脚本特殊字符的请求；统计插件访客 IP 字段存在非 IP 格式内容；管理后台页面渲染时出现异常脚本。
- 防御：升级 WP Statistics 至 12.6.7+；对取到的 IP 先用 `filter_var(FILTER_VALIDATE_IP)` 校验再入库，输出时统一 `esc_html`/`esc_attr` 转义；WAF 配置为覆盖而非保留客户端传入的 forwarded header，并确保站点只接受来自 WAF 的连接；后台页面开启 CSP 降低 XSS 影响。
