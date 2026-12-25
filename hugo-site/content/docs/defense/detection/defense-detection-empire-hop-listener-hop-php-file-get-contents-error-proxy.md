---
id: defense-detection-empire-hop-listener-hop-php-file-get-contents-error-proxy
title: Empire Hop Listener 被黑站点代理识别：报错页 file_get_contents(...) failed to open stream … on line 25 指向 hop.php，请求流 受害机→代理 /path/get.php→后端 C2 :3434
type: scenario
domain: defense
path: defense/detection
technique: empire-hop-listener-hop-php-file-get-contents-error-proxy
tags:
- defense
- detection
- threat-hunting
- c2
- empire
- hop-listener
- proxy
- file-get-contents
- compromised-website
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1398
  verified_at: '2026-12-19T22:59:29+08:00'
  notes: 已对照原文及 img/15-17、06 截图核对：两处 WordPress 外观路径的错误页均含 file_get_contents(...) failed to open stream … in … on line 25、Empire hop.php 第 25 行为 file_get_contents、请求流 受害机→代理 /path/get.php→后端 C2 :3434 均与原文一致；识别类卡无 PoC 属正常；原文未给受影响版本。
url: /docs/defense/detection/defense-detection-empire-hop-listener-hop-php-file-get-contents-error-proxy/
draft: false
kb_aliases:
- Empire hop listener 识别
- hop.php line 25 file_get_contents
- 被黑网站作 C2 代理
- C2 proxy 3434 路径 get.php
- hop listener error page indicator
---

## 一句话结论

恶意 dropper 的二次 C2 指向被黑网站上的 PHP 路径（外观像 WordPress 文件，如 `/wp-includes/customize/class-wp-customize-nav-control.php`、`/wp-content/themes/twentyfifteen/get.php`），而访问出错时页面/日志会露出 `Warning: file_get_contents(...): failed to open stream ... in ... on line 25`——第 25 行的 `file_get_contents` 正是 Empire 的 `data/misc/hop.php` Hop Listener 特征；请求链是 受害机 → 代理站 `/path/get.php` → 后端 C2 的 `/path/get.php:3434` → 原路回包，代理层被黑主机用来隐藏真实 C2、被拉黑也不断换。

## 原理

- **Hop Listener 是什么**：Empire 的 hop listener 是把 `hop.php` 放到一台被黑的 Web 服务器（此处是被黑的 WordPress 站）上，受害机只需要访问这台代理站；`hop.php` 用 `file_get_contents` 将请求转发给后端真正的 listener（Empire 默认通常是 80/443 上的 `/path/get.php`，样本里是 `:3434` 端口），再把响应回给受害机。这样外层流量打在被黑站点上，真正的 C2 不直接暴露、也不易被封锁。
- **识别线索 1：报错页**：当代理站无法连上后端（或本地 `file_get_contents` 参数走流失败）时，PHP 会把 warning 直接输出到页面：`Warning: file_get_contents(http://<跳转目标>): failed to open stream: ... in C:\inetpub\wwwroot\ECCC\wp-includes\customize\class-wp-customize-nav-control.php on line 25`。`hop.php` 第 25 行就是 `file_get_contents` 调用（Empire 仓库 `data/misc/hop.php` 第 25 行同位置）；引用的 URL 路径看起来像 WordPress 的常规文件，实为被放置的代理页。
- **识别线索 2：请求流结构**：受害机发到 `http://<被黑站点>/path/get.php`（或外观像 WP 的任意 PHP 路径）→ 代理站将同一 path 转发给 `<后端 C2>:3434/path/get.php`（后端端口 3434 为非标准端口）→ 再按原路把 Reply 传回。pcap 上表现为 受害机→被黑站点 的 HTTP 与 被黑站点→后端C2:3434 的 HTTP 几乎成对出现（内容/长度相近）。
- **为什么有用**：同一 Hades dropper 的两次活动（不同样本、first seen 2018-06-05 与 2018-10-11）都指向不同被黑 WordPress 站，但报错行号/函数一致——说明代理脚本是同模板部署；攻击者使用代理层导致 HTTP 错误页把真实后端的 IP/URL 泄露了出来（`file_get_contents(<目标URL>)` 会显示其后端 URL）。
- **数据点（来自原文，仅作威胁情报参考）**：两个样本的 MD5 与请求首次出现时间 2018-06-05 / 2018-10-11；受害机一侧访问的是 WordPress 主题/核心文件路径；被黑服务器是 Windows/IIS（错误中本地路径 `C:\inetpub\wwwroot\...`）。

## 触发条件

- 存在出站 HTTP 请求指向被黑 WordPress/普通 PHP 站点的「像 WordPress 文件的路径」（如 `.../get.php`、`.../wp-includes/.../*.php`），且该站点响应体里含 PHP `Warning`/`file_get_contents`/`failed to open stream`/`on line 25` 字样。
- 同一时间窗内，被黑站点有到某后端 IP 的非标准端口（如 `:3434`）的 HTTP 请求，且请求 body/长度与受害机发出的相近（代理转发）。
- 受害者侧有 Office 宏/HTA 等 dropper 活动，URL 来自宏解码结果。

## 利用步骤

1. 在受害机/gateway 代理日志中筛出宏 dropper 的 HTTP 请求（Destination 可疑、Path 像 WordPress 文件、User-Agent 异常如 `Windows-Update/7.6.7600.256` 等）。
2. 找到请求对应响应正文：若服务端报错，查找 `file_get_contents(` 与 `on line 25`、`failed to open stream` 以及 `C:\inetpub\wwwroot\...` 之类的本地路径——多用搜索引擎/沙箱抓取历史响应，确认该 URL 是否为 hop listener。
3. 在 pcap/Zeek 日志里关联：该站点同一时间段是否向某个 IP:3434 发 POST/GET（同一路径），请求内容、长度与受害机→站点的一致，成立则是 hop listener 代理链。
4. 抽取 IOC：被黑代理站路径、后端 C2 IP:端口、URL path、用途；向被黑站点的托管方/管理方上报清理 `hop.php`；在边界封禁后端 C2。
5. 排查还有哪些受害机访问了这些 URL（SIEM 日志），把影响面拉出来。

## PoC

无 PoC（调查/识别类）：识别要点是对外 cmdline 解出的 URL 做 HTTP 取回看报错，或在日志里搜 `file_get_contents`、`failed to open stream`、`on line 25`。

```text
命中样例（脱敏）：
Warning: file_get_contents(http://<backend>/wp-includes/.../class-wp-customize-nav-control.php): failed to open stream: ...
in C:\inetpub\wwwroot\<site>\wp-includes\customize\class-wp-customize-nav-control.php on line 25
```

## 变体与关联

- 关联：[[pentest-c2-redirector-wireguard-caddy-cloudflare]]、[[pentest-c2-heroku-free-app-nginx-reverse-proxy-c2-hide]]、[[pentest-c2-cs-nginx-reverse-proxy-ua-restrict-xff-loopback-bind]]、[[pentest-c2-apache-modrewrite-profile-ua-uri-redirector-iptables-hide-teamserver]]（C2 redirector/反代另一类形态）；[[defense-detection-cobaltstrike-http-beacon-response-weak-signature]]（beacon 响应特征）。
- 变体：代理脚本不一定是 hop.php——也可能是 `eval($_POST[...])`、PHP one-liner、WordPress 插件后门、nginx 反代、Cloudflare/Heroku 等外服务；共同点是「站是别人的」「路径像正常 WP 文件」「错误页暴露后端」。
- 变体：Hop listener 的 hop function 可能换行号/文件名（自定义或新版 hop.php），看 `file_get_contents` + 后端 URL + 同一 path 的流量呼应更可靠。
- 边界：若后端一直开着（无错误）则看不到 Warning——只能靠「代理站→后端:非标准端口」的流量对与恶意宏 URL 的组合判断。

## 检测与防御

- 检测规则：HTTP 响应体包含 `file_get_contents(` & `failed to open stream` & `on line 25`；出站访问的 URL 路径匹配 `wp-(includes|content)/.*\.php$` 但域名非该组织 WordPress 资产清单内。
- 流量狩猎：Zeek/SIEM 关联「内网机 A → 被黑站 X 的 /...(php)」与「X → 某 IP:3434 的相同 URI」；或 Site 到 非标端口 3434 的出站 HTTP。
- 处置：对代理站上 wwwroot 做 WebShell 排查（查找 hop.php/含 file_get_contents 的异常 PHP，看 IIS 日志里的可疑写入）；对受害机隔离、终止 dropper/宏并在内网扫 URL IOC。
- 防护方提醒：错误报告对外暴露应关闭（`display_errors=Off`）；站点被黑后攻击者利用的正是「托管有机可乘」；定期扫描 WordPress 站被放置 PHP。
