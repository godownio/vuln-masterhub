# CORS

## 这层是什么

跨域配置错误与凭证泄露。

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
| [CORS Origin 正则点号可选缺陷（.*\.?victim\.com$）：注册以目标域名结尾的形似域名（eviltarget.com）通过白名单，带凭证跨域读取](web-generic-cors-origin-regex-lookalike-domain-credentials-read.md) | verified | medium | 2026-12-20 |
| [CORS 允许 Origin: null 的绕过：sandbox iframe 承载 data:/srcdoc 制造 null 源，带凭证跨域读取响应](web-generic-cors-null-origin-sandbox-iframe-read.md) | verified | high | 2026-11-14 |
| [CORS 正则放行域名后非字母数字后缀 + 浏览器容忍特殊字符主机名：用 victim.com_.attacker.com（多浏览器）或 victim.com{.attacker.com（Safari）通过白名单带凭证读取](web-generic-cors-special-char-hostname-regex-port-suffix-bypass.md) | verified | medium | 2026-12-20 |
| [CORS 白名单不限制协议：HTTPS 站点信任 http:// Origin，MITM 注入任意 HTTP 页面即可带凭证读取 HTTPS 数据](web-generic-cors-scheme-not-restricted-http-origin-mitm-https-read.md) | verified | medium | 2026-12-14 |
| [CORS 缺 Vary：Origin 的客户端缓存投毒：自定义头反射 XSS 经跨域请求写入浏览器缓存后随导航触发](web-generic-cors-missing-vary-client-cache-poisoning-header-xss.md) | verified | medium | 2026-12-14 |
| [CORS 通配白名单绕过：子域名通配 *.victim.com 需先控制子域（子域接管/子域 XSS），前置域名通配 victim.com.attacker.com 用攻击者域名直接带凭证读取](web-generic-cors-wildcard-subdomain-predomain-credentials-read.md) | verified | medium | 2026-12-14 |
| [CORS 通配符 Access-Control-Allow-Origin: *：任意站点匿名跨域读取接口响应（* 与 Allow-Credentials 不兼容，不能带凭证）](web-generic-cors-wildcard-star-anonymous-read.md) | verified | medium | 2026-12-17 |
| [DNS 重绑定攻击以太坊客户端本地 JSON-RPC（8545）：短 TTL 域名等 60 秒缓存过期后解析到 127.0.0.1，隐藏 iframe 同源读取 eth_accounts 并经 eth_sendTransaction 转走未锁定账户的以太币](web-generic-cors-ethereum-geth-jsonrpc-dns-rebinding-steal-eth.md) | verified | high | 2026-12-17 |
| [go-ethereum HTTP RPC 默认 CORS 允许所有域（commit 5e29f4b 回归）：未设 --rpccorsdomain 时空 allowedOrigins 数组被 rs/cors 判为 allowedOriginsAll，任意网页可直接 XHR localhost:8545 JSON-RPC 并读响应](web-generic-cors-geth-http-rpc-default-cors-allow-all-origins.md) | verified | high | 2026-12-17 |
| [MLflow ≤ 3.4.0 DNS Rebinding：REST Server 缺 Host/Origin 校验，恶意网页同源调用本地 API 读写实验数据（CVE-2025-14279）](web-generic-cors-mlflow-dns-rebinding-missing-host-validation.md) | verified | medium | 2026-11-06 |
| [Nginx if ($http_origin ~* ...) 的 Origin 正则分支漏写 $ 结尾锚点：^https://www\.victim\.ru 只做前缀匹配，https://www.victim.ru.attacker.example 命中并回显 ACAO+ACAC 带凭证读取](web-generic-cors-nginx-origin-regex-alternation-missing-end-anchor.md) | verified | medium | 2026-12-20 |
| [Ollama OLLAMA_ORIGINS 桌面协议通配符：受信来源页面跨域调用本地 API](web-generic-cors-ollama-desktop-origin-wildcard-csrf.md) | verified | medium | 2026-11-05 |
| [OPTIONS 预检鉴权缺失导致对象/方法/请求头枚举](web-generic-cors-options-preflight-authz-oracle.md) | verified | high | 2026-11-04 |
| [Safari 主机名容忍反引号（%60）导致 CORS 解析器差异：Origin 形如 example.com`.attacker.net 被服务端误判为受信域](web-generic-cors-safari-backtick-hostname-parser-whitelist-bypass.md) | verified | low | 2026-12-14 |
| [VMware Fusion amsrv 本地 REST API 无鉴权：恶意网页经 XHR 读取 /api/internal/vms 泄露 VM 列表、宿主机路径与内网 IP（CVE-2019-5514）](web-generic-cors-vmware-fusion-amsrv-local-api-info-leak.md) | verified | medium | 2026-12-17 |
| [反射任意 Origin + Allow-Credentials true：跨域带凭证读取接口响应](web-generic-cors-reflect-origin-credentials-read.md) | verified | high | 2026-11-10 |
| [无凭证 CORS 的滥用：当受害者的网络位置本身就是身份验证（基于 IP 的内网鉴权）时，把受害者浏览器当代理跨域访问内网应用并读取响应，危害类 DNS 重绑定](web-generic-cors-no-credentials-ip-auth-intranet-browser-proxy.md) | verified | low | 2026-12-20 |
| [错配 CORS 预检击穿“强制 application/json 防 CSRF”：OPTIONS 回 Access-Control-Allow-Origin: * 且 Allow-Headers 含 Content-Type，跨源 JSON POST 预检通过并被服务端处理](web-generic-cors-preflight-options-wildcard-allow-headers-json-csrf.md) | verified | high | 2026-12-22 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
