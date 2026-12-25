---
id: web-generic-ssrf-nginx-internal-location-rewrite-variable-proxy-pass
title: Nginx internal 位置可被 rewrite ... last 触达：外部路径经 rewrite ^/(.*)/some$ /$1/ last 变成内部请求，命中 internal location 的变量 proxy_pass $proxy_proto://$proxy_host/$proxy_path 由攻击者控制代理由主机形成 SSRF
type: scenario
domain: web
path: web/generic/ssrf
technique: nginx-internal-location-rewrite-variable-proxy-pass-ssrf
tags:
- web
- nginx
- ssrf
- misconfiguration
- reverse-proxy
- proxy-pass
- internal
- rewrite
- regex-capture
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:08:14+08:00'
  notes: 已对照原文核对：internal location 正则捕获 $proxy_proto/$proxy_host/$proxy_path 与 rewrite ^/(.*)/some$ /$1/ last 配置、nginx 内部请求来源清单（error_page/index/random_index/try_files、X-Accel-Redirect、SSI include virtual/addition、rewrite）、缺少 internal 的经典错误写法均与原文一致；请求示意为按配置推导（原文无抓包），已在卡内注明；未实测
url: /docs/web/generic/ssrf/web-generic-ssrf-nginx-internal-location-rewrite-variable-proxy-pass/
draft: false
kb_aliases:
- nginx internal 位置 SSRF
- internal 位置被 rewrite 绕过
- 不安全的内部重定向
- unsafe internal redirect
- proxy_pass $proxy_proto $proxy_host
- internal-proxy SSRF
- X-Accel-Redirect internal
---

## 一句话结论

给 location 加 `internal;` 只阻止外部直接访问；按 nginx 文档，由 `rewrite` 改变的请求、`error_page`/`index`/`random_index`/`try_files` 重定向的请求、上游 `X-Accel-Redirect` 重定向的请求、SSI `include virtual` 与 addition 模块形成的子请求都属于「内部请求」。若配置里存在一条能由外部触发的改写（如 `rewrite ^/(.*)/some$ /$1/ last;`），把外部路径改写进带 `internal;` 且用变量拼 `proxy_pass` 的 location（`proxy_pass $proxy_proto://$proxy_host/$proxy_path;`），攻击者只要让路径以 `/some` 结尾，就能借 rewrite 进入该 internal location，并自选协议、主机与路径，让 nginx 以自身身份代为请求——SSRF。

## 原理

- **SSRF 的前提**：当攻击者能控制代理服务器地址时，nginx 会被迫发出任意请求。原文给出两类导致 SSRF 的配置错误：缺少 `internal` 指令；不安全的内部重定向。
- **缺少 internal 的经典错误**（原文）：
  ```nginx
  location ~ /proxy/(.*)/(.*)/(.*)$ {
      proxy_pass $1://$2/$3;
  }
  ```
  攻击者完全控制代理地址，可代表 nginx 发请求。
- **不安全的内部重定向**：设想配置里有只供内部使用、且用请求数据作为被代理地址的 location：
  ```nginx
  location ~* ^/internal-proxy/(?<proxy_proto>https?)/(?<proxy_host>.*?)/(?<proxy_path>.*)$ {
      internal;
      proxy_pass $proxy_proto://$proxy_host/$proxy_path ;
      proxy_set_header Host $proxy_host;
  }
  ```
- **nginx 对「内部请求」的定义**（原文引用文档）：
  - 由 `error_page`、`index`、`random_index`、`try_files` 指令重定向的请求；
  - 上游服务器通过响应头 `X-Accel-Redirect` 重定向的请求；
  - 由 SSI 模块 `include virtual` 命令、addition 模块指令形成的子请求；
  - 由 `rewrite` 指令改变的请求。
- **rewrite 击穿 internal**：`rewrite ^/(.*)/some$ /$1/ last;` 会把任何以 `/some` 结尾的外部请求改写成"去掉 `/some`"的新 URI 并以 `last` 重新匹配 location——这正属于「由 rewrite 改变的内部请求」，可以命中 `internal;` 标记的 location。于是 `GET /internal-proxy/http/169.254.169.254/latest/meta-data/some` 被改写成 `/internal-proxy/http/169.254.169.254/latest/meta-data/`，命中上面的正则：`$proxy_proto=http`、`$proxy_host=169.254.169.254`、`$proxy_path=latest/meta-data/`，nginx 代请求 `http://169.254.169.254/latest/meta-data/` 并把响应带回。直接请求 `/internal-proxy/...`（不带 `/some` 后缀、不触发 rewrite）则会因 `internal` 返回 404。
- **为什么 internal 给人错觉**：它只检查请求是否为内部来源，并不能区分"内部跳转目标"是否被外部数据塑造；只要 rewrite（或 error_page/try_files/X-Accel-Redirect/SSI）能把用户输入带进内部 location 的变量里，`internal` 就形同虚设。
- **修复原则**（原文）：只用 internal location 做代理；尽可能禁止用户传输数据；保护被代理的地址——主机数量有限时硬编码用 `map` 选择，能列出所有可能主机时对地址签名。

## 触发条件

- nginx 配置中存在带 `internal;` 的 location，其 `proxy_pass` 目标含由正则捕获/请求数据决定的变量（协议、主机、路径均可来自请求）。
- 存在能从外部把请求改写到该 internal location 的入口：一条不安全 `rewrite`（最常见）、可被外部命中的 `error_page`/`try_files`、可控上游的 `X-Accel-Redirect`、SSI `include virtual` 等。
- nginx 主机到攻击者指定目标网络可达；响应可经 nginx 回显（有回显或可用侧信道）。

## 利用步骤

1. 拿到配置线索（泄露/审计/行为差分），确认存在 `internal;` 的代理 location 与能触发它的 rewrite 规则（注意 rewrite 要求的后缀，如 `/some`，以及 `last` 重新匹配的语义）。
2. 构造外部请求：让路径后半段成为 `/internal-proxy/<proto>/<host>/<path>`，并满足 rewrite 正则（以 `/some` 结尾）。
3. 观察响应：若返回被代理内容（内网页面、服务 banner、云元数据文本），即由 nginx 代请求成功。
4. 探测内网与云元数据地址（按目标网络可达性构造路径）；如有回显可继续读敏感接口。
5. 没有 rewrite 时，排查其余内部请求来源：`error_page` 目标、`try_files`、上游 `X-Accel-Redirect`、SSI `include virtual` 是否可被外部数据塑造并指向该 internal location。

原文只给出配置与原理说明，未附实测抓包；上述请求路径为按配置正则推导的示意。

## PoC

存在问题的配置组合（原文两段拼合）：

```nginx
# 外部可触发的 rewrite：以 /some 结尾的路径被改写为新 URI 并重新匹配 location
rewrite ^/(.*)/some$ /$1/ last;

location ~* ^/internal-proxy/(?<proxy_proto>https?)/(?<proxy_host>.*?)/(?<proxy_path>.*)$ {
    internal;
    proxy_pass $proxy_proto://$proxy_host/$proxy_path ;
    proxy_set_header Host $proxy_host;
}
```

攻击请求示意（目的是让 rewrite 把请求变成 `/internal-proxy/http/169.254.169.254/latest/meta-data/`）：

```http
GET /internal-proxy/http/169.254.169.254/latest/meta-data/some HTTP/1.1
Host: target.example
```

说明：rewrite 的 `^/(.*)/some$` 捕获 `$1 = internal-proxy/http/169.254.169.254/latest/meta-data`，改写结果为 `/internal-proxy/http/169.254.169.254/latest/meta-data/`，命中上面的正则后 `$proxy_host=169.254.169.254`、`$proxy_path=latest/meta-data/`。若直接请求 `/internal-proxy/...`（不带 `/some`）不触发 rewrite，会因 `internal;` 得到 404。

缺少 internal 的等价错误配置（原文，无 `internal;` 时任何外部请求可直接命中）：

```nginx
location ~ /proxy/(.*)/(.*)/(.*)$ {
    proxy_pass $1://$2/$3;
}
```

## 变体与关联

- 关联：[[web-generic-ssrf-nginx-proxy-pass-variable-regex-capture-host]]——同一类「变量 `proxy_pass` 上游可控」SSRF；该卡是 `proxy_pass http://$1` 直接由路径捕获主机、未涉及 `internal` 位置；本卡补充「`internal;` 不是安全边界：rewrite 等内部跳转可触达、以及 nginx 内部请求的完整来源清单」。
- 变体：把外部输入变成内部请求的其他途径——`error_page` 指向该 internal location、`try_files` 最后一项、SSI `include virtual`、addition 模块子请求、上游 `X-Accel-Redirect`（需可控上游）。
- 变体：`rewrite ... redirect` 或 `return 30x` 产生的是外部重定向，不进入内部 location；需 `last`/`break` 类内部改写或内部重定向来源。
- 边界：主机被硬编码/`map` 限定、或对地址做签名校验时，攻击者无法自选 `$proxy_host`。

## 检测与防御

- 只把 `internal;` location 用于内部代理，并确保它们只能通过受控的内部重定向到达。
- 不要让用户数据参与 `proxy_pass` 地址：被代理主机有限时硬编码并用 `map` 做选择；能枚举所有可能主机时对地址做签名校验。
- 审计所有 `rewrite`/`error_page`/`try_files` 等内部跳转来源，确认其目标不会被外部输入改写成指向带变量 `proxy_pass` 的 location。
- 检测：访问日志中出现 `/internal-proxy/` 或带 `/some` 后缀的异常路径；nginx 进程对元数据地址/内网敏感端口的出向连接。
