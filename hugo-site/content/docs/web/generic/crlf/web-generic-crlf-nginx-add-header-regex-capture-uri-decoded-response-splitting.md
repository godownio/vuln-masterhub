---
id: web-generic-crlf-nginx-add-header-regex-capture-uri-decoded-response-splitting
title: Nginx location 正则命名捕获 + add_header 输出解码后的 $uri：/v1/((?<action>[^.]*)\.json)?$ 配 add_header X-Action $action，路径中 %0d%0a 解码后令 $action 含 CRLF 注入任意响应头
type: scenario
domain: web
path: web/generic/crlf
technique: nginx-add-header-regex-capture-decoded-uri-crlf-response-splitting
tags:
- web
- nginx
- crlf
- http-splitting
- response-splitting
- header-injection
- add_header
- regex-capture
- misconfiguration
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:08:03+08:00'
  notes: '已对照原文核对：location ~ /v1/((?<action>[^.]*)\.json)?$ + add_header X-Action $action 配置、%0d%0a 解码后 [^.]* 捕获 CRLF 的请求与响应 PoC（X-Action: see below / x-crlf-header:injected）与原文逐字一致；未实测'
url: /docs/web/generic/crlf/web-generic-crlf-nginx-add-header-regex-capture-uri-decoded-response-splitting/
draft: false
kb_aliases:
- nginx http_splitting
- nginx add_header CRLF
- $uri 解码 响应拆分
- 正则命名捕获变量注入响应头
- X-Action $action
- '%0d%0a 注入响应头'
- nginx 响应头注入
---

## 一句话结论

Nginx 在匹配 location 之前已对请求路径做了百分号解码（`$uri`/`$document_uri` 是解码后的值）；若 location 用正则命名捕获从路径取值（如 `location ~ /v1/((?<action>[^.]*)\.json)?$` 的 `$action`），再把它交给 `add_header X-Action $action;` 输出，而正则的字符范围没有排除换行，`%0d%0a` 就会先解码成 CRLF 被 `[^.]*` 一起捕获；`add_header` 既不编码也不校验，响应头被拆成两行，攻击者可以注入任意响应头（原文示例注入 `x-crlf-header:injected`）。

## 原理

- **HTTP splitting（HTTP 响应拆分）**：向 Nginx 创建的请求或响应中插入换行 `\n` 或 `\r\n` 而产生；Nginx 侧是响应拆分（把本属于头值的 CRLF 变成新的响应头行）。
- **需要警惕的三类输入**（原文）：
  1. 创建请求/响应的指令里使用可能含 CRLF 的变量，例如 `rewrite`、`return`、`add_header`、`proxy_set_header`、`proxy_pass`；
  2. `$uri` 与 `$document_uri`——它们包含 URL 解码后的值；
  3. 在某个范围内快速匹配的变量，例如 `(?P<myvar>[^.]+)` / `(?<action>[^.]*)` 这类正则命名捕获。
- **利用链四步**（原文对 PoC 的解释）：
  1. `add_header` 不编码、不校验输入值；
  2. 路径值在进入 location 处理之前先规范化（百分号解码）；
  3. `$action` 由特定范围的正则 `[^.]*` 给出——它匹配除点号外任意字符，包含 CR/LF；
  4. 于是 `$action` 的值变成 `see below\r\nx-crlf-header:injected`，在 `add_header` 里使用时 CRLF 后内容成为新的响应头行。
- **请求到响应**：`GET /v1/see%20below%0d%0ax-crlf-header:injected.json` → 解码后路径为 `/v1/see below\r\nx-crlf-header:injected.json` → 命中 `location ~ /v1/((?<action>[^.]*)\.json)?$`，`$action` 捕获 `see below\r\nx-crlf-header:injected` → 响应出现两行：`X-Action: see below` 与新头 `x-crlf-header:injected`。
- **可达危害**：任意响应头注入/响应拆分——可伪造 `Set-Cookie`、`Content-Type`、`Location` 等头，与缓存/浏览器解析组合可进一步放大（按目标场景验证）。

## 触发条件

- Location 使用正则捕获（或其他取自解码后 `$uri` 的变量）并写入 `add_header`（或 `return`、`proxy_set_header`、`proxy_pass`、`rewrite`）。
- 捕获正则的字符范围允许 CR/LF（如 `[^.]*`、`[^/]+` 未排除 `\s`/`\r\n`）。
- 请求路径在 location 匹配前被百分号解码（nginx 的 `$uri` 行为），攻击者可在路径中放入 `%0d%0a`。
- 该变量确实被输出到响应头等可被换行截断的位置。

## 利用步骤

1. 审计/探测 nginx 配置：找形如 `location ~ ...(?<name>...)` 且把捕获变量用在 `add_header`（或 return/rewrite 等）的位置。
2. 构造路径：把 `%20`、`%0d%0a` 和想注入的头文本放进捕获范围，并按正则要求补上后缀（本例 `.json`）。
3. 发送形如 `GET /v1/see%20below%0d%0ax-crlf-header:injected.json HTTP/1.0` 的请求。
4. 观察响应头是否被拆出新行；按需替换注入内容（如 `Set-Cookie`、`Content-Type` 等）验证影响。
5. 注意不同 nginx 版本对 `$uri` 解码与 CR/LF 的处理可能有差异，以目标实测为准。

## PoC

存在问题的配置（原文）：

```nginx
server {
    listen 80 default;
    location ~ /v1/((?<action>[^.]*)\.json)?$ {
        add_header X-Action $action;
        return 200 "OK";
    }
}
```

利用请求（原文）：

```http
GET /v1/see%20below%0d%0ax-crlf-header:injected.json HTTP/1.0
Host: localhost
```

原文给出的响应：

```http
HTTP/1.1 200 OK
Server: nginx/1.11.10
Date: Mon, 13 Mar 2017 21:21:29 GMT
Content-Type: application/octet-stream
Content-Length: 2
Connection: close
X-Action: see below
x-crlf-header:injected

OK
```

可见 `X-Action` 的值在 `see below` 处被 CRLF 截断，`x-crlf-header:injected` 成为独立响应头。

## 变体与关联

- 关联：[[web-generic-crlf-nginx-uri-location-set-cookie]]——同属「nginx 解码后的 `$uri` 进响应头」根因，但那条链是 `error_page` 命名 location 里 `return 302 "...error_path=$uri"` 把 CRLF 注入 `Location` 头进而注入 `Set-Cookie`；本条是正则命名捕获变量进 `add_header` 注入任意响应头，配置形态与落点不同。
- 变体：变量换成 `$arg_*`（URL 参数）或请求头变量（`$http_*`）拼进 `add_header`/`return`/`proxy_set_header`，同样可能带入 CRLF。
- 变体：`rewrite`/`proxy_pass` 中使用 `$uri` 时同理（向 nginx 发起的上游请求注入头/拆请求）。
- 边界：改用 `$request_uri`（原始未解码）或限制正则不含空白/换行后，攻击不成立。

## 检测与防御

- 用安全的变量：用 `$request_uri` 代替 `$uri`；必要时校验 `$uri`。
- 正则禁止换行：写 `/some/(?<action>[^/\s]+)` 而不是 `/some/(?<action>[^/]+)`（把 `\s` 或 `\r\n` 排除在捕获范围外）；对写入响应头的变量做白名单（`map`）。
- 不在 `add_header`/`return` 中直接拼用户可控变量。
- 检测：访问日志路径含 `%0d%0a`/`%0a`/`%0d`；响应头出现非配置的异常头。
