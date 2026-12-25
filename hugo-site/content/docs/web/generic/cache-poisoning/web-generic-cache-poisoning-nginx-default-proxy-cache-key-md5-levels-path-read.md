---
id: web-generic-cache-poisoning-nginx-default-proxy-cache-key-md5-levels-path-read
title: Nginx 默认 proxy_cache_key 的缓存文件路径可预测：MD5($scheme$proxy_host$request_uri) 按 levels=1:2 分级落到 /tmp/mycache 下，诱管理员访问后即可用任意文件读拿到缓存内容
type: scenario
domain: web
path: web/generic/cache-poisoning
technique: nginx-default-proxy-cache-key-md5-levels-path-read
tags:
- web
- nginx
- proxy-cache
- cache-key
- md5
- levels
- arbitrary-file-read
- xxe
- ctf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1456
  verified_at: '2026-12-21T05:19:45+08:00'
  notes: 已对照原文 nginx 缓存题节核对：nginx.conf 配置、默认 proxy_cache_key=$scheme$proxy_host$request_uri、MD5(http://bugweb.app:8000/write_plan/a.js/)=6fcfa7b1e6bad837b70dc98c9b82b43b（已复算一致）、levels=1:2 目录 b/43、/static../ alias 穿越读缓存、缓存中 FTP 凭据→XXE /proc/net/arp→内网扫描后段均与原文一致；凭据与 flag 文件名未入卡；无比赛名。
url: /docs/web/generic/cache-poisoning/web-generic-cache-poisoning-nginx-default-proxy-cache-key-md5-levels-path-read/
draft: false
kb_aliases:
- nginx 默认 proxy_cache_key
- proxy_cache 缓存文件路径计算
- levels=1:2 MD5 路径
- 缓存文件任意文件读
- proxy_cache 缓存内容读取
- web cache 文件路径预测
---

## 一句话结论

Nginx 在 `location ~* \.(css|js|gif|png)` 上开了 `proxy_cache` 且未显式设置 `proxy_cache_key` 时，缓存键取默认值 `$scheme$proxy_host$request_uri`，缓存文件名就是它的 MD5；目录按 `proxy_cache_path ... levels=1:2` 分级：第一级目录取 MD5 最后 1 个字符，第二级取 MD5 倒数第 2、3 个字符，文件名为 MD5 全串（如 `/tmp/mycache/b/43/6fcfa7b1e6bad837b70dc98c9b82b43b`）。把带静态后缀的"怪异路由"（如 `/write_plan/a.js/`）发给管理员访问触发缓存后，用任意文件读（同机的 nginx alias 目录穿越 `/static../tmp/mycache/...`）读该缓存文件，即可拿到只对管理员可见的页面内容/凭据。

## 原理

- **nginx 配置（由 `/static../etc/nginx/nginx.conf` 目录穿越读到）**：
  - `proxy_cache_path /tmp/mycache levels=1:2 keys_zone=my_cache:10m max_size=10g inactive=30s use_temp_path=off;`
  - `location ~* \.(css|js|gif|png) { proxy_cache my_cache; proxy_cache_valid 200 30s; proxy_pass http://bugweb.app:8000; proxy_set_header Host $host:$server_port; proxy_ignore_headers Expires Cache-Control Set-Cookie; }`
  - `location /static { alias /home/; }`
- **默认缓存键**：未设 `proxy_cache_key` 时用 nginx 默认 `$scheme$proxy_host$request_uri`。请求 `http://IP:4455/write_plan/a.js/`，键是 `http://bugweb.app:8000/write_plan/a.js/`（scheme + proxy_pass 主机 + 完整 request_uri），MD5 = `6fcfa7b1e6bad837b70dc98c9b82b43b`。
- **levels=1:2 的落盘路径**：`levels=1:2` 表示取 MD5 末尾 1 位作一级子目录，再取倒数第 3、第 2 位（倒序）作二级子目录：`hash[-1]` / `hash[-3:-1]` / `hash` → `/tmp/mycache/b/43/6fcfa7b1e6bad837b70dc98c9b82b43b`。
- **"怪异路由"**：后端路由是前缀/非锚定匹配，`/editxxxxx` 等同于 `/edit`，`/write_plan/a.js/` 仍命中 write_plan 路由；而 URI 以 `.js/` 结尾被 `~* \.(css|js|gif|png)` 的 location 捕获 → 该响应被 proxy_cache 缓存（`proxy_ignore_headers ... Set-Cookie` 且对 200 缓存 30s，带凭证的管理员响应也被存）。
- **读取缓存**：nginx 与后端不在同一环境（后端读不到 nginx 容器的文件），但同一台 nginx 上 `/static../` 的 alias 目录穿越可以读到 `/tmp/mycache/...`（`alias /home/` + `..` 回到根文件系统），把缓存文件内容读出来即可。
- **后续横向**：缓存内容里拿到 FTP 账号口令 → 登录 FTP；另用后端 `import_and_export` 的 XXE 读 `/proc/net/arp` 发现内网 172.18.0.1~4 四台主机 → FTP 扫描这 4 个 IP，在 172.18.0.4 上找到 flag 文件。

## 触发条件

- nginx 使用 `proxy_cache` 且未显式设置 `proxy_cache_key`（默认 `$scheme$proxy_host$request_uri`）；
- 能读到 nginx 配置以获知 `proxy_cache_path`、`levels`、`proxy_pass` 主机与缓存 location 正则（如通过 alias 目录穿越）；
- 存在会被缓存且能携带受害者敏感数据的页面，并有一个能诱导管理员/受害者访问的入口（bot/举报/留言）；
- 存在另一条能读到 nginx 进程所在文件系统的任意文件读（同机 alias 目录穿越、XXE 等）；
- 缓存 URL 可控（路由非锚定 + 后缀正则可被"路径 + 静态后缀"满足）。

## 利用步骤

1. 目录穿越读 nginx 配置：`GET /static../etc/nginx/nginx.conf`，记录 `proxy_cache_path /tmp/mycache levels=1:2`、缓存 location 的 `~* \.(css|js|gif|png)` 与 `proxy_pass` 上游（`proxy_host`）。
2. 选一个需要管理员权限的敏感路由，构造成能命中静态后缀正则的 URL（如 `/write_plan/a.js/`；路由只看前缀），计算缓存键与 MD5，按 levels=1:2 得到缓存文件绝对路径。
3. 把该 URL 发给管理员（bot）访问，让带凭证的 200 响应写入缓存（`proxy_ignore_headers Set-Cookie` 保证即使带 Set-Cookie 照样缓存）。
4. 用目录穿越读缓存文件：`GET /static../tmp/mycache/<hash[-1]>/<hash[-3:-1]>/<md5>`，拿到缓存内容（含凭据）。
5. 用拿到的凭据登录 FTP 等后续服务；配合 XXE 读 `/proc/net/arp` 找内网其他容器主机并逐个扫描。
6. 在找到的容器上取 flag 文件。

## PoC

```python
import hashlib

key = "http://bugweb.app:8000/write_plan/a.js/"       # $scheme$proxy_host$request_uri
h = hashlib.md5(key.encode()).hexdigest()             # 6fcfa7b1e6bad837b70dc98c9b82b43b
cache_path = f"/tmp/mycache/{h[-1]}/{h[-3:-1]}/{h}"   # /tmp/mycache/b/43/6fcfa7b1...
print(cache_path)

# 1) 诱管理员访问: http://target:4455/write_plan/a.js/
# 2) 读取缓存(同机 alias 目录穿越): http://target:4455/static../tmp/mycache/b/43/6fcfa7b1e6bad837b70dc98c9b82b43b
```

## 变体与关联

- 关联：[[web-generic-file-inclusion-nginx-alias-off-by-slash-traversal]]（本链第一跳：`alias /home/` 的 `..` 目录穿越读 nginx.conf 与缓存文件）；
- 关联：[[web-generic-cache-poisoning-nginx-proxy-cache-location-dotdot-semicolon-tomcat-wcd]]（同为"基于缓存 location + 路径归一化"的缓存欺骗，但读的是受害页而不是缓存文件本体）；
- 关联：[[web-generic-cache-poisoning-web-cache-deception-url-normalization-mismatch]]、[[web-generic-cache-poisoning-methodology-param-miner-unkeyed-input-cache-buster-inject-verify]]；
- 关联：[[web-generic-xxe-dom4j-parsemodxmlstr-inband-read]]、[[web-generic-xxe-external-entity-internal-port-scan]]（本链后段：XXE 读 `/proc/net/arp` 做内网主机发现）。
- 变体：`proxy_cache_methods` 若含 POST、`proxy_cache_use_stale` 等也会扩大可控面；缓存键可用 `proxy_cache_key` 自定义（如含 Cookie 时不可预测），此时改用另一类缓存投毒手法。
- 边界：需要能读出 `nginx.conf` 才能算 MD5（`proxy_host` 未知则猜不到键）；`levels` 缺省为不分级时路径就是 `/tmp/mycache/<md5>`。

## 检测与防御

- 显式设置 `proxy_cache_key`；不要在缓存 location 里 `proxy_ignore_headers Set-Cookie`，或对带凭证的响应加 `Cache-Control: private` 且不忽略；
- 缓存 location 的正则要锚定（`location ~* \.(css|js|gif|png)$`），避免 `/write_plan/a.js/` 这类"路由 + 静态后缀 + 斜杠"的 URL 被误缓存；
- 避免 `location /static { alias /home/; }` 这种 off-by-slash 配置：`location /static/ { alias /home/; }` 或 `root`；
- 缓存目录与敏感凭证隔离；FTP 等内网服务不要复用 Web 响应里出现过的凭据；容器间网络做访问控制，别让 XXE 能直接读 `/proc/net/arp` 扫内网；
- 日志监控：对 `..` 穿越、`/static../`、异常后缀路由（`/write_plan/a.js/`）的请求告警。
