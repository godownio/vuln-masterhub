---
id: web-generic-ssrf-nginx-proxy-pass-variable-regex-capture-host
title: Nginx 反向代理 proxy_pass 目标使用请求可控变量（location 正则捕获 $1 拼入 http://$1）：把路径改成内网 IP:端口即由 nginx 发起 SSRF
type: scenario
domain: web
path: web/generic/ssrf
technique: nginx-proxy-pass-variable-capture-host-ssrf
tags:
- web
- nginx
- ssrf
- misconfiguration
- reverse-proxy
- proxy-pass
- regex-capture
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1333
  verified_at: '2026-12-16T21:13:07+08:00'
  notes: 已对照原文与 11 张截图核对。原文 0x01 仅给出配置 location /([a-zA-Z0-9.:%]+) { proxy_pass http://; }（省略正则修饰符，卡片已注明实际需 location ~ 才产生 $1 捕获组）与一句修改 url 为内网 IP 即 SSRF 的说明，无抓包实测，卡片已如实标注未复跑、confidence medium；配置/字符集/上游求值原理与原文一致，无来源 URL/文章 ID/比赛名，domain 与 path 首段一致（web/generic/ssrf），affected_versions 未设正确（截图中 nginx/1.12.2 为测试环境版本）。dedup 自命中 1 条、related 9 条非同链（proxy_set_header 提权/反代克隆/C2 分流等），判 new 成立。已实测观察：仅作配置类 SSRF 场景保留。
url: /docs/web/generic/ssrf/web-generic-ssrf-nginx-proxy-pass-variable-regex-capture-host/
draft: false
kb_aliases:
- nginx proxy_pass 变量 SSRF
- proxy_pass $1 SSRF
- nginx 反向代理 SSRF
- nginx 配置不当 SSRF
- 正则捕获组拼 proxy_pass host
- nginx proxy_pass 请求可控上游
---

## 一句话结论

Nginx 的反向代理若把请求路径/参数中的值经正则捕获或变量拼进 `proxy_pass` 目标（原文形式 `location /([a-zA-Z0-9.:%]+) { proxy_pass http://$1; }`），则上游地址在请求时才由变量决定；攻击者把 URL 改成内网 `IP:端口`（字符集恰为 `[a-zA-Z0-9.:%]`）即可让 nginx 以自身身份向该地址发起请求并把响应代理回来，形成可回显 SSRF（可打内网服务与云元数据）。

## 原理

- Nginx 的 `proxy_pass` 若目标串中含变量，不从启动时的静态 upstream 解析，而是在每个请求处理阶段用变量求值后的值作为上游地址（host[:port]，可带 URI）；因此变量来源可控就等于上游目标可控。
- 原文配置片段：`location /([a-zA-Z0-9.:%]+) { proxy_pass http://$1; }`。捕获组 `$1` 只允许字母、数字、`.`、`:`、`%`——正好足够写 IPv4 地址与端口（如 `192.168.1.2:8080`、`127.0.0.1:6379`），也能写域名。
- 攻击者访问 `http://target/127.0.0.1:8080/...` 时，nginx 把该请求代理到 `http://127.0.0.1:8080`，响应经 nginx 返回给攻击者，形成有回显的服务端请求伪造；访问内网或 `169.254.169.254` 元数据地址可进一步读取敏感信息（云元数据变体需按目标网络可达性验证）。
- 成立前提是配置中 proxy_pass 的可变部分取自请求；原文示例省略了 location 的正则修饰符 `~`，实际可用的写法需是正则 location（如 `location ~ ^/([a-zA-Z0-9.:%]+)`）才会产生 `$1` 捕获组。无变量的静态 `proxy_pass http://backend;` 不受影响。

## 触发条件

- Nginx 反向代理配置中 `proxy_pass` 含请求可控变量（正则捕获 `$1`、`$arg_*`、`$host` 等），如原文 `proxy_pass http://$1;`。
- 攻击者可访问该 location，且目标地址格式符合捕获字符集限制（`[a-zA-Z0-9.:%]+` 可写与端口）。
- nginx 所在主机到目标内网/云元数据地址网络可达；响应可回显或有侧信道可用。

## 利用步骤

1. 从响应头/错误页/源码泄露/配置审计拿到 nginx 配置片段，确认 `proxy_pass` 使用了来自 URL 的变量（如 `proxy_pass http://$1;`）。
2. 正常访问 `http://target/` 观察代理行为；把路径段替换为 `127.0.0.1:8080`、`192.168.1.2:8080` 等内网 `IP:端口` 尝试。
3. 根据返回内容判断是否由 nginx 代为请求（内网页面、服务 banner、云元数据文本）。
4. 扩展到内网常见端口与其他主机；对云环境尝试 `169.254.169.254` 元数据路径（按目标配置的 URI 拼接方式构造完整路径）。
5. 原文只给出配置与“修改 url 为内网 IP 即 SSRF”的说明，未提供实测抓包；具体路径拼接与能否读到完整响应需按目标配置实测。

## PoC

危险配置（原文；实际需 `location ~` 正则修饰符才有 `$1`）：

```nginx
location ~ ^/([a-zA-Z0-9.:%]+) {
    proxy_pass http://$1;
}
```

请求示意：

```http
GET /127.0.0.1:8080/ HTTP/1.1
Host: target
```

预期：nginx 将请求代理到 `http://127.0.0.1:8080`，响应内容随代理返回。原文无实际响应截图，本卡未复跑。

## 变体与关联

- 变体：捕获组换成 `$arg_url`/`$arg_host`/`$http_*` 等请求可控变量拼入 `proxy_pass`，或 `proxy_pass http://$host$uri` 之类配置，同样形成上游可控 SSRF。
- 变体：变量版 `proxy_pass` 若带 URI 部分会替换原请求 URI，可按 `$1$2` 方式同时控制 host 与 path。
- 关联：代理类 SSRF 常见卡见 `web/generic/ssrf`（如开放重定向表象的 `proxy_pass` SSRF、云元数据读取卡）。
- 边界：字符集限制会挡掉某些 URL；只允许固定后缀域名/端口的配置需找解析差异绕过；出网受限时只能打内网。

## 检测与防御

- 配置审计：`proxy_pass` 目标不要使用来自请求的变量；确实需要动态代理时用白名单映射（`map` 限定值域）或固定 upstream 列表。
- 若必须变量代理，限制 `$1` 只能是已知主机名并强制固定端口/协议，禁止 IP 字面量、localhost 与元数据地址段。
- 检测：访问日志出现以 `IP:端口` 或 `.`/`:` 为主的路径段；nginx 进程对内网非业务端口与 `169.254.169.254` 的出向连接；响应异常出现内网页面/元数据文本。
- 加固：nginx 运行在受控网络，限制其出向访问；给反向代理层加出口策略（禁止访问元数据地址与内网管理段）。
