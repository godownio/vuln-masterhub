---
id: web-generic-ssrf-localhost-random-port-range-service-discovery
title: SSRF 打本机随机端口内部服务：遍历 127.0.0.1 端口段按响应差异定位第二实例，再借其文件下发接口读敏感文件
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-localhost-random-port-range-service-discovery
tags:
- web
- ssrf
- port-scan
- localhost
- flask
- service-discovery
- file-read
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1157
  verified_at: '2026-12-13T13:08:59+08:00'
  notes: 已对照原文通读全文与6张图片核对；本机随机端口(5001-6000)遍历定位第二实例、经外层图片代理读取内层文件接口的流程与原文源码及截图一致
url: /docs/web/generic/ssrf/web-generic-ssrf-localhost-random-port-range-service-discovery/
draft: false
kb_aliases:
- SSRF 端口段爆破
- 随机端口内部服务
- 127.0.0.1 端口遍历
- 内网 Flask 实例定位
- image url 参数 SSRF
- SSRF 读内部文件
---

## 一句话结论

公网 Web 的 URL 抓取功能未校验目标地址时，若同一主机还跑着第二个端口在固定范围内随机（如 5001-6000）的内部实例，可在抓包工具里把 `127.0.0.1:§port§` 作为 payload 遍历端口段，按响应状态/长度/报错差异找出内部实例端口，再让公网入口充当代理去请求内部实例的文件下发接口，读取本不可达的敏感文件。

## 原理

- **入口即出口**：公网应用的 `/image?url=` 直接 `requests.get(url)` 后把响应当图片返回，没有 host/协议白名单，攻击者可以让服务器自己访问 `http://127.0.0.1:<port>/`。
- **端口随机但范围已知**：同机的第二个 Flask 实例用 `find_free_port_in_range(5001, 6000)` 随机挑端口启动，公网侧无法直接访问；源码或容器编排中通常能看到这个范围。
- **按差异定位端口**：对开放端口，`requests.get` 返回 HTTP 响应（200/页面内容）；对未监听端口，连接被拒绝，外层捕获异常并在响应里返回“无法加载图片: …”之类错误。用 Intruder/脚本遍历端口段，按状态码、响应长度、错误文本即可区分。
- **两段式读取**：定位到内部端口后，把 SSRF 目标指向内部实例自己的文件下发路由（如 `/image/<filename>`，其实现为 `os.path.join(UPLOAD_FOLDER, filename)` 后 `send_file`）；内容经内层返回、外层再按图片重新编码后回显给攻击者。外层 `Image.open`/`save` 的“必须是图片”约束在目标文件本身是图片（如 flag 被画进图片）时反而成为稳定的回显通道。
- 为什么成立：`requests.get` 的目标 URL 完全由用户控制时，回环地址与任意端口都不应可达；内部实例把“只监听随机端口”当成安全边界，而 SSRF 把它变成了公网可达。

## 触发条件

- 公网侧存在 URL 抓取/预览/代理参数，服务端直接请求用户给定 URL，未限制回环/内网地址与端口。
- 同主机存在第二个内部实例，端口在可知或可枚举的范围内（源码常量、compose 文件、启动参数）。
- 内部实例存在可读文件或信息接口（静态文件路由、admin 面板、健康检查等），且返回内容能通过外层处理（如图片重编码）或能从错误信息中辨识。
- 抓包工具（Burp Intruder）或脚本可批量发请求并比较响应。

## 利用步骤

1. 确认 SSRF：提交 `url=http://<可控主机>/` 观察服务端是否发起请求，确认 http 协议可用。
2. 从源码/部署文件估计内部端口范围（例：5001-6000）。
3. 用 Burp Intruder 选中 URL 中的端口位为 payload，`127.0.0.1:§5001-6000§`，按 Status/Length/错误文本排序，定位开放端口的响应特征。
4. 命中端口后请求内部实例的首页/路由，确认其身份与可用接口。
5. 让 SSRF 目标指向内部文件接口（如 `/image/flag.jpg`），在外层响应中读取内容；若外层强制图片解析，优先选择图片类目标或利用报错差异做盲判。
6. 需要时对内部实例继续探测（目录、接口、认证缺口），把 SSRF 从文件读取升级为接口滥用。

## PoC

```http
# 1) 端口段遍历（Burp Intruder Sniper，payload 为 5001..6000）
GET /image?url=http://127.0.0.1:§5001§/ HTTP/1.1
Host: target

# 2) 命中内部实例端口 5820 后，借其文件下发接口读取目标文件
GET /image?url=http://127.0.0.1:5820/image/flag.jpg HTTP/1.1
Host: target
```

## 变体与关联

- 变体：端口范围未知时扩大到 1-65535 或常见端口表；也可用并发脚本代替 Intruder。
- 变体：外层对内容做图片解析时，可用内部实例返回的错误详情、响应长度与耗时做盲判；若内部接口支持 JSON/文本，寻找不经过图片重编码的出口。
- 关联：[[web-generic-ssrf-blockchain-node-rpc-addnode-port-probe]]（按连接耗时做端口存活判断的另一种原语）；[[web-generic-ssrf-gopher-internal-flask-ssti-env-read]]（定位到内网 Flask 后进一步打 SSTI 的链）。
- 边界：服务端禁止回环/内网地址、走代理白名单、内部实例只监听 unix socket 或绑定其它接口时失效；目标文件不是图片且外层强制解析时回显受限。

## 检测与防御

- 检测：`url` 参数出现 `127.0.0.1`、`localhost`、`[::1]`、十进制/八进制 IP 或非常见端口；短时间大量不同端口的抓取请求（同一会话/同一 URL 参数高频变化）。
- 防御：服务端抓取前解析目标并拒绝回环/私网/链路本地/元数据地址，采用域名白名单与协议白名单；出站流量做统一代理与 ACL；不要把“随机端口/仅监听本机”当安全边界，内部服务同样需要鉴权。
- 加固：把 URL 抓取放到隔离的出站代理中执行；对内部实例使用 service mesh/认证；监控本机多端口探测行为。
