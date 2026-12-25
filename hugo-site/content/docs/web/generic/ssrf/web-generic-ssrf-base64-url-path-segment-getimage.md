---
id: web-generic-ssrf-base64-url-path-segment-getimage
title: 路径段 base64 编码 URL 参数的 SSRF：/auth/getimage/aHR0cDovLw== 解码即内网 URL，服务端解码后直接发起请求取内网 flag
type: scenario
domain: web
path: web/generic/ssrf
technique: ssrf-base64-encoded-url-path-segment
tags:
- ssrf
- base64
- flask
- python
- path-parameter
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1499
  verified_at: '2026-12-22T02:41:59+08:00'
  notes: 已对照原文（纯文本，代码截图外链未落盘）核对：流量 /auth/getimage/aHR0cDovLzE3Mi4xNi4wLjMwOjgwMDAvZmxhZw== 解码为内网旗帜接口 URL、原文称该处可直接 SSRF 发 HTTP 请求获取 flag，与卡一致；base64 路径段识别与替换内网目标为同形态延伸，原文未给 SSRF exp 代码，已将卡内引用原文 exp 的表述改为条件性描述；响应回显为原文“可获取 flag”的合理前提且卡内 confidence=medium。原文无版本与 CVE，未设 affected_versions 且 cve=[]；dedup 判 new（related 为 urllib 头像 SSRF、PHP base64 curl 等不同入口）；未实测。
url: /docs/web/generic/ssrf/web-generic-ssrf-base64-url-path-segment-getimage/
draft: false
kb_aliases:
- base64 编码 URL SSRF
- getimage base64 参数
- aHR0cDovLw== 识别 SSRF
- base64 路径段 内网请求
---

## 一句话结论

当路由把路径段当 base64 解码后得到的字符串直接当 URL 去请求（如 `/auth/getimage/<b64>`），就形成 SSRF；流量里路径参数以 `aHR0cDovLw==`（即 base64 的 `http://`）这类前缀出现即可识别，解码后换成内网目标（如 flag 接口）提交同样形态的请求，响应即目标内容。

## 原理

- base64 只是一种传输编码：`aHR0cDovLzE3Mi4xNi4wLjMwOjgwMDAvZmxhZw==` 解码为 `http://172.16.0.30:8000/flag`；服务端 `base64.b64decode(路径段).decode()` 后把它当 URL 参数传给 `requests.get`/`urllib.urlopen` 等发起请求，再将响应体回显/转存（图片代理、抓取预览类的常见实现）。
- 因为 URL 完全由参数给出且未做 host 白名单/内网地址过滤，目标可以是 127.0.0.1、内网网段或云元数据地址；服务端返回的内容（如把抓取结果回显给请求者）带出内网响应。
- 为什么在 AWD/CTF 里够用：旗帜不在靶机本地文件，而是在靶机上访问固定内网 HTTP 接口（如 `http://flag-host:8000/flag`）才返回；任意文件读取读不到，SSRF 或 RCE 才能拿到。
- base64 的识别特征：`aHR0cDovLw==`→`http://`、`aHR0cHM6Ly8=`→`https://`、`Ly9`→`//`、`ZmlsZTovLy8=`→`file:///`；纯字母数字+/= 的无分隔长串多半是编码后的 URL。

## 触发条件

- 应用存在“把用户可控字符串解码/直接作为 URL 发起服务端请求”的接口（参数在路径段、查询串或 body 均可，原文在路径段并被 base64 编码）。
- 无 host 白名单/内网过滤，或过滤可绕。
- 目标可达内网（flag 接口、元数据、127.0.0.1 服务）。
- 响应有回显（能把抓取结果带回给请求者；原文将其描述为可直接 SSRF 发 HTTP 请求获取 flag）。

## 利用步骤

1. 抓包/日志中发现形如 `GET /auth/getimage/aHR0cDovLzE3Mi4xNi4wLjMwOjgwMDAvZmxhZw==` 的请求，把路径段 base64 解码确认是 URL（或看到 `aHR0cDovLw==` 前缀）。
2. 审计/试探代码确认服务端对解码结果直接发起请求并回显。
3. 把目标换成内网旗帜接口/云元数据/本机服务地址，base64 后提交同样形态请求。
4. 读取响应内容（若接口回显抓取结果），必要时对路径/参数做 URL 安全 base64 处理（`/`、`+`、`=` 视路由）。

## PoC

```python
import base64, requests

def ssrf(host, port, target_url):
    b = base64.b64encode(target_url.encode()).decode()   # 原文路径段就是标准 base64
    r = requests.get(f"http://{host}:{port}/auth/getimage/{b}", timeout=5)
    return r.content

# 例：内网旗帜接口
# print(ssrf("target", 80, "http://172.16.0.30:8000/flag"))
```

解码观察：

```bash
echo aHR0cDovLzE3Mi4xNi4wLjMwOjgwMDAvZmxhZw== | base64 -d
# http://172.16.0.30:8000/flag
```

## 变体与关联

- 变体：参数不编码、直接在查询串 `?url=`；或 base64 后再 URL 编码放进 query；路径段用 `base64.urlsafe_b64encode` 时替换 `-_`。
- 变体：拿到回显后可打 127.0.0.1 的其它内网服务、云元数据（读凭证）、内网管理后台；无回显时改看延时/带外。
- 关联：[[web-generic-ssrf-preview-panel-target-url-localhost]]、[[web-generic-ssrf-image-proxy-nested-localhost-header-leak]]、[[web-generic-ssrf-internal-service-canary-endpoint-catalog]]、[[web-generic-ssrf-localhost-random-port-range-service-discovery]]。
- 边界：有 host 白名单/禁止内网/禁回显或不出网时需换绕过或被阻断。

## 检测与防御

- 防御：URL 参数做协议与 host 白名单校验，解析后拒绝内网/回环/元数据地址（防 DNS rebinding 需再校验解析结果）；只允许白名单域名且不跟随重定向；请求加鉴权与限速。
- 检测：路径/参数中出现 base64 长串且解码为 URL（`http://`、`file://`、内网 IP）；同一接口短时间内访问 127.0.0.1/内网网段；服务端向非常规地址出站。
