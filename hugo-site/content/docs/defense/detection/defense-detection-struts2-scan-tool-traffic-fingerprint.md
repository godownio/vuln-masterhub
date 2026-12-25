---
id: defense-detection-struts2-scan-tool-traffic-fingerprint
title: Struts2 漏洞扫描/利用工具流量指纹：天融信 SessionId Cookie+MSIE6 UA、K8 Accept 首行无 Cookie、安恒 Auto Spider 1.0 与 struts2_security_check 响应
type: scenario
domain: defense
path: defense/detection
technique: struts2-scan-tool-traffic-fingerprint
tags:
- defense
- detection
- traffic-analysis
- struts2
- scanner-fingerprint
- user-agent
- cookie
- header-order
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-17'
verification:
  verified_by: V1341
  verified_at: '2026-12-17T02:07:29+08:00'
  notes: 已对照原文全文与 15 张图片核对：图 01-03 的天融信 SessionId Cookie/MSIE6 UA/Charsert 拼写错/tdwefewwe、K8 Accept 首行无 Cookie/MAXTHON UA/okokokok、安恒 Auto Spider 1.0/struts2_security_check 均与卡片一致；无受影响版本（正确）
url: /docs/defense/detection/defense-detection-struts2-scan-tool-traffic-fingerprint/
draft: false
kb_aliases:
- Struts2 扫描工具流量特征
- 天融信 Struts2 工具指纹
- K8 Struts2 工具指纹
- 安恒 Auto Spider 1.0
- struts2_security_check
- SessionId= Cookie 特征
---

## 一句话结论

Struts2 历史漏洞扫描/利用工具在 HTTP 请求上有稳定指纹：天融信工具首行带 `Cookie: SessionId=<32位hex>`、`User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)`、拼错的 `Charsert: UTF-8` 头和 body 里的 `tdwefewwe` 标记；K8 工具 `Accept` 头排首行（`Accept: application/x-shockwave-flash, image/gif, ...`）且无 Cookie；安恒工具 `User-Agent: Auto Spider 1.0`、`Accept-Language: zh_CN`，S2-046 payload 打印 `struts2_security_check` 且响应即该字符串。按头顺序、UA、Cookie 与响应标志字可对攻击流量做归因与研判。

## 原理

- 各大 Struts2 漏洞扫描/利用工具多为固定模板发包，HTTP 头的大小写、顺序、默认 UA、Cookie 乃至拼写错误长期不变，形成可匹配的指纹。
- 原文抓包对比（图 01-03）：
  - **天融信**：`Cookie: SessionId=96F3F15432E0660E0654B1CE240C4C36` 在首行（默认 Cookie 可修改）；`user-agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)`；`Charsert: UTF-8`（拼写错误，不是 Charset）；`Content-Type: multipart/form-data; boundary=----WebKitFormBoundary...`；`Cache-Control: no-cache`、`Pragma: no-cache`；`Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2`；body 的 filename 里是 OGNL（`name="pocfile"`），末尾固定跟 `tdwefewwe`；分片 Content-Type: application/octet-stream。
  - **K8**：`Accept` 在第一行，值为 `application/x-shockwave-flash, image/gif, image/x-xbitmap, image/jpeg, image/pjpeg, application/vnd.ms-excel, application/vnd.ms-powerpoint, application/msword, */*`；没有 Cookie；`User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 2.0.50727; MAXTHON 2.0)`；payload 以 `?t=%3C%25if%28...` 形式经 OGNL 写 `one.jsp`，响应体 `okokokok`。
  - **安恒**：`User-Agent: Auto Spider 1.0`、`Accept-Language: zh_CN`；S2-046 payload 里 `#test='multipart/form-data'...` 先 `print('struts2_security_')` 再 `print('check')`，body 尾部带单个 `x`；响应体即 `struts2_security_check`。
  - 原文还提到 Struts2-Scan（HatBoy）最好用，但未给出其流量指纹细节。
- 工具默认指纹可被攻击者修改（如天融信 Cookie 可改），因此这是流量研判的强启发特征，需与 payload 内容、响应、主机日志交叉验证。

## 触发条件

- 有 Web 访问日志 / WAF / 全流量（Zeek、Suricata、NDR）能取到 HTTP 头与 body。
- 攻击者使用默认配置的上述工具（未改 UA/Cookie/头）。
- 目标为 Struts2 应用（流量里带 `.action`、`%{`/`%24%7B` 等 OGNL 特征）。

## 利用步骤

（防守研判流程）

1. 从访问日志/流量中提取请求头顺序、UA、Cookie、Accept、Content-Type 与响应体/长度。
2. 按 UA 匹配：`Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)`（天融信）/ 带 `MAXTHON 2.0` 的 MSIE6 UA（K8）/ `Auto Spider 1.0`（安恒）。
3. 按头特征匹配：首行 `Cookie: SessionId=<32hex>`、`Charsert: UTF-8`、`Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2`（天融信）；`Accept` 首行且无 Cookie（K8）。
4. 按 body/响应标志字匹配：`tdwefewwe`、`okokokok`、`struts2_security_check`。
5. 结合 OGNL 载荷特征（S2-045/046/057 等）确认漏洞利用尝试，输出攻击 IP 与工具归因。

## PoC

原文抓包要点（摘要）：

```text
# 天融信
POST /example/HelloWorld.action HTTP/1.1
Cookie: SessionId=96F3F15432E0660E0654B1CE240C4C36
user-agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)
Charsert: UTF-8
Content-Type: multipart/form-data; boundary=----WebKitFormBoundaryAnmUgTEhFhOzPr9z
Accept: text/html, image/gif, image/jpeg, *; q=.2, */*; q=.2
... filename="%{(#nike='multipart/form-data')...}.b" ... tdwefewwe

# K8（Accept 首行、无 Cookie）
Accept: application/x-shockwave-flash, image/gif, image/x-xbitmap, image/jpeg, image/pjpeg, application/vnd.ms-excel, application/vnd.ms-powerpoint, application/msword, */*
User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1; .NET CLR 2.0.50727; MAXTHON 2.0)

# 安恒
User-Agent: Auto Spider 1.0
Accept-Language: zh_CN
... filename="%{(#test='multipart/form-data')...}.b" ... 响应: struts2_security_check
```

原文未在本库环境复跑。

## 变体与关联

- Struts2 漏洞入口与 payload：[[web-java-framework-struts2-s2-046-multipart-filename-ognl-rce]]、[[web-java-framework-struts2-s2-045-content-type-ognl-rce]]、[[web-java-framework-struts2-s2-057-namespace-alwaysselectfullnamespace-ognl-rce]]。
- 其它工具流量指纹卡：[[defense-detection-behinder40-client-traffic-fingerprint]]。
- 边界：攻击者修改 UA/Cookie/头后指纹失效；仅作研判依据。

## 检测与防御

- WAF/IDS 增加上述头/UA 组合与标志字规则；对 OGNL 特征（`%{`、`redirect:`、multipart filename 内 `%{`）告警。
- 升级 Struts2 到最新修复版本，关闭 devMode 与 DMI。
- 响应侧：`okokokok`、`struts2_security_check`、异常 500 XML 等均可作为告警信号。
