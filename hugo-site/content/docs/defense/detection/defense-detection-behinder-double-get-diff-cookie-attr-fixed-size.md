---
id: defense-detection-behinder-double-get-diff-cookie-attr-fixed-size
title: 冰蝎 V2 流量识别三指纹：连续双 GET 响应差分定位 16 字节密钥、Set-Cookie 属性混入 Cookie 头、BasicInfo 固定包长（响应插空格可破坏其密钥定位）
type: scenario
domain: defense
path: defense/detection
technique: behinder-double-get-diff-cookie-attribute-fixed-size-fingerprint
tags:
- defense
- detection
- traffic-analysis
- webshell
- behinder
- fingerprint
- cookie
- http
- waf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1193
  verified_at: '2026-12-13T22:35:34+08:00'
  notes: 已对照原文全文与15张图片核对：双 GET 差分（XOR 非零区、end-start==16、beginIndex/endIndex 截取）、Set-Cookie 属性混入 Cookie 头（Path/HttpOnly）、BasicInfo Content-Length 8556 固定、text/html 响应插空格换行干扰均与原文及反编译图一致；PoC 前缀 gif89a 与两段 16 字节密钥取自原文记事本截图。与 v2-v3-v4 密钥机制卡为相关但不同层（该卡讲版本机制，本卡讲三个客户端缺陷指纹），保留
url: /docs/defense/detection/defense-detection-behinder-double-get-diff-cookie-attr-fixed-size/
draft: false
kb_aliases:
- 冰蝎流量识别
- 冰蝎双请求差分定位密钥
- Set-Cookie 属性混入 Cookie
- BasicInfo 固定包长
- 冰蝎 Cookie 指纹
- beginIndex endIndex 密钥定位
---

## 一句话结论

冰蝎 V2 客户端的三个实现缺陷可直接用于 100% 识别其流量：首次连接会对同一 WebShell 连续发两次 GET，通过两次响应的差分（XOR 后非零区）定位随机密钥——差异区恰为 16 字节；它把响应 `Set-Cookie` 的原始值（含 `Path=`、`HttpOnly` 等属性）直接拼进下一请求的 `Cookie` 头，而正常浏览器不会这样；获取密钥后的第三个请求（BasicInfo）参数不做动态修改，请求包长度每次固定。反向地，WAF 在 `text/html` 响应中插入空格/换行即可打乱 beginIndex/endIndex，使冰蝎无法完成密钥定位而失效。

## 原理

- **双 GET 差分定位密钥**：冰蝎允许 WebShell 文件里混入任意内容（如 `gif89a` 文件头或自定义标记），因此密钥不一定在响应固定偏移处。客户端对同一 WebShell 连续发两次 GET，把两次响应按字节 XOR：相同的静态内容（前缀/后缀）差值为 0，只有两次随机生成的 16 字节密钥区不同。找出首个与末个非零字节的位置得到 `start`/`end`，当差异区长度恰为 16 时，该区间即密钥，`beginIndex=start`、`endIndex=响应长度-end`，后续从数据流中截取 `[beginIndex, 长度-endIndex)` 作为密文。
- **响应填充可破坏定位**：JSP 默认返回 `text/html`，在其中插入空格或换行不影响页面渲染，却会改变两次响应中"静态内容"的偏移，使差分结果不再恰为 16 字节、或 beginIndex/endIndex 错位，冰蝎拿不到密钥即无法运行——这是针对该密钥定位机制的低成本干扰手段。
- **Set-Cookie 属性混入 Cookie**：客户端合并 Cookie 时，把响应头 `Set-Cookie` 的值原样追加进下一请求的 `Cookie` 头，没有按规范只取 name=value、剥离 `Path`/`HttpOnly`/`Secure` 等属性。于是冰蝎请求出现 `Cookie: JSESSIONID=...; Path=/xxx; HttpOnly` 这种浏览器绝不会发送的形态，是识别冰蝎最直接的单一指纹。
- **BasicInfo 固定包长**：冰蝎获取密钥（两次请求）后的第三个请求是获取服务器信息的 BasicInfo。该功能没有业务参数，客户端不会用 ASM 动态修改 class 字节码中的变量，导致同一马、同一功能每次的请求包大小恒定（样本中 `Content-Length: 8556`、响应约 16653 字节），可作为第三个匹配点。
- **组合判定**：同一 IP 短时间内对同一脚本的连续两次请求，剥离相同内容后剩余恰为 16 字节密钥 → 高度疑似冰蝎；再看第三包是否 Cookie 携带属性、包长是否固定，即可做到原文所称"100% 匹配、不误报"。

## 触发条件

- 蓝队/NTA/WAF/应急场景，能获取 HTTP 层请求响应（HTTPS 需解密或旁路）。
- 攻击者使用未魔改的冰蝎 V2（动态 GET 协商密钥版本）与对应 WebShell。
- WebShell 响应中可含任意前缀/后缀（如 `gif89a`），这正是双请求差分存在的前提。

## 利用步骤（检测流程）

1. 筛同一源 IP 对同一脚本路径的连续请求，优先看两次紧邻的 GET（参数为单个 key-value，如 `?pass=157`）。
2. 取两次 GET 的响应体做差分（XOR 或逐字节比对）：剥离相同前缀/后缀后，若剩余区域长度恰为 16 字节，记录该区域为疑似密钥，并得到 beginIndex/endIndex。
3. 检查后续请求的 `Cookie` 头是否带有 `Path=`、`HttpOnly` 等属性（正常浏览器只发 name=value）；命中即强烈指向冰蝎客户端。
4. 检查获取密钥后的第一个 POST（BasicInfo）的 `Content-Length` 是否与历史会话完全一致（样本 8556），响应是否高熵定长（样本约 16653 字节）。
5. 三个指纹（双 GET 差分为 16 字节密钥 + Cookie 属性 + BasicInfo 固定包长）同时命中即确认；必要时按版本密钥机制解密流量、还原操作。
6. 防御侧可在 WAF 对 `text/html` 响应插入空格/换行，破坏差分密钥定位；同时保留 pcap 与马文件用于取证。

## PoC

双 GET 响应差分的典型形态（`gif89a` 为马内混入的静态头，中间 16 字节十六进制串为两次随机密钥）：

```text
第一次 GET 响应: gif89a\n976b3dae2f7bfc48\nasd
第二次 GET 响应: gif89a\n70005670eb029dbf\nasd
共同前缀 8 字节（gif89a\n），共同后缀 4 字节（\nasd）
差异区恰为 16 字节 → beginIndex=8, endIndex=4, 密钥=中间 16 字节
```

Cookie 属性混入指纹（浏览器不会发送的属性出现在 Cookie 头）：

```http
POST /shell.jsp HTTP/1.1
Content-Type: application/octet-stream
Cookie: JSESSIONID=4A1A1D2D0BA4D391C87EA744009677; Path=/app; HttpOnly
Content-Length: 8556
```

## 变体与关联

- 关联：[[defense-detection-behinder-v2-v3-v4-key-mechanism-traffic]]（V2 动态协商/定长 16 响应、V3 预共享、V4 自定义；本卡补充双 GET 差分定位、Cookie 属性与 BasicInfo 包长三个客户端缺陷指纹）。
- 关联：[[defense-detection-behinder-no-file-fixed-prefix-traffic]]（V3 固定密钥导致固定前缀的另一识别路线）。
- 关联：[[defense-detection-behinder40-client-traffic-fingerprint]]（4.0 客户端头部/UA 指纹）。
- 变体：WAF 响应填充（空格/换行/注释）是主动干扰而非识别；对不改响应内容的透明代理无效。
- 边界：魔改客户端可修复 Cookie 合并逻辑、随机化 BasicInfo 参数或改用 POST 协商密钥，届时需退回密钥机制/解密路线判定。

## 检测与防御

- 检测：同一 IP 连续两次请求同一脚本，响应差分剩余恰为 16 字节；请求 Cookie 头含 `Path=`/`HttpOnly` 等属性；BasicInfo 类请求包长在同一会话中恒定且响应高熵。
- 检测：对同一脚本的 GET+POST 组合建立会话基线，结合单参数 GET、`application/octet-stream` 请求体、加密高熵响应综合告警。
- 防御：WAF 在 `text/html` 响应中插入无害空格/换行，破坏冰蝎的 beginIndex/endIndex 定位；上传目录禁止脚本执行、修复上传与 RCE 入口；发现冰蝎流量后按版本密钥机制解密取证并排查 WebShell。
