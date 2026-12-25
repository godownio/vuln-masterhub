---
id: defense-forensics-phishing-html-js-base64-deobfuscation-form-action-hijack
title: 钓鱼 HTML 附件分析：按分号断行美化后抽取内嵌 Base64 大变量解码，重命名混淆变量加 print 在隔离 VM 跑出二级函数，定位提交时改写表单 action 把凭据发往攻击者域的代码
type: scenario
domain: defense
path: defense/forensics
technique: phishing-html-js-base64-deobfuscation-form-action-hijack
tags:
- forensics
- phishing
- html
- javascript
- deobfuscation
- base64
- malware-analysis
- form-action
- credential-theft
- email
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1340
  verified_at: '2026-12-17T01:44:10+08:00'
  notes: V1340 已对照原文全文核对（原文图片为 sentinelone 外链未落地，正文文字流程完整）：shasum、DIE 属性（Plain Text HTML/Entropy 6.056/Packed No/34k）、awk 断行、grep|awk -F "|base64 --decode、五个混淆变量重命名、隔离 VM 落盘二级函数、_0x78eb7f 改写表单 action、PNG shasum 查 VT 等均与原文一致；修正 PoC 说明：原文正文给出了样本 SHA1 与三张 PNG 的 SHA1，恶意域名才仅在截图，原句“未给出可复用的具体域名/哈希值”不准确，已改为列出样本 SHA1。dedup new 复核成立（与 html-smuggling loader、凭据克隆等卡不同场景）；原文无受影响版本（样本分析），未设置。未执行样本。
url: /docs/defense/forensics/defense-forensics-phishing-html-js-base64-deobfuscation-form-action-hijack/
draft: false
kb_aliases:
- 钓鱼 HTML 附件分析
- 钓鱼邮件 HTML 样本分析
- HTML 钓鱼样本 JS 去混淆
- 内嵌 base64 JS 变量解码
- 表单 action 改写 窃取
- PayPal 钓鱼邮件分析
---

## 一句话结论

钓鱼邮件附件（`.html`）的正文外壳里塞着混淆 JavaScript：删掉 HTML 标签、用 `awk -v RS=';' -v ORS=';\n'` 按分号断行美化后，可见一个装着大段 Base64 的变量；抽出解码、把混淆变量重命名并在隔离 VM 里加 print 跑出（function_01 的）二级函数代码，就能读到核心逻辑——用户填完信用卡点 submit 时，脚本通过 `_0x78eb7f` 一类变量把表单数据的提交目的地改到攻击者 Web 服务器，而不是 PayPal。

## 原理

- 样本是约 34KB 的 Plain Text HTML（Detect-It-Easy：Plain Text HTML，Entropy 6.056，Packed: No，未压缩、仅轻度混淆），文件结构是 `<!DOCTYPE html><html><head><script>` + 大段 JS + `</script></head><body></body></html>`，没有正常页面内容。
- 第一层（格式）：JS 全压在一行，按 `;` 断行即可读：`awk -v RS=';' -v ORS=';\n' 'NF' PayPal_Document916.html`；再交给格式化插件即得可读脚本。
- 第二层（编码）：代码里有一个只装 Base64 字符串的变量（原文 `var nxjCDAXFwFEX="..."`）。用 `grep nxjCDAXFwFEX= file | awk -F '"' '{print $6}' | base64 --decode > payload` 把字符串前后杂项剥离后解码；`file payload` 为 `data`，说明解出来不是可读文本（二进制/另一层载荷，需继续动态分析）。
- 第三层（混淆命名）：脚本只有几个函数/变量——第一个函数 `xoCisgpExGEs(rr,oo)`（→ function_01）、第二个函数 `sCmCMuMlIZJy(rr)`（→ function_02）、装 Base64 的 `nxjCDAXFwFEX`（→ raw_base64）、参数主列表数组 `lSiYOlcTTfmR`（→ call_array）、以及只调用第二个函数的 `TZGYADnjYnzp`（→ function_02_call）。逐个改成语义名后，在变量处插入 print 看它输出什么。
- 第四层（动态跑）：文件最后一行是执行语句，把它注释掉，并把自己加的 print/落盘语句接上，在隔离的 Linux VM（原文：几乎一切样本都会想办法杀 Windows）里运行，把两次函数调用的输出分别写成 2 个文件；`function_02_call` 输出仍很乱可先忽略，`function_01_call` 输出是诱人新代码——再格式化一遍。
- 第五层（行为）：在二级代码里看到 `_0x78eb7f` 等变量。逻辑是：用户输入信用卡信息并单击 submit 后，页面脚本改写最终数据的发送目的地（表单 action），把终用户输入（卡号等）发到攻击者的 Web 服务器，而非 PayPal。
- 旁证：对脚本里出现的域名逐个 `curl` 看响应；下载脚本引用的 PNG（PayPal 素材图片）并 `shasum` 哈希查 VirusTotal，三张图信誉均正常（`AM_mc_vs_ms_ae_UK.png`、`bdg_secured_by_pp_2line.png`、`pp-logo-200px.png`），即攻击者复用合法品牌素材做页面，真正不属于 PayPal 的域才是外传目标。
- 结论：这是“合法品牌页面模板 + 混淆 JS 改表单提交目的地”的信用卡钓鱼；较简单、易被忽视，但常比复杂攻击更有效。

## 触发条件

- 邮件带 `.html` 附件（或 HTML 正文/落地页），用户在浏览器中打开并按页面提示输入信用卡等敏感信息后点 submit。
- 分析环境：隔离的 Linux VM（样本脚本在 Windows 上运行会被杀软拦截/销毁）；能对照原版页面与域名（需联网查询域名与图片信誉）。
- 静态文本器/浏览器能打开 HTML；`awk`、`base64`、`grep`、`file`、VirusTotal 查询等基础工具可用。

## 利用步骤

1. `shasum`/`file` 留指纹，Detect-It-Easy 看文件类型与熵（Plain Text HTML、未加壳）。
2. 用文本编辑器（纯文本方式）打开 HTML，删掉 `<script>` 之外的头尾标签，得到 JS；用 `awk -v RS=';' -v ORS=';\n' 'NF'` 按分号换行美化并另存为 `decoded_*.js`。
3. 找装有 Base64 的变量（`grep <变量名>`），用 `awk -F '"' '{print $6}'` 取出引号内字符串后 `base64 --decode > payload`，`file payload` 判断解出的是文本还是二进制。
4. 记下混淆名并逐个重命名（function_01/function_02/raw_base64/call_array/function_02_call…），在变量处加 print 确认值。
5. 注释脚本最后一行执行语句，接上自己的 print/落盘语句，在隔离 Linux VM 中执行，把两个函数调用输出分别落盘并再次格式化（重点看 function_01_call 的输出）。
6. 在得到的代码中找域名与 `_0x78eb7f` 一类变量：确认“提交时改写表单 action/发送目的地到攻击者服务器”的外传逻辑。
7. 用 `curl` 验证可疑域名响应；对引用的图片 `shasum` 后查 VT（信誉正常=复用品牌素材）；整理 IOCs（恶意域、样本哈希）。

## PoC

```bash
# 1. 去壳：按分号断行美化 HTML 里的 JS
awk -v RS=';' -v ORS=';\n' 'NF' PayPal_Document916.html > decoded.js
# 2. 抽内嵌 Base64 大变量并解码
grep nxjCDAXFwFEX= decoded.js | awk -F '"' '{print $6}' | base64 --decode > payload
file payload        # payload: data（不是可读文本，需动态跑）
# 3. 变量重命名（function_01/function_02/raw_base64/call_array/function_02_call…）
#    注释最后一行执行语句，加 print/落盘，在隔离 Linux VM 中运行，dump 出 function_01_call 输出
# 4. 资源与域名核查
shasum *.png
curl -I <可疑域名>
```

```text
# 分析产物（原文流程）：
#   function_01_call 输出 → 可读的二级代码，含 _0x78eb7f：submit 时改写表单数据提交目的地
#   function_02_call 输出 → 仍很乱，暂时忽略
#   _0x78eb7f 逻辑：用户填信用卡点 submit → 数据被发往攻击者 web 服务器，而不是 PayPal
```

说明：只在隔离环境分析样本；原文正文给出了样本 SHA1 948fa2be822a9320f6f17599bc2066b2919ff255 及三张 PNG 素材的 SHA1（AM_mc_vs_ms_ae_UK.png f18a8329…、bdg_secured_by_pp_2line.png 53b7e80a…、pp-logo-200px.png b311f639…），恶意域名仅见于原文外链截图、正文未给出具体值。

## 变体与关联

- 变体：内嵌 Base64 变量可换成 `atob`/`unescape`/`eval` 链或字符串数组轮转；同样“去格式→抽大字符串→重命名→动态 print 落盘”的流程可用于任何单文件 HTML/JS 钓鱼样本。
- 关联：[[defense-forensics-cve-2026-34621-pdf-js-layered-deobfuscation]]（同为邮件附件样本的 JS 分层去混淆）；[[pentest-initial-access-html-credential-phishing-clone]]（克隆登录页并在提交时劫持凭据，本卡是在品牌页面模板里改表单目的地外传）；[[defense-forensics-email-header-spoof-detection]]（邮件头伪造检测，与本卡的附件分析互补）。
- 边界：若 Base64 变量解出的是二进制 `data`（或需 eval 后才展开），静态解码看不到逻辑，只能在沙箱/隔离 VM 动态执行；原文仅覆盖到“读到二级函数里的表单目的地改写”，未给出外传服务器与完整感染链。

## 检测与防御

- 检测：HTML 附件含大段 Base64 字符串变量、`eval`/`atob`/`unescape` 与密集 `_0x` 混淆命名；页面脚本在 submit 时动态改写表单 `action`/提交地址到非预期域；邮件正文+附件结合出现品牌名但不属于品牌的域名。
- 防御：邮件网关剥离/沙箱化 HTML 附件；不直接打开附件、不点邮件里的登录入口；用户侧核对地址栏域名；样本分析放隔离 VM/断网沙箱，图片等资源先查哈希信誉。
- 加固：对外发凭据的域做邮件侧 URL 信誉检测与品牌域名白名单；浏览器开启对 form action 跨域跳转提示/敏感表单保护。
