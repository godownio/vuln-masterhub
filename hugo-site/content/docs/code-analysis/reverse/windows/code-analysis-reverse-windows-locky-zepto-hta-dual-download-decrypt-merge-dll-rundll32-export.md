---
id: code-analysis-reverse-windows-locky-zepto-hta-dual-download-decrypt-merge-dll-rundll32-export
title: Zepto/Locky 投递链：混淆 JS 的 HTA 从两个站点下载两个文件，解密合并为 DLL 后用 rundll32.exe <dll>,qwerty 以导出函数加载
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: hta-js-dual-download-decrypt-merge-dll-rundll32-export
tags:
- windows
- ransomware
- locky
- zepto
- hta
- jscript
- rundll32
- dll
- delivery
- malware-analysis
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:51:13+08:00'
  notes: 已对照原文文字核对：压缩包内混淆 JS 的 HTA、从两个被入侵站点同一 URL 路径各下载一个文件、本地解密合并为 DLL、rundll32.exe 以 dll,qwerty 导出函数加载、DLL 160 KB/Intel386/未知壳/无签名/编译 2016-9-22、后续俄语门控与超长 sleep 均与原文一致；真实域名、URL 路径与 SHA256 已按规则从卡内移除（正文改为占位并从略）；外链图未下载，未依赖图内细节；affected_versions 原文未标注，不设置。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-locky-zepto-hta-dual-download-decrypt-merge-dll-rundll32-export/
draft: false
kb_aliases:
- Zepto HTA 下载器
- Locky HTA 下载器
- 两个文件 解密 合成 DLL
- rundll32 qwerty 导出
- HTA 压缩 逃杀软
- 双文件分片下载合并 DLL
---

## 一句话结论

Zepto（Locky 家族）把混淆 JS 的 HTA 放进压缩包用邮件群发；用户双击 HTA 后，JS 从两个被入侵站点的同一 URL 路径（原文路径属 IOC，此处从略）各下载一个文件，在本地解密并合并成一个 DLL 写到临时目录，再执行 `C:\WINDOWS\system32\rundll32.exe C:\DOCUME~1\ADMINI~1\LOCALS~1\Temp/<解密文件>.dll,qwerty` 以导出函数 `qwerty` 加载——压缩、HTA、双文件拆分、解密合并、rundll32 导出调用，每一层都是为了逃避传统杀软/静态检测。

## 原理

- **压缩 + HTA 外层**：恶意 JS 下载者被压缩打包以逃避传统杀毒软件检测；解压后是 `.hta`（HTML/JS/CSS 编写的独立应用，双击由 `mshta.exe` 运行），双击后执行其中的混淆 JS 下载勒索软件。
- **JS 混淆**：HTA 内为混淆后的 JS（原文解混淆后得到下载逻辑与解密合并逻辑）。
- **双文件分片下载**：解混淆后可见从两个地址下载两个文件，两个 URL 为两个不同被入侵站点的同一路径（真实域名/路径与两个下载文件的 SHA256 属 IOC，此处从略）。
- **本地解密合并成 DLL**：JS 把下载的两个文件解密、合并成一个 DLL（原文：这样做的主要目的是躲避安全软件的检查）。得到的 `IckGdv2.dll`：160 KB、Intel386（32 位）、未知壳、无数字签名、编译时间 2016/9/22（原文给出 SHA256，属 IOC，此处从略）。
- **rundll32 指定导出函数加载**：`rundll32.exe <临时目录>\<解密文件>.dll,qwerty` —— rundll32 是系统自带签名二进制（LOLBin），用 `dll,导出函数名` 的形式调用 DLL 的 `qwerty` 导出函数进入主逻辑，不落地独立 exe，绕过对未知可执行文件的拦截。
- **后续行为**：DLL 内先做环境判断（俄语系统不再感染、超长 sleep 反沙箱），再做文件评分加密（见关联卡）。

## 触发条件

- 用户收到邮件附件压缩包，解压后双击其中的 HTA 并允许脚本执行（`mshta.exe` 可用）。
- 目标能访问两个下载站点（被入侵站点的同一 URL 路径，原文路径属 IOC，从略）。
- 临时目录（`%TEMP%`/`LOCALS~1\Temp`）可写，`rundll32.exe` 未被禁用。

## 利用步骤

1. 解压邮件附件 zip，得到 HTA（原文样本 `XJCV3427.hta`；原文给出 SHA256，属 IOC，从略）。
2. 对 HTA 内混淆 JS 做解混淆，提取两个下载 URL（两站点同路径，原文路径属 IOC，从略）与解密合并算法。
3. 下载两个文件并核对原文给出的 SHA256（此处从略），按 JS 逻辑解密合并得到 DLL（`IckGdv2.dll`）。
4. 用 `rundll32.exe <dll 路径>,qwerty` 加载（或写调用程序调用该导出函数）进入主逻辑。
5. 进入 DLL 行为分析：俄语系统门控、超长 sleep、文件评分排序加密（见关联卡）。

## PoC

原文给出的加载命令：

```text
C:\WINDOWS\system32\rundll32.exe C:\DOCUME~1\ADMINI~1\LOCALS~1\Temp/<解密文件>.dll,qwerty
```

下载与产物（原文域名、URL 路径与各文件 SHA256 均属 IOC，此处从略）：

```text
http://<被入侵站点A>/<同一路径> -> <下载文件1>   (SHA256 从略)
http://<被入侵站点B>/<同一路径> -> <下载文件2>   (SHA256 从略)
解密合并 -> IckGdv2.dll  (160 KB, Intel386, 未知壳, 无签名, 编译 2016/9/22, SHA256 从略)
```

原文未给出两个文件的解密合并算法与 JS 代码（截图未本地化），无武器化 PoC。

## 变体与关联

- 同篇：[[code-analysis-reverse-windows-locky-zepto-extension-weight-size-score-encrypt-order]]（DLL 主逻辑：扩展名权值 + 文件大小评分排序加密，`.zepto` 后缀）。
- 其他 Locky 投递：[[pentest-initial-access-pdf-embedded-word-macro-locky-ransomware]]（PDF 内嵌 Word 宏下载 Locky，投递载体不同）。
- 同类 rundll32 导出加载投递：[[pentest-initial-access-recruitment-phishing-captcha-bits-rundll32-chain]]（PowerShell BITS 下载临时 DLL → rundll32 导出执行）、[[code-analysis-reverse-windows-chainshot-staged-dropper-firststage-secondstage-kernel-shellcode]]、[[pentest-initial-access-lolbins-signed-tool-download-exec]]（certutil/mshta/regsvr32/rundll32 无文件下载执行）。
- 边界：`mshta.exe` 被禁用/拦截、下载站点失效、`rundll32` 被应用控制策略限制时该链失效；两个下载文件缺一不可（需合并后才是完整 DLL）。

## 检测与防御

- 检测：邮件附件 zip 内含 `.hta`；`mshta.exe` 启动并访问可疑域名的同一 URL 路径（原文路径属 IOC，从略；可按“HTA 下载同路径双文件”行为告警）；`%TEMP%` 出现无签名 `.dll` 后紧接 `rundll32.exe <temp dll>,qwerty` 形式的进程创建；DLL 带未知壳、无签名、32 位、约 160 KB。
- 防御：邮件网关拦截 zip 内 HTA/脚本；禁用或限制 `mshta.exe`；应用控制/AppLocker 限制 `rundll32.exe` 加载用户目录/临时目录下的未签名 DLL；EDR 对 `rundll32` 非标准导出名（如 `qwerty`）告警；出站 HTTP 情报拦截。
