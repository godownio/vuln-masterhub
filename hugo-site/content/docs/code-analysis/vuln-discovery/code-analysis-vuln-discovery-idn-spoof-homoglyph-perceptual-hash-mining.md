---
id: code-analysis-vuln-discovery-idn-spoof-homoglyph-perceptual-hash-mining
title: IDN Spoof 漏洞自动化挖掘：渲染全部 Unicode 字符做感知哈希筛同形字，再用移植的 Chromium Spoof Check 验证候选域名能否绕过地址栏 Punycode 化
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery
technique: idn-spoof-homoglyph-perceptual-hash-mining
tags:
- idn
- homograph
- punycode
- phishing
- browser
- vuln-discovery
- perceptual-hash
- chromium
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1387
  verified_at: '2026-12-19T13:24:52+08:00'
  notes: 已通读原文（无图）核对：Chromium alexa_domains.list 与 idn_spoof_checker 机制、Unicode 渲染→感知哈希→汉明距离→移植 Spoof Check 验证→人工确认流程、crbug 904325/904627 结果与原文一致；原文无代码无 PoC，卡内已注明；原文未声明受影响版本/CVE，未设 affected_versions；dedup 除自匹配外无重复。
url: /docs/code-analysis/vuln-discovery/code-analysis-vuln-discovery-idn-spoof-homoglyph-perceptual-hash-mining/
draft: false
kb_aliases:
- IDN Spoof 挖掘
- 同形异义域名
- IDN homograph
- 国际化域名钓鱼
- Punycode 绕过
- 感知哈希同形字
- Chromium idn-spoof
- 地址栏同形字绕过
---

## 一句话结论

IDN 同形异义（homograph）钓鱼利用非拉丁字符与拉丁字母字形极像；Chromium 用内置 top-domain 列表 + `idn_spoof_checker` 在地址栏把“疑似仿冒顶级域名”的域名转成 Punycode 显示，若某字符组合**字形与知名域名相似却能通过 Spoof Check**（地址栏仍以 Unicode 显示），就是可钓鱼的 IDN Spoof 漏洞。原文把挖掘自动化：遍历全部 Unicode 字符、按地址栏字体渲染成图 → 感知哈希（pHash）+ 汉明距离筛出与 ASCII 字符最像的候选 → 代入域名用移植出的 Spoof Check 脚本验证 → 人工确认后报 bug。

## 原理

- **IDN 与 Punycode**：国际化域名用多字节 Unicode 组成，DNS 里以 RFC 3492 的 Punycode（`xn--...`）存储，例如 `16ҙ.com` 对应 `xn--16-8tc.com`；Punycode 显示本身是防同形钓鱼的一种手段。
- **浏览器防线**：Chromium 维护 `components/url_formatter/top_domains/alexa_domains.list` 等知名域名列表，并用 `idn_spoof_checker.cc` 的检测算法判定“这个域名是否与某个 top domain 视觉相似（spoof）”；判定为相似就在地址栏显示 Punycode，否则显示 Unicode 原样。
- **攻击机会**：只要找到一个字符组合：① 能通过 Spoof Check（浏览器不转 Punycode），② 在地址栏渲染字形与目标域名相近，就构成 IDN Spoof 漏洞；配合开放 HTTPS 证书（DV 证书对 IDN 也可签发）可提高钓鱼可信度。
- **为什么要自动化**：Unicode 字符量大，人工比对字形不可行，所以把“同形”问题转成图像相似度问题：
  - 用浏览器地址栏渲染字体把每个 Unicode 字符生成图像；
  - 感知哈希（aHash 类）：缩到相同尺寸 → 转 64 级灰度 → 计算像素灰度均值 → 逐像素与均值比较得位图 → 组合成整数指纹；
  - 用汉明距离比较两图指纹（同尺寸下距离越小越像），得到与目标 ASCII 字符相似度高的候选字符列表（如 `16ვ.com` U+10D5、`16ဒ.com` U+1012、`16ҙ.com` U+0499 与 `163.com` 的相似）。
- **验证**：把候选字符代入域名，用从 Chromium 抽取的 Spoof Check 逻辑（独立脚本）测试是否通过；对 `/` `?` `.` `#` 等特殊字符则构造含该字符的 URL 测试显示/解析歧义；最后人工确认。

## 触发条件

- 目标浏览器按 Unicode 显示通过 Spoof Check 的 IDN 域名（存在绕过 Spoof Check 的字符组合）；
- 攻击者可注册对应 Punycode 域名，并可为其申请证书；
- 需要拿到目标浏览器的域名列表与 Spoof Check 实现（Chromium 开源）做本地验证。

## 利用步骤

1. 遍历 Unicode 字符，用地址栏渲染字体生成字形图像。
2. 对每个图像算感知哈希，与目标 ASCII 字符（如 1/6/3/.）的哈希比较汉明距离，筛出相似候选。
3. 构造候选 IDN 域名（如 `16ვ.com` → `xn--...`）+ 含特殊字符（`/ ? . #`）的 URL。
4. 用移植的 Chromium `idn_spoof_checker` 逻辑检测候选域名是否通过 Spoof Check（通过 = 地址栏显示 Unicode = 潜在漏洞）。
5. 人工确认显示效果与真实域名难以区分后提交（原文报告了 crbug.com/904325、crbug.com/904627 等未修复的 IDN Spoof 漏洞）。

## PoC

无 PoC。原文仅描述挖掘流程并引用 Chromium 源码（`alexa_domains.list`、`idn_spoof_checker.cc`）与第三方解析文章，未提供图像生成/哈希比对/测试脚本代码。

## 变体与关联

- 同形钓鱼的执行侧（注册同形域 + 克隆页 + 合法证书）见 [[pentest-initial-access-homograph-idn-domain-phishing]]；本卡聚焦“如何自动化发现能绕过浏览器 Spoof Check 的字符组合”。
- 同形钓鱼域名可直接用于钓鱼页/同形子域仿冒；同类历史问题可参考桌面/移动浏览器的 IDN 显示与证书验证边界（如 CVE-2018-4277 类 Safari IDN 处理缺陷）。
- 黑名单/top-domain 列表是防线核心：列表覆盖不到的知名域、或检查算法未覆盖的字符组合是主要盲区。

## 检测与防御

- 浏览器：对混合文字（mixed-script）域名强制 Punycode 显示或给出清晰提示；持续审计 `idn_spoof_checker` 与 top-domain 列表；发现绕过及时修。
- 组织/用户：看到 `xn--` 前缀即警惕；品牌方防御性注册同形 IDN 域名并监测证书透明度日志；证书校验不能防同形，仍需人工核对域名。
- 研究：上述“字形渲染 + 感知哈希 + Spoof Check 移植测试 + 人工确认”流程可复用于其它浏览器/应用的 IDN 与 URL 显示合规审计。
