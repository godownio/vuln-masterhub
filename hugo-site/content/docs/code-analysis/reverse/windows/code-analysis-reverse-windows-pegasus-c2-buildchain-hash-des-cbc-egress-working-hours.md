---
id: code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours
title: Pegasus C&C 通信：DES-CBC/PKCS5 的密钥完全取自编译期 BUILDCHAIN_HASH（泄漏源码值 0x7393c9a643eb4a76），INNER_ENVELOPE 以 28 字节长度+SHA1 头封装；出网前经代理探测（注册表/WPAD/WinHTTP）、微软更新文件与 Google/Mozilla HTTPS 三重校验，仅当地时间 9:00-19:00 通信
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: pegasus-c2-buildchain-hash-des-cbc-egress-probe-working-hours
tags:
- windows
- malware-analysis
- pegasus
- buhtrap
- banking-trojan
- c2
- des
- cbc
- sha1
- proxy-detection
- egress
- reverse-engineering
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1446
  verified_at: '2026-12-21T00:23:23+08:00'
  notes: 已对照原文核对：DES-CBC/PKCS5 密钥取自编译期 BUILDCHAIN_HASH（0x7393c9a643eb4a76）、INNER_ENVELOPE 28 字节长度+SHA1 头、出网三重校验（代理注册表/WPAD/WinHttpGetIEProxyConfigForCurrentUser；authrootseq.txt/authrootstl.cab/rootsupd.exe；safebrowsing.google.com 等 6 站点）、仅当地时间 9:00-19:00 通信、EID_CREDENTIALS_LIST 均与原文一致；来源团队名已匿名；未复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-pegasus-c2-buildchain-hash-des-cbc-egress-working-hours/
draft: false
kb_aliases:
- Pegasus C&C DES-CBC
- BUILDCHAIN_HASH 0x7393c9a643eb4a76
- INNER_ENVELOPE 28 字节头
- WinHttpGetProxyForUrl WPAD 探测
- authrootseq.txt authrootstl.cab rootsupd.exe
- Pegasus 工作时间窗口通信
- Pegasus NetworkConnectivity
---

## 一句话结论

Pegasus 的 C&C 通道由一个每几分钟检查内部数据块队列的单独数据流发送：数据块装入带校验和的信封后以 DES-CBC/PKCS5 加密，密钥完全来自编译期变量 `BUILDCHAIN_HASH`（泄漏源码中为 `0x7393c9a643eb4a76`），内层 `INNER_ENVELOPE` 开头是 28 字节长度+SHA1 头；使用外网前必须先通过代理探测（注册表 Internet Settings / WPAD / WinHttpGetIEProxyConfigForCurrentUser）、微软更新服务器文件（authrootseq.txt、authrootstl.cab、rootsupd.exe）与多个 Google/Mozilla HTTPS 站点的三重校验，全部通过才认为可出网并通过邮槽向域内广播，且只在当地时间 9:00–19:00 与 C&C 通信。

## 原理

- **数据流**：`mod_NetworkConnectivity` 与 C&C 的数据交换独立成流，每隔几分钟检查来自内部进程或其他 Pegasus 拷贝的数据块队列并批量发往服务器。
- **出网三重校验**（初始化时执行）：
  1. 检测代理设置并尝试连接 www.google.com：读注册表 `\Software\Microsoft\Windows\CurrentVersion\Internet Settings`、WPAD（`WinHttpGetProxyForUrl`）、当前用户 IE 代理配置（`WinHttpGetIEProxyConfigForCurrentUser`）；
  2. 验证与微软更新服务器的连接及其返回数据（`authrootseq.txt`、`authrootstl.cab`、`rootsupd.exe`——即证书信任列表更新文件）；
  3. 用以下任一 HTTPS 站点测通：`safebrowsing.google.com`、`aus3.mozilla.org`、`addons.mozilla.org`、`fhr.data.mozilla.com`、`versioncheck-bg.addons.mozilla.org`、`services.addons.mozilla.org`。
  只有全部通过才认定本机可访问外网，并通过邮槽消息把该情况在域内广播（供其他感染机经它中转）。工作时段限制：仅当地时间上午 9:00 至下午 7:00 与 C&C 通信。
- **加密**：数据块装入带校验和的信封，`CRYPT_MODE_CBC` / `PKCS5_PADDING` 的 DES 加密；密钥完全来自编译时设置的变量 `BUILDCHAIN_HASH`（源码报告里等于 `0x7393c9a643eb4a76`）——拿到该值即可解密 Pegasus 与 C&C 的流量。
- **INNER_ENVELOPE**：签入或其他数据发送到 C&C 时包裹在其中；开头是 28 字节信封，含数据包长度字段与 SHA1 校验和。
- **机间通信**：两台感染机之间通过 pipe 发送相同数据，流程同 NetMessageEnvelope 并附加校验和与 XOR。
- **指令下发**：C&C 可向 Pegasus 拷贝下发执行命令；带命令或其他数据（如 `EID_CREDENTIALS_LIST`）的消息可自带宽字段加密层（与邮槽广播凭据同见）。

## 触发条件

- 主机已被 Pegasus 感染（NetworkConnectivity 模块运行）。
- 出网受控环境：代理、只能访问微软/谷歌/火狐站点等——木马按三重校验决定是否启用自己的外网通道。
- 分析侧：拿到样本或其泄漏源码中的 `BUILDCHAIN_HASH` 才能离线解密 C&C 流量。

## 利用步骤

（分析/取证视角）

1. 抓取可疑 C2 流量：单独数据流、间隔数分钟、在目标机当地时间 9:00–19:00 之间活跃。
2. 按 DES-CBC/PKCS5 尝试解密；密钥由 `BUILDCHAIN_HASH` 派生（泄漏源码值 `0x7393c9a643eb4a76`）。
3. 解密后去掉外层信封与校验，按 `INNER_ENVELOPE` 的 28 字节头（长度 + SHA1）解析数据块；数据块可能还有字段级加密层（如 `EID_CREDENTIALS_LIST`）。
4. 用行为侧印证：进程读取代理注册表、调用 `WinHttpGetProxyForUrl`/`WinHttpGetIEProxyConfigForCurrentUser`、请求 authrootseq.txt/authrootstl.cab/rootsupd.exe、HTTPS 访问 Google/Mozilla 站点；随后在邮槽上广播"可访问外网"。

## PoC

原文未给完整脚本（只给出解密样本与脚本的外链），关键参数：

```text
外层: DES-CBC / PKCS5_PADDING，key 由编译期 BUILDCHAIN_HASH 决定
      泄漏源码值 0x7393c9a643eb4a76
内层: INNER_ENVELOPE = 28 字节头（数据包长度字段 + SHA1 校验和）+ 数据块
行为: www.google.com（代理探测）→ authrootseq.txt / authrootstl.cab / rootsupd.exe
      → https://safebrowsing.google.com | aus3.mozilla.org | addons.mozilla.org |
        fhr.data.mozilla.com | versioncheck-bg.addons.mozilla.org | services.addons.mozilla.org
      仅当地时间 09:00-19:00 与 C&C 通信
```

## 变体与关联

- 同篇同族：[[code-analysis-reverse-windows-pegasus-mailslot-credential-broadcast-xor-envelope]]（`BUILDCHAIN_HASH` 同时用于播种邮槽广播名）、[[code-analysis-reverse-windows-pegasus-domain-replication-smb-admin-share-wmi-seeded-dropper]]、[[code-analysis-reverse-windows-pegasus-cmd-exe-movefileexw-payment-hook]]。
- 机间 Pipe 通信复用 `NetMessageEnvelope`（SHA1 + XOR）而非 DES，见 mailslot 卡原理。

## 检测与防御

- **检测**：工作时段内固定几分钟间隔的外联；主机进程读代理注册表/调 WinHTTP 自动代理 API 后紧跟对微软更新文件与 Google/Mozilla 站点的 HTTPS 请求（非浏览器/非更新器进程）；Suricata 公开特征（公开的规则仓库）可覆盖 C2 与探测行为。
- **防御**：出口代理/防火墙对非更新器进程访问微软更新文件与 Mozilla/Google 站点做身份约束；限制 SMB 东西向广播（阻断邮槽"可出网"宣告）；对异常 DES-CBC 长连接与工作时间窗模式做流量分析；一旦掌握 `BUILDCHAIN_HASH` 可离线解密取证。
