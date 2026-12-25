---
id: blockchain-wallet-clef-optional-abi-selector-calldata-validation-skip-short-address
title: Clef 交易签名的 calldata 校验只在传入可选 ABI 方法签名时进行：不传方法签名即跳过 4+k×32 检查，恶意 DApp 用短地址/畸形 calldata 欺骗签名者
type: scenario
domain: blockchain
path: blockchain/wallet
technique: clef-calldata-validation-optional-abi-selector-skip
tags:
- blockchain
- wallet
- clef
- go-ethereum
- signer
- calldata
- abi
- short-address-attack
- input-validation
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1353
  verified_at: '2026-12-17T09:35:29+08:00'
  notes: 已对照原文全文（无图片）核对：对应审计项007交易数据字段验证不当（中危、分类数据验证、影响性中/可利用性低）；parseCallData 代码（len<4报错、argdata%32!=0报错、4字节选择器）、方法签名可选导致不传时跳过校验、testSelector失败仅msgs.warn（卡中已注明原文正文与代码表述差异）、警告疲劳与短地址攻击/畸形calldata、修复建议与客户反馈均与原文一致；原文未给受影响版本区间，未设affected_versions正确；无CVE、无PoC。dedup重跑仅命中自身，其余new；路径blockchain/wallet合法、domain==path首段；正文无URL/作者名/文章ID/比赛名。
url: /docs/blockchain/wallet/blockchain-wallet-clef-optional-abi-selector-calldata-validation-skip-short-address/
draft: false
kb_aliases:
- Clef 交易数据字段验证失败
- 方法签名可选导致 calldata 校验跳过
- NCC-EF-Clef-007
- Clef parseCallData
- ABI signature warning fatigue
- 签名器 calldata 欺骗
---

## 一句话结论

Clef 在把交易签名请求交给用户确认前，只有在请求附带「ABI 方法签名」参数时才用 `parseCallData` 校验 calldata 格式（长度 ≥4 字节，且去掉 4 字节选择器后是 32 的整数倍，选择器须与传入签名匹配）；该参数是可选的（方法签名不是 EVM 特性、是 Solidity-specific）——不传方法签名时这层校验完全不会执行，匹配失败也只 `msgs.warn` 告警。恶意 DApp 因此可发一笔不带方法签名、calldata 为短地址攻击或畸形编码的交易，借用户对 ABI 告警的「警告疲劳」让签名者确认一笔实际意图被篡改的交易。

## 原理

- 位置：`signer/core/{abihelper,validation}.go`。收到交易签名请求后、把请求展示给用户前，Clef 会做验证：若请求传入了方法签名（`methodSelector`），用 `parseCallData(calldata []byte, abidata string)` 匹配数据字段——`len(calldata) < 4` 返回 `Invalid ABI-data, incomplete method signature of (%d bytes)`；`sigdata, argdata := calldata[:4], calldata[4:]` 后 `len(argdata)%32 != 0` 返回 `Not ABI-encoded data; length should be a multiple of 32 (was %d)`。4 字节选择器即方法签名哈希截断（标准 Solidity ABI 编码：4+k×32）。
- 缺口：方法签名是可选参数（原文：方法签名不是 EVM 的特性，是 Solidity-specific 特性）。**没传方法签名时 `parseCallData` 校验不会进行**；传了但不匹配时也只走 `msgs.warn(fmt.Sprintf("Tx contains data, but provided ABI signature could not be matched: %v", err))`（原文代码只有告警；原文正文称「中止传递请求并发出警告」，而修复建议要求「验证失败应拒绝该交易」，客户反馈为已改为默认拒绝并提供特殊模式绕过）。
- 因为用户通常不传方法签名、或看不懂 ABI 签名相关的警告，Clef 的告警容易被快速关掉（警告疲劳）——原文据此判定恶意 DApp 可通过**短地址攻击**（DASP #9：ABI 参数按 32 字节槽对齐，地址参数尾部被截掉若干字节后，解码方右补零使后续 amount 等参数左移放大）或构造畸形 calldata 数据来欺骗签名者目的。
- 修复建议（原文）：传了方法签名时，数据字段必须总是 4+k×32（k≥0）格式；不传方法签名时 Clef 不应把请求交给用户（白名单/简化验证的合约地址除外）；不传方法签名且 data 非空时也要按编码规范检查，失败则拒绝该交易；若非标准交易需要支持，应警告用户不是标准格式。

## 触发条件

- 存在该缺陷的 Clef 版本（2018-09-14 审计所针对的 go-ethereum Clef 代码；原文未给出具体版本区间）。
- 用户用 Clef 对攻击者构造的 DApp 交易签名（用户没有传方法签名，或看不懂 ABI 告警）。
- 交易 `data` 非空且是畸形 calldata（如短地址攻击式的截断地址编码）。

## 利用步骤

1. 恶意 DApp 构造一笔 `to` 指向目标合约的交易，calldata 故意不满足 4+k×32 或编码不合法（例如短地址攻击式截断地址，令解码后金额被放大），且签名请求不提供（或提供不匹配的）ABI 方法签名。
2. Clef 收到 `account_signTransaction` 请求：因未传方法签名，`parseCallData` 校验不执行（或校验不匹配，仅 `msgs.warn` 告警），请求仍呈现给用户。
3. 用户看到（或不理会）ABI 告警并确认签名，交易上链，实际参数/意图与用户以为的不一致。
4. 原文未给出端到端的构造请求中 calldata 的完整字节。

## PoC

无 PoC（原文只给出 `parseCallData` 校验代码与修复建议，未给出构造的签名请求示例）。

## 变体与关联

- 同文 010「不正确的方法 Selector 导致拒绝服务」用同一 `parseCallData` 的过宽正则使 Clef 崩溃（`account_signTransaction` 传入畸形方法签名），属 DoS，已排除。
- 同文另一条可成卡发现：[[blockchain-wallet-clef-secrets-dat-plaintext-master-seed-backup-decrypt]]（Clef 备份的明文种子）。
- 模式：签名器/钱包依赖调用方「自报」的 ABI 元数据来校验 calldata，元数据可选或可缺省时校验形同虚设；对比「所见即所签」要求：应无条件解析 calldata 并以解码后的意图展示给用户。

## 检测与防御

- **修复**：升级到含修复的 go-ethereum（原文客户反馈：验证中拒绝交易时默认返回警告信息，并增加一个特殊模式绕过该行为）；按修复建议对任意 data 都强制 4+k×32 校验，失败即拒绝。
- **钱包/签名器加固**：不提供「跳过 ABI 校验」的选项；没传方法签名但 data 非空的请求直接拒绝；用本地 ABI 库解码 calldata 后向用户展示真实调用的函数与参数。
- **用户侧**：不要对无法理解的 calldata 交易签名；DApp 应总是传方法签名。
