---
id: blockchain-solidity-multisig-weight-adjacent-dedup-alternate-replay
title: 多签份额累加只用 lastSigner 防相邻重复：两个合法签名交替循环即可无限累加权重越过阈值
type: scenario
domain: blockchain
path: blockchain/solidity
technique: solidity-multisig-weight-adjacent-dedup-alternate-replay
tags:
- solidity
- multisig
- signature
- replay
- weight-accumulation
- lastsigner
- ctf
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-11'
verification:
  verified_by: V1059
  verified_at: '2026-12-11T03:02:06+08:00'
  notes: 已对照原文0x00 Remedy rich-mans-bet核对：changeBridgeSettings循环require(signer!=lastSigner)仅防相邻重复，[A,B,A,B,...]交替重复即可反复累加validatorWeights越过totalWeight/2执行特权操作；PoC与原文一致；无组件版本未填versions
url: /docs/blockchain/solidity/blockchain-solidity-multisig-weight-adjacent-dedup-alternate-replay/
draft: false
kb_aliases:
- lastSigner 相邻去重绕过
- 签名权重累加重放
- Repeated signer 绕过
- 多签阈值重放
- validator weight 累加攻击
---

## 一句话结论

多签合约在循环里恢复每个签名者并累加权重时，如果防重放仅用 `lastSigner` 比较“相邻两个签名是否同一人”，攻击者只需准备两个不同签名者的合法签名并交替重复 `[A, B, A, B, ...]`，每次循环都通过 `signer != lastSigner` 检查，同一批用户的权重被无限重复累加，轻易越过 `totalWeight / 2` 阈值执行特权操作。

## 原理

- **累加逻辑**：`for (i = 0; i < signatures.length; i++) { signer = recover(message, signatures[i]); require(signer != lastSigner); if (validatorWeights[signer] > 0) accumulatedWeight += validatorWeights[signer]; lastSigner = signer; }`，循环结束后要求 `accumulatedWeight >= totalWeight / 2`。
- **去重粒度错误**：`lastSigner` 只记录“上一条签名对应的地址”，没有记录“该地址/该消息是否已经贡献过权重”，也没有限制 `signatures.length`。只要相邻两条签名不同，检查就通过；同一签名在数组中相隔一位出现不会被识别为重复。
- **为什么能越过阈值**：假设 A、B 各只有 1 份权重、阈值为 `totalWeight/2`，提交 `[sigA, sigB, sigA, sigB, ...]` 重复 N 轮即可累加到 `N * (wA + wB)`，远超过半数字。签名本身无需伪造，消息内容也无需变化。
- **与 ECDSA 非唯一性无关**：本漏洞不需要构造等价签名，直接复用同一签名字节即可；根因是合约侧的重放防护写成了“相邻去重”而不是“按签名者/按消息一次性消费”。
- **扩展**：类似写法还有“要求相邻 signature 的哈希不同”“只在数组内两两比较但忽略地址重复”等变体；本质都是把一次性状态压缩成了 O(1) 的相邻比较。

## 触发条件

- 合约通过多用户签名 + 权重累加来授权特权操作（改桥配置、多签提款、阈值投票等）。
- 防重放只比较相邻签名（如 `lastSigner`），没有 per-signer 已用集合、没有对 message/digest 一次性消费、没有上限校验。
- 攻击者能获得至少两个不同签名者对同一消息的合法签名（链上公开数据或正常交互即可）。
- 目标签名的 holder 在 `validatorWeights` 中权重为正，且合约允许任意长度的 signatures 数组。

## 利用步骤

1. 收集同一 `message` 上的两个合法签名（不同签名者 A、B）。
2. 构造 `signatures = [sigA, sigB, sigA, sigB, ...]`，长度按需要越过阈值计算：轮数 `ceil(threshold / (wA + wB))` 即可。
3. 调用多签入口；循环中每次都满足 `signer != lastSigner`，权重持续累加。
4. 累加值超过 `totalWeight / 2` 后，合约执行被签名的特权操作（如修改桥接合约、管理 NFT、阈值）。
5. 若合约对单次数组长度有 gas 限制，可拆成多次调用（若合约未持久化已累加状态，则每次独立；若持久化，则每轮保持交替顺序继续累加）。

## PoC

```solidity
// 漏洞逻辑（简化）
address lastSigner = address(0);
uint256 accumulatedWeight = 0;
for (uint256 i = 0; i < signatures.length; i++) {
    address signer = message.toEthSignedMessageHash().recover(signatures[i]);
    require(signer != lastSigner, "Repeated signer");   // 只防相邻重复
    if (validatorWeights[signer] > 0) accumulatedWeight += validatorWeights[signer];
    lastSigner = signer;
}
require(accumulatedWeight >= totalWeight / 2, "Insufficient weight");
```

```text
// 攻击输入（同一 message 的两个合法签名 A、B 交替）
signatures = [sigA, sigB, sigA, sigB, sigA, sigB, ...]
// 每次循环 signer 与 lastSigner 都不同，A/B 权重被重复累加
```

## 变体与关联

- 变体：若合约要求“签名者地址互不相同”（数组内去重），攻击者可用 ECDSA 延展性/紧凑签名把同一地址的签名换成不同字节继续重复；或改用多个低权重账户。
- 变体：若累加状态跨交易持久化但未清除，可在多笔交易中继续追加交替签名。
- 关联：以签名字节做全局去重被 ECDSA 非唯一性绕过的场景（延展性/紧凑签名/任意 k）；ERC-4337/多签钱包的 nonce 与 owner 去重设计。
- 边界：使用 per-signer 已用 mapping、按 digest 一次性消费、校验 `signatures.length <= 阈值人数` 或要求签名者严格升序时，本攻击不成立。

## 检测与防御

- 检测：审计多签循环中的 `lastSigner`/相邻比较；链上出现同一 message 上大量重复地址的 signatures 数组或异常长的签名数组。
- 防御：用 `mapping(address => bool) usedSigner`（或按 digest 一次性消费）在循环内标记与拒绝重复签名者；限制 `signatures.length` 不超过验证者数量；要求签名按地址升序排列并严格去重。
- 加固：对多签操作加 nonce、时间窗口与链上事件；对敏感参数变更做延迟执行（timelock），给监控留出发现异常权重累加的时间。
