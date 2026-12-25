---
id: blockchain-wallet-clef-secrets-dat-plaintext-master-seed-backup-decrypt
title: Clef 签名器加密备份的 master seed 以明文存于 secrets.dat：拿到数据目录（secrets.dat + credentials.json）即可派生密钥解密账户口令
type: scenario
domain: blockchain
path: blockchain/wallet
technique: clef-secrets-dat-plaintext-master-seed-backup-decrypt
tags:
- blockchain
- wallet
- clef
- go-ethereum
- key-management
- backup
- keystore
- signer
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1353
  verified_at: '2026-12-17T09:35:26+08:00'
  notes: 已对照原文全文（无图片）核对：对应审计项002 Clef备份加密不完全（中危、分类认证、影响性高/可利用性低）；credentials.json/config.json由随机种子派生密钥加密而种子明文存secrets.dat、位置cmd/clef/main.go:initializeSecrets()、威胁模型与修复建议（强制口令启动并用accounts/keystore保护secrets.dat）均与原文一致；原文未给具体受影响版本区间，未设affected_versions正确；无CVE、无PoC，卡内已如实标注。dedup重跑仅命中自身，其余new；路径blockchain/wallet合法、domain==path首段；正文无URL/作者名/文章ID/比赛名。
url: /docs/blockchain/wallet/blockchain-wallet-clef-secrets-dat-plaintext-master-seed-backup-decrypt/
draft: false
kb_aliases:
- Clef 备份加密不完全
- secrets.dat 明文种子
- NCC-EF-Clef-002
- Clef credentials.json 解密
- go-ethereum Clef 加密备份
---

## 一句话结论

go-ethereum 的命令行签名器 Clef 把 `credentials.json`（账户口令）、`config.json`（JS 规则文件哈希）等敏感文件用「由随机种子派生的密钥」加密后落盘，但那个根种子以明文保存在同目录的 `secrets.dat` 里（`cmd/clef/main.go` 的 `initializeSecrets()` 生成）。能同时读到 `secrets.dat` 与 `credentials.json` 的攻击者（未加密盘的物理入侵、被远程控制的运行中主机、外泄的备份拷贝）即可用明文种子解出账户口令、访问账户及其资产——静态加密的根密钥和密文放在同一个可读目录，等于没有保护。

## 原理

- Clef 在硬盘上存储一批账户相关文件：含账户口令的 `credentials.json`、含 JavaScript 规则文件哈希的 `config.json` 等。审计描述这些文件「均由一个随机数种子派生的密钥来加密」，而该随机种子明文保存在 `secrets.dat` 中。
- 缺陷在于**密钥派生链的根（master seed）本身没有口令保护**：`initializeSecrets()`（`cmd/clef/main.go`）生成并写入 `secrets.dat`，同目录的 `credentials.json` 用由它派生的密钥加密。加密的「密钥的密钥」与密文同处一个可读目录，静态加密对能读文件的人失效。
- 审计给出的威胁模型：没有磁盘加密的设备被物理入侵；运行中的设备被远程控制（即使做了磁盘加密，休眠的 Clef 备份同样受影响）；把数据目录备份/拷贝到别处造成泄露。
- 修复建议（原文）：强制使用口令才能启动 Clef CLI，并用 `go-ethereum/accounts/keystore` 的机制保护 `secrets.dat`。
- 该发现为审计项 002（分类：认证；风险：中危；影响性高、可利用性低）。

## 触发条件

- 目标主机装有带该缺陷的 Clef（2018-09-14 审计所针对的 go-ethereum Clef 代码；原文未给出具体版本区间）。
- 攻击者能读取 Clef 数据目录中的 `secrets.dat` 与 `credentials.json`（物理接触未做磁盘加密的设备 / 远程控制正在运行的设备 / 获得备份拷贝）。
- 存在用该种子加密的 `credentials.json`（即用 Clef 创建过账户）。

## 利用步骤

1. 取得 Clef 数据目录的 `secrets.dat`（明文 master seed）与 `credentials.json`（种子派生密钥加密的账户口令等）。
2. 按 Clef 的种子派生方式由 `secrets.dat` 的明文种子派生出解密密钥。
3. 解密 `credentials.json` 得到账户口令（以及规则相关数据），进而访问 Clef 所管理的账户及其资产（原文结论：可任意访问账户及其资产）。

## PoC

无 PoC（原文为审计报告条目，只给出位置 `cmd/clef/main.go:initializeSecrets()` 与修复建议，未给出解密脚本）。

## 变体与关联

- 同文另一条可成卡发现：[[blockchain-wallet-clef-optional-abi-selector-calldata-validation-skip-short-address]]（Clef 交易 calldata 校验被跳过，欺骗签名者）。
- 同类「拿到备份/导出物再离线恢复」：[[blockchain-wallet-node-rpc-export-unauth-keystore-disclosure]]（那条是 RPC 未鉴权导出 keystore 后离线爆破弱口令；本条是加密种子的根密钥明文落盘，拿到数据目录即等同拿到口令）。
- 模式：静态加密必须把根密钥/口令与密文分离存放，否则加密只是「移位」。

## 检测与防御

- **修复**（原文建议）：强制以口令启动 Clef CLI，并用 `go-ethereum/accounts/keystore` 的保护机制来保护 `secrets.dat`。
- **防御**：对运行 Clef 的主机做全盘加密；限制 Clef 数据目录读取权限；不要把 `secrets.dat` 与 `credentials.json` 一并拷贝/备份到不可控位置；不要在可能被远程控制的主机上运行 Clef。
- **检测**：监控对 Clef 数据目录（`secrets.dat`、`credentials.json`）的异常读取/外传；备份介质与数据目录泄露事件。
