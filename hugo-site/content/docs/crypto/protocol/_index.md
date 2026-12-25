---
title: 密码学协议
weight: 1
---

# 密码学协议

## 这层是什么

TLS、SSH、自定义协议的密码学缺陷。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [Diffie-Hellman 私钥含少量未知比特：两半枚举建表中间相遇恢复共享密钥](crypto-protocol-dh-private-key-partial-bits-mitm-table/) | verified | high | 2026-11-08 |
| [OpenTelemetry-Go 日志 gRPC 导出器忽略 env TLS 静默回退系统根（CVE-2026-81871）](crypto-protocol-otel-go-grpc-exporter-env-tls-ignored/) | verified | high | 2026-11-05 |
| [WPA2 KRACK 密钥重装攻击：MitM 阻断消息 4 并反复重放四次握手消息 3，客户端重装在用密钥并重置 nonce/重放计数器，CCMP/TKIP/GCMP 流量可被重放、解密、篡改（CVE-2017-13077 等）](crypto-protocol-wpa2-krack-key-reinstallation-message3-replay-nonce-reset/) | verified | high | 2026-12-22 |
| [协议中继与 nonce 哈希密钥：中间人观察双方 nonce 派生会话密钥](crypto-protocol-relay-nonce-hash-key/) | verified | medium | 2026-11-06 |
| [协议公钥替换：服务端把敏感数据加密到消息中携带的攻击者公钥](crypto-protocol-public-key-substitution-unbound-cert/) | verified | high | 2026-11-06 |
| [协议反射与中介攻击：证书和签名文本未绑定发送者导致双方互签](crypto-protocol-reflection-signature-confusion/) | verified | medium | 2026-11-06 |
| [协议密钥替换：服务端使用攻击者提供的对称密钥与 nonce 加密敏感数据](crypto-protocol-attacker-controlled-symmetric-key-nonce/) | verified | high | 2026-11-06 |
| [协议解密/重加密 oracle：把服务端当作双层解密机](crypto-protocol-decrypt-reencrypt-oracle/) | verified | high | 2026-11-06 |
| [固件更新签名只覆盖 header：复用 sig/key_blob 重加密载荷，raw RSA 派生 AES key](crypto-protocol-update-signature-header-only-keyblob-unauthenticated/) | verified | high | 2026-11-06 |
| [猜拳承诺可预测：3 值 dealer + 可验证掩码导致每轮必胜](crypto-protocol-three-way-commitment-mask-dealer-recovery/) | verified | high | 2026-11-06 |
| [自定义协议身份字段伪造：只校验消息中的名字而不校验发送者](crypto-protocol-identity-field-spoofing-missing-sender-auth/) | verified | high | 2026-11-06 |
| [自建 MAC 先对明文 16 字节分组异或折叠再 CBC 加密：复制块抵消 + 末块补偿让折叠值不变，复用原 code 伪造任意明文](crypto-protocol-xor-fold-cbc-mac-forgery-block-compensate-padding/) | verified | medium | 2026-12-15 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
