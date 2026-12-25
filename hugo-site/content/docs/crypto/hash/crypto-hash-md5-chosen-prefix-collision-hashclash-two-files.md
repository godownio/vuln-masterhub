---
id: crypto-hash-md5-chosen-prefix-collision-hashclash-two-files
title: MD5 chosen-prefix 碰撞（hashclash）：给两段不同内容的前缀各造一个同 MD5 的文件，绕过『内容不同、MD5 相同』校验
type: scenario
domain: crypto
path: crypto/hash
technique: md5-chosen-prefix-collision-hashclash
tags:
- crypto
- md5
- collision
- chosen-prefix
- hashclash
- pdf
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1381
  verified_at: '2026-12-18T21:59:03+08:00'
  notes: 已对照原文核对：hashclash 仓库 cr-marcstevens/hashclash、命令 sh cpc.sh giveflag.pdf noflag.pdf、两文件分别含不同字串但 MD5 相同的要求均与原文一致；identical-prefix vs chosen-prefix 的理论说明准确；卡片未含比赛名/题目名/flag 原文/来源 URL。
url: /docs/crypto/hash/crypto-hash-md5-chosen-prefix-collision-hashclash-two-files/
draft: false
kb_aliases:
- MD5 chosen-prefix collision
- hashclash cpc.sh
- MD5 碰撞 PDF
- 不同内容 同 MD5
---

## 一句话结论

当校验要求两个「内容不同」的文件（原文是两个 PDF，分别要含 `NO FLAG!` 与 `GIVE FLAG!`）拥有相同 MD5 时，用 MD5 chosen-prefix 碰撞即可：拿 Marc Stevens 的 hashclash（`sh cpc.sh giveflag.pdf noflag.pdf`）为两段不同前缀各生成碰撞后缀，得到 MD5 完全相同的两个文件再上传。

## 原理

- MD5 是 Merkle–Damgård 迭代结构，存在碰撞攻击。
- **identical-prefix collision** 要求两条消息共享同一前缀、只在追加块上不同（fastcoll）。
- **chosen-prefix collision** 更强：给定任意两个**不同前缀** P1、P2，构造后缀 S1、S2 使 `MD5(P1||S1) == MD5(P2||S2)` —— 因此可以让两个文件分别写着不同的指定字串（如 `GIVE FLAG!` / `NO FLAG!`）而 MD5 相同。
- hashclash 的 `cpc.sh` 就是 chosen-prefix 碰撞脚本：输入两个 PDF，输出一对碰撞文件；校验方只比较两个上传文件的 md5 而不比较内容 → 通过。

## 触发条件

- 服务端要求提交两个「内容不同但 MD5 相同」的文件，或比较两个不同前缀输入的 `md5()` 是否相等。
- 攻击者能运行 hashclash（chosen-prefix 计算量比 identical-prefix 大，可用预计算/长时间运行）。
- 上传/比较按二进制原样处理，不经会改动字节的规范化。

## 利用步骤

1. 按题意造两个含不同指定字串的 PDF 模板：`giveflag.pdf`（含 GIVE FLAG!）、`noflag.pdf`（含 NO FLAG!）。
2. 在 hashclash 里执行 `sh cpc.sh giveflag.pdf noflag.pdf` 生成 chosen-prefix 碰撞对。
3. 上传这两个 MD5 相同的文件，服务端 md5 比较通过 → 拿到 flag。

## PoC

```bash
# hashclash 仓库中（cr-marcstevens/hashclash）
sh cpc.sh giveflag.pdf noflag.pdf
md5sum giveflag.pdf* noflag.pdf*    # 两个碰撞文件 md5 相同、内容不同
```

## 变体与关联

- identical-prefix 碰撞（fastcoll）：[[crypto-hash-md5-identical-prefix-collision-pair-strict-compare]]、[[crypto-hash-md5-three-way-collision-nested-fastcoll]]（同前缀追加块不同，构造更便宜）。
- 历史影响：chosen-prefix MD5 碰撞曾被用于伪造 CA 证书等；防御上不要用 MD5 做完整性/签名比较。
- 相同前缀内容要求不同时不能直接套本题；需先确认两文件都能接受碰撞后缀（append 垃圾块）。

## 检测与防御

- 不要只比 MD5；用 SHA-256 等安全哈希，并对上传文件做内容/格式校验（PDF 解析/关键字检查）。
- 检测异常：两个上传文件的 md5 相同但内容不同。
