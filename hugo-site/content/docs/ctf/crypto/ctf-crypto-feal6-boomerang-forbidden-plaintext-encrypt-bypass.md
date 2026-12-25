---
id: ctf-crypto-feal6-boomerang-forbidden-plaintext-encrypt-bypass
title: FEAL-6 回旋镖攻击绕过加密黑名单：用 boomerang 四元组构造被禁明文（cat flag）的密文
type: scenario
domain: ctf
path: ctf/crypto
technique: feal6-boomerang-forbidden-plaintext-ciphertext
tags:
- ctf
- crypto
- feal
- boomerang-attack
- differential-cryptanalysis
- block-cipher
- oracle
- command-execution
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1245
  verified_at: '2026-12-14T11:59:02+08:00'
  notes: 已对照原文全文与35张图核对：task.py 中 /enc、/dec、/cmd 分支与 Feal6.encrypt 的 assert b'cat' not in plain（图28）、类 CBC 加解密封装（图25/26/27）、两次请求归一化为裸 Feal6 oracle、boomerang 四元组 P0→P1→C1→C3→P3→P2→C2→C0 与 delta=0x0200000282808082、cat=7161132565001953639 的 exp（图29/30/31 本地测试 flag{123}）均一致。卡片为通用手法卡，未含比赛名称；CTF 仅作 taxonomy 路径/标签。原文无组件版本/CVE，未设 versions。dedup 首候选为卡自身，其余密码 oracle/构造类卡为 new/related 非同链；dup-scan 无本卡 pair。无 sources/source_url。未重跑 exp。
url: /docs/ctf/crypto/ctf-crypto-feal6-boomerang-forbidden-plaintext-encrypt-bypass/
draft: false
kb_aliases:
- FEAL-6 boomerang
- 回旋镖攻击 FEAL
- Feal6 差分攻击
- 加密黑名单绕过
- 构造禁止明文密文
- Feal6 加解密 oracle
---

## 一句话结论

当加密服务使用弱分组密码 FEAL-6，并用明文黑名单禁止加密含 `cat` 的内容（防止 `cat flag`）时，不需要恢复密钥：先用两次请求把服务的类 CBC 封装变成任意 Feal6 加/解密 oracle，再利用 FEAL-6 的 boomerang（回旋镖）差分特性，以一个精心选择的差分 delta 走 `P0→P1→C1→C3→P3→P2→C2→C0` 四元组，即可得到被禁止明文 P0（`cat flag`）的 Feal6 密文，发给 `/cmd` 执行命令。

## 原理

- **服务结构**：`/enc`、`/dec` 分别把输入经类 CBC 模式封装（Feal6 加密后再异或、解密前先异或）；`/cmd` 把 8 字节先经 Feal6 解密，要求解密结果以 `cat`/`ls`/`pwd` 开头才执行；而 `Feal6.encrypt` 中限制不能加密含 `cat` 的明文——直接加密 `cat flag` 的路径被堵死。
- **把服务变成裸 Feal6 oracle**：第一次发 `/enc` + 32 个 0，得到 16 字节全 0 的 Feal6 密文 c1；第二次发 `/enc` + 32 个 0 + `(c1 ^ m)`，得到的就是 `Feal6.encrypt(m)`。解密同理：先 `/dec` 全 0 得 p1，再 `/dec` 全 0 + `(p1 ^ c)` 得 `Feal6.decrypt(c)`。两步即可绕开外层模式的异或，拿到任意明文的 Feal6 加/解密。
- **为什么用 boomerang**：FEAL-6 轮数少，差分/回旋镖区分器成立概率高；boomerang 攻击可以组合加密与解密 oracle 得到「某明文对应的密文」，无需密钥或子密钥恢复。取 P0 为被禁止的 `cat flag`，选差分 delta（原文 exp 用 `0x0200000282808082`）：
  `P1 = P0 ^ delta`，`C1 = E(P1)`，`C3 = C1 ^ delta`，`P3 = D(C3)`，`P2 = P3 ^ delta`，`C2 = E(P2)`，`C0 = C2 ^ delta`；
  按 FEAL-6 的回旋镖特性，C0 以较高概率等于 `E(P0)`。
- **闭环**：把 C0 作为 `/cmd` 的参数发给服务端，服务端 Feal6 解密得到 `cat flag` 并执行——黑名单只拦加密侧，解密侧放行。

## 触发条件

- 服务暴露 Feal6 的加密与解密能力（直接暴露或经类 CBC 模式封装，可被两次请求归一化为裸 oracle）。
- 黑名单只按明文内容拦截（如禁止 `cat`），且 `/cmd` 只检查解密后的命令前缀。
- FEAL-6 及所用差分/回旋镖特征在该实现上成立；delta 需按算法特性选取并验证（原文 delta 可直接复用，失败可换差分特征）。
- 允许与服务的多次交互（每次请求计算一个 oracle 值）。

## 利用步骤

1. 用两次请求构造 Feal6 encrypt/decrypt oracle（见 PoC 的 `encrypt`/`decrypt`）。
2. 选定被禁明文 P0（如 `b'cat flag'`，8 字节）与 delta。
3. 计算 `P1=P0^delta`、`C1=E(P1)`、`C3=C1^delta`、`P3=D(C3)`、`P2=P3^delta`、`C2=E(P2)`、`C0=C2^delta`。
4. 发送 `/cmd ` + C0 的 16 位十六进制；服务端解密为 `cat flag` 并执行。
5. 若为概率性区分器导致失败，重试或更换 delta/特征；先用已知明文验证 oracle 与四元组正确性。

## PoC

```python
# python2（原文 exp 结构；PoW 与连接部分略）
def encrypt(plain):
    r.sendline('/enc ' + '0'*32)
    c1 = int(r.recvline().strip()[16:32], 16)

    r.sendline('/enc ' + '0'*32 + hex(c1 ^ plain)[2:].zfill(16))
    c2 = int(r.recvline().strip()[32:48], 16)
    return c2

def decrypt(cipher):
    r.sendline('/dec ' + '0'*32)
    p1 = int(r.recvline().strip()[16:32], 16)
    x = p1 ^ cipher

    r.sendline('/dec ' + '0'*32 + hex(x)[2:].zfill(16))
    p2 = int(r.recvline().strip()[32:48], 16)
    return p2

cat = 7161132565001953639        # b'cat flag'
delta = 0x0200000282808082
p0 = cat
p1 = cat ^ delta
c1 = encrypt(p1)
c3 = c1 ^ delta
p3 = decrypt(c3)
p2 = p3 ^ delta
c2 = encrypt(p2)
c0 = c2 ^ delta

r.sendline('/cmd ' + hex(c0)[2:].zfill(16))
r.interactive()
```

## 变体与关联

- 差分攻击基础资料：FEAL-4 差分分析、FEAL-6 差分/回旋镖攻击（原文引用的公开教程），delta 与特征概率来自这些工作。
- 同类思路：凡是「黑名单限制明文、但提供加解密 oracle」的构造型绕过，都可找弱算法的区分器把 oracle 变成任意明文加密；与 ECB 块拼接、DES 弱密钥等构造绕过同属一类。
- 边界：Feal6 被换成安全分组密码、增加轮数或 delta 特征不成立时该链失效；黑名单若检查密文或执行前二次校验，需要另找路径。

## 检测与防御

- 服务端/出题侧：不要使用已被攻破的弱分组密码（FEAL 系列），黑名单不能只做明文内容检查；对 oracle 调用次数、连接频率与随机性做限制，命令执行前对解密结果做完整校验。
- 解题侧：先验证 oracle 归一化正确，再按算法选择/验证差分特征；概率性攻击准备重试逻辑。
