---
id: ctf-misc-command-signature-self-issued-key-oracle-bypass
title: 命令签名校验可自签绕过：控制台「私钥生成」对任意登录用户开放，为 (自己 id + 任意命令) 输出哈希签名；执行端只验签名由本系统签发、不验签发者权限，用自己的 id 自签即可执行命令
type: scenario
domain: ctf
path: ctf/misc
technique: command-signature-self-issued-key-oracle-bypass
tags:
- ctf
- misc
- signature
- hash
- command-execution
- logic-flaw
- oracle
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1437
  verified_at: '2026-12-20T19:35:51+08:00'
  notes: 已对照原文与终端截图核对：注册/登录、private key generation 为 (id+命令) 输出 64 位 hex、command execution 提交 who signed=id 与 signed document=key、填错字段提示 don't be fooled、校验通过返回 flag 均与截图一致；flag 原值未入卡；未实际复现
url: /docs/ctf/misc/ctf-misc-command-signature-self-issued-key-oracle-bypass/
draft: false
kb_aliases:
- 自签命令签名绕过
- 私钥生成 oracle
- 签名命令授权绕过
- id+cmd 哈希签名
- 签名校验只验系统签发
- signed document self-sign
---

## 一句话结论

一个 nc 管理控制台提供注册/登录/「私钥生成」(private key generation) 与「命令执行」(command execution)。生成接口输入想执行的命令后，会输出与该登录 id 关联的 key（提示 “your id+cmd combination results in <64 位 hex>”）；命令执行时要求填 `who signed this command?` 与 `signed document`，系统只检查这份文档是否由本系统签发。于是攻击者让自己的 id 为任意命令生成签名，再提交该 id 与签名即可通过校验拿到命令执行（原文执行 `ls` 即得 flag）。

## 原理

- 校验设计：命令执行要求提交“签名者 id + 签名文档”，服务做 `verify(sig, (id, cmd))`——只验证签名是不是本系统对 (id, cmd) 的合法签名；既不检查该签名者是否被授权执行该命令，也不阻止用户为自己请求签名。
- 签名不是秘密：「私钥生成」对任何已登录用户开放，等于签名 oracle——任意用户可得到任意 (id, cmd) 的合法签名；服务提示 “please don't give your key to anyone” 也表明 key 只是与 (id, cmd) 绑定的哈希（截图 64 位 hex）。
- 结论：授权粒度应是“谁能签”，实现只做到“是不是本系统签的”，签名生成与校验之间没有权限边界 → 自签即可绕过。
- 原文截图交互：注册 `111111` → 登录 → 选 3 输入命令 `ls` → 得到 `9d79a1d...` → 选 -1：命令 `ls`、`who signed this command? 111111`、`give me the signed document: 9d79a1d...` → “is this sign issued by this system … good good” → 返回 flag。
- 细节：第一次把 key 填进“签名者”字段被拒（提示 don't be fooled），说明签名者字段填 id、文档字段填签名，两字段分开即可。

## 触发条件

- 存在“命令/操作需附带签名”的校验，但签名生成接口对普通用户开放（或签名算法可预测、无密钥）。
- 校验只验证签名与 (身份, 命令) 的绑定，不验证签发者权限。
- 攻击者能注册/登录获得 id。

## 利用步骤

1. 连接服务，sign up 注册并 log in。
2. 进入 private key generation，输入目标命令（如 `ls`），服务返回与该 id 绑定的 key。
3. 进入 command execution：`what command?` 填同一命令；`who signed this command?` 填自己的 id；`give me the signed document` 填上一步的 key。
4. 服务校验“由本系统签发”通过，返回命令执行结果/flag。

## PoC

```text
===== administration console =====
1. sign up
2. log in
3. private key generation
-1. command execution
> 1        id: 111111   pw: 111111  -> successfully registered
> 2        logged in as 111111
> 3        which command do you want to execute: ls
           generating your key associated with 111111
           your id+cmd combination results in <64-hex key>
> -1       what command? ls
           who signed this command? 111111
           give me the signed document: <64-hex key>
           ok, let me check if this sign is issued by this system
           ok, good good
           flag is: flag{...}
```

## 变体与关联

- 变体：签名 = md5/sha1(id+cmd) 可离线计算时，直接冒充其他（高权限）id 伪造签名。
- 变体：签名接口可签任意内容（signing oracle），也可用于其他“必须本系统签名”的流程（激活码、下载票据等）。
- 关联：[[ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery]]（签名算法本身被攻破的另一类）。
- 边界：若签名生成限制“只能签你被授权执行的命令”，或校验签发者权限，则失效。

## 检测与防御

- 防御：签名生成必须做授权（谁能签什么命令）；校验同时验证签发者身份与权限；不要把签名生成能力暴露给被授权对象自己。
- 检测：同一账号既生成签名又提交签名执行；签名者与请求者 id 相同且命令非只读。
