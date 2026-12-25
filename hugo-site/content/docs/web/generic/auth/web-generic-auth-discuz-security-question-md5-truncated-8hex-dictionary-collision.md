---
id: web-generic-auth-discuz-security-question-md5-truncated-8hex-dictionary-collision
title: Discuz 安全提问答案哈希只取 substr(md5($answer.md5($qid)),16,8) 的 8 位十六进制：大字典离线碰撞出任意等价答案，绕过提示问题登录后台
type: scenario
domain: web
path: web/generic/auth
technique: discuz-security-question-md5-suffix-8hex-collision
tags:
- web
- auth
- discuz
- security-question
- md5
- truncated-hash
- collision
- dictionary
- brute-force
- account-takeover
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1474
  verified_at: '2026-12-21T15:03:05+08:00'
  notes: 已对照原文与图25核对：Discuz 安全提问答案存 8 位 hex，算法 substr(md5($pass.md5($id)),16,8)（原文 2afd4591 为例）；脚本对字典词与问题编号 1-7 逐项比较，3GB 字典在朋友服务器碰撞成功，图25 输出 密码破解成功/提示问题答案为 ufedys/问题为母亲的名字，与卡一致；1-7 问题名称列表与原文 theask() 一致；原文以 Discuz 开源产品为例；未给受影响版本区间，affected_versions 未设；dedup 仅自匹配，相关候选非同链。未验证点：碰撞脚本未复跑。
url: /docs/web/generic/auth/web-generic-auth-discuz-security-question-md5-truncated-8hex-dictionary-collision/
draft: false
kb_aliases:
- Discuz 提示问题碰撞
- 密保答案 哈希碰撞
- substr(md5,16,8) 碰撞
- 8 位哈希 碰撞
- Discuz 安全问题绕过
- 提示问题答案 穷举
---

## 一句话结论

Discuz 系列把安全提问答案存成 8 个十六进制字符：`substr(md5($answer . md5($questionId)), 16, 8)`（只有 32 bit）。拿到该 8 位哈希后，用大字典对问题编号 1–7 逐个离线穷举，只要找到任意 `$buf` 使 `substr(md5(trim($buf).md5($i)), 16, 8)` 等于目标哈希，就能用这个"碰撞明文"作为答案通过安全提问验证进入后台——不需要知道管理员真实答案。

## 原理

- Discuz 会员表里安全提问答案字段只存 8 位 hex 串（原文例 `2afd4591`）；算法为 `2afd4591 = substr(md5($pass . md5($id)), 16, 8)`，`$id` 为问题序号 1–7（原文脚本的 `theask()` 列出：1 母亲的名字、2 爷爷的名字、3 父亲出生的城市、4 一位老师的名字、5 个人计算机型号、6 最喜欢的餐馆、7 驾驶执照后四位）。
- 输出空间只有 16^8 = 2^32，且 md5 无随机盐，可离线路由字典全量预计算：字典每个词对 7 个问题编号各算一次 8 位串并与目标比较。字典足够大时（原文最终用 3GB 级字典，在朋友服务器上跑），大概率撞出"同哈希不同明文"的等价答案——原文结果：问题 1（母亲的名字）→ `ufedys`（图 25）。
- 验证页只比较这个截断哈希，所以 `ufedys` 与真实答案等效；原文用嗅探/其它途径拿到的管理员密码 + 该碰撞答案登录后台。
- 该设计的弱点是把"知道答案"降级为"找到碰撞"：32 bit 的截断 MD5 在离线大字典下可达；真实答案再复杂也挡不住等价明文。

## 触发条件

- 目标为 Discuz 系列论坛/整站（原文以 Discuz! X2 及早期 bbs 数据库为例），登录流程要求回答安全提问。
- 已能读到某用户的安全提问哈希（拖库、备份、注入等），并已掌握（或另有途径拿到）其登录口令。
- 能离线跑字典穷举；问题编号 1–7。

## 利用步骤

1. 取得目标账号的安全提问答案哈希（8 位 hex）与其登录口令（原文口令来自前一步嗅探/后台）。
2. 准备大字典（原文用字典生成器造 3GB 字典），写脚本对每个词与 `$i=1..7` 计算 `substr(md5(trim($buf).md5($i)),16,8)` 与目标比对。
3. 命中后记录命中的答案文本与问题编号（原文：`ufedys` / 母亲的名字）。
4. 登录界面选对应问题，提交命中的 `$buf` 作为答案；连同口令登录后台。
5. 进后台后继续（原文：上传带 PHP 一句话的图片 → 利用 IIS 7.5 FastCGI 解析漏洞连菜刀拿目标 shell）。

## PoC

```php
<?php
/* 字典碰撞：php crack.php <8位hash>   (pass.dic 每行一个词，原文用 3GB 大字典) */
$target = $argv[1];
$fd = fopen('pass.dic', 'r');
while (($buf = fgets($fd)) !== false) {
    for ($i = 1; $i <= 7; $i++) {
        if (substr(md5(trim($buf) . md5($i)), 16, 8) === $target) {
            echo "密码破解成功。提示问题答案为：" . trim($buf) . " 提示的问题编号：" . $i . "\n";
            exit(0);
        }
    }
}
echo "没有正确的密码\n";
```

原文实际输出（图 25）：

```text
密码破解成功。
提示问题答案为: ufedys
提示的问题为:母亲的名字
```

## 变体与关联

- 变体：`==` 弱比较会有类型混淆；原文用 `strcmp` 严格比较。加速可用自写 C 程序 / hashcat 自定义模式 / 预计算 7×字典。
- 关联：[[web-generic-auth-weak-security-question-reset]]（答案低熵可猜）、[[web-generic-auth-security-question-osint-public-biography-reset]]（答案可从公开资料获取）——本卡是不依赖答案语义、靠哈希截断碰撞的第三条路径。
- 关联：[[web-generic-auth-password-reset-hash-low12-bruteforce]]（同类"截断哈希可爆破"思路）。
- 边界：Discuz 后续版本更改提问哈希算法/加盐后失效；MD5 截断 8 位碰撞依赖大字典，字典不够可能不中；拿到答案仍需账号口令。

## 检测与防御

- 修复：安全提问答案改用带盐慢哈希（bcrypt/argon2）或 HMAC 完整输出，不要截断到 32 bit；更彻底是取消知识型问题，改用邮箱/短信/OTP 重置。
- 检测：登录接口对同一账号反复提交不同安全提问答案、大量失败尝试；异常登录来源。
- 加固：强口令 + 2FA；数据库最小权限防哈希泄露；泄露后强制重置安全提问答案。
