---
id: ctf-web-php-mt-rand-coupon-seed-recovery-php-mt-seed
title: PHP mt_rand 券码可预测：15 位优惠码按正负 substr 映射成 php_mt_seed 输入反推 seed，改 len=24 重算过校验
type: scenario
domain: ctf
path: ctf/web
technique: php-mt-rand-coupon-seed-recovery-php-mt-seed
tags:
- ctf
- web
- php
- prng
- mt-rand
- php-mt-seed
- seed-recovery
- coupon
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:33:21+08:00'
  notes: 已对照原文源码与截图核对券码正负 substr 映射、seed=0x016bbc5d 与 php_mt_seed 输入格式一致；无题名/比赛名/来源 URL；dedup 仅命中自身；未实机复现
url: /docs/ctf/web/ctf-web-php-mt-rand-coupon-seed-recovery-php-mt-seed/
draft: false
kb_aliases:
- PHP mt_rand 优惠码预测
- php_mt_seed 反推种子
- 券码长度校验绕过
- mt_srand 种子恢复
- 15 位券码算 24 位
---

## 一句话结论

活动页用 `$_SESSION['seed']=rand(0,999999999); mt_srand($_SESSION['seed']);` 后以 `mt_rand(0,61)` 从 62 字符表逐字符生成 15 位优惠码（`setcookie('Auth', $auth)`）：前 8 位 `substr(str, mt_rand(0,61), 1)`、后 7 位 `substr(str, mt_rand(0,61)*-1, 1)`。把拿到的 15 位券码按字符表映射回 15 组 `(取值, 取值, 0, 61)` 参数喂给 `php_mt_seed` 即可反推出 `mt_srand` 种子（示例 `seed = 0x016bbc5d = 23837789`，PHP 7.1.0+）；再在本地把生成函数的 `len` 改成 24 重算 24 位券码，通过「请输入 24 位长优惠码」的购买校验。

## 原理

- **MT19937 确定性**：PHP 的 `mt_rand()` 是 MT19937，同一 `mt_srand(seed)` 下输出序列固定；只要观察到足够的 `mt_rand(0,61)` 输出就能反推种子。
- **券码字符 → 输出值**：字符表 `abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ` 长 62；前半段 `substr($s, mt_rand(0,61), 1)` 的字符下标就是该次 `mt_rand(0,61)` 的返回；后半段 `substr($s, mt_rand(0,61)*-1, 1)` 用负数起点从串尾取（PHP 负 start 表示从末尾数），按反向表（`str1[::-1]`）搜索得到等价的 0..61 取值。
- **php_mt_seed 输入**：每个字符对应一行/一组 `first last first last 0 61`（这里 first=last=推得的取值，范围 0..61），如 `54 54 0 61 56 56 0 61 9 9 0 61 ...`；`php_mt_seed` 暴力解出 seed，输出 `seed = 0x016bbc5d = 23837789 (PHP 7.1.0+)`。
- **长度校验与生成长度不一致**：发给用户的券码是 15 位（`len=15`），购买处却要求 24 位；控制 seed 后把 `len` 改 24 重新生成同一序列前缀的 24 位券码 → 校验通过。
- **版本相关**：PHP 7.1+ 的 `rand()` 是 `mt_rand()` 别名、`mt_rand()` 使用固定 32 位谱；php_mt_seed 会标出匹配的 PHP 版本（7.1.0+），本地复算需用同版本行为。

## 触发条件

- 优惠码/邀请码/验证码由 `mt_srand(seed)` + `mt_rand` 生成，并在响应（Cookie、页面）中泄露足够多个连续输出（如 15 个 0..61 的字符索引）。
- seed 空间小（32 位以内可被 php_mt_seed 秒破），或 seed 来自时间/可猜值。
- 校验端只比字符串字面/长度（且期望长度与发给用户的长度不一致，如 15 vs 24），没有一次性作废或绑定用户的其他校验。
- 能多次触发同一 seed 的整串输出（一次生成整串券码）。

## 利用步骤

1. 注册/领券，从响应 Cookie `Auth`（或页面）拿 15 位券码（示例 `SUjJQvy1e2NyihU`）。
2. 用字符表把 15 个字符逐个映射成 `mt_rand(0,61)` 取值：前 8 个顺序查下标；后 7 个在 `str1[::-1]` 里查后换算 `len(str1)-j`。
3. 把 15 组 `lo lo 0 61` 拼成参数跑 `php_mt_seed`，得到 `seed = 0x016bbc5d = 23837789 (PHP 7.1.0+)`。
4. 本地 `mt_srand(seed)`、同样字符表、把 `len` 改 24 重算 24 位券码。
5. 提交 24 位券码通过购买校验，进入下一环节。

## PoC

```python
# 1) 15 位券码 -> php_mt_seed 输入
str1='abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'
str2='SUjJQvy1e2NyihU'          # 从 Auth cookie 读到的 15 位券码
str3=str1[::-1]; length=len(str2); res=''
for i in range(length):
    if i <= length/2:
        for j in range(len(str1)):
            if str2[i]==str1[j]:
                res += str(j)+' '+str(j)+' 0 '+str(len(str1)-1)+' '; break
    else:
        for j in range(len(str3)):
            if str2[i]==str1[j]:
                res += str(len(str1)-j)+' '+str(len(str1)-j)+' 0 '+str(len(str1)-1)+' '; break
print(res)
```

```bash
# 2) 反推种子（输出: seed = 0x016bbc5d = 23837789 (PHP 7.1.0+)）
php_mt_seed-4.0/php_mt_seed 54 54 0 61 56 56 0 61 9 9 0 61 ...   # 粘上一步输出
```

```php
<?php  // 3) 同一 seed 下改 len=24 重算 24 位券码
mt_srand(23837789);
$s='abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'; $a='';
for($i=0;$i<24;$i++){
  if($i<=12) $a.=substr($s, mt_rand(0,61), 1);
  else       $a.=substr($s, mt_rand(0,61)*-1, 1);
}
echo $a;
```

## 变体与关联

- 关联：[[web-generic-auth-emlog-authkey-mt-seed-cookie-forgery]]（同 php_mt_seed 反推 mt_rand 种子，但泄露面是 cookie 名、目标是伪造 AUTH_KEY 签名）、[[crypto-prng-dzzoffice-authkey-mt-seed-recovery-file-write-rce]]、[[crypto-prng-php-mt-srand-time-prefix-seed-prediction]]（时间前缀 seed 直接推算，不用反推）。
- 变体：取 `mt_rand(0,61)` 之外的范围（`mt_rand(0,9)` 数字券码）用同样方法映射；`rand()` 在 PHP 7.1+ 等同 `mt_rand()`；泄露得更少时用 `php_mt_seed` 的 time seed 选项或先枚举字节；也可用 `openwall/php_mt_seed` 的 PHP 版本参数。
- 边界：若券码来自 `random_int`/`random_bytes`/`uniqid` 等不可预测源则失效；`mt_srand()` 用高熵种子（如 `random_int`）破不动；校验端若重新用新 seed 发券则旧输出无意义。

## 检测与防御

- 防御：不要用 `mt_rand()` 生成安全令牌/优惠码（用 `random_bytes()`/`random_int()` + 服务器端存储）；发给用户的券码长度与校验长度保持一致；券码一次性、绑定用户与会话、短 TTL；对领券与兑换做频控。
- 检测：短时间内大量兑换尝试（不同长度/前缀）；请求 Cookie/参数中出现疑似枚举的券码；审计代码中 `mt_srand`/`mt_rand` 用于 token 生成的位置。
