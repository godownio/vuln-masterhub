---
id: crypto-prng-php-srand-rand-seed-max-joint-bruteforce
title: PHP srand+rand(0,$max) 种子与上界双未知小空间枚举：用已知 md5(固定盐.随机值) 校验值筛出 (seed,max)，复算后续随机数派生口令解 OpenSSL Salted 密文
type: scenario
domain: crypto
path: crypto/prng
technique: php-srand-rand-seed-max-joint-bruteforce
tags:
- crypto
- prng
- php
- srand
- rand
- seed-bruteforce
- md5
- openssl
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1496
  verified_at: '2026-12-22T00:56:32+08:00'
  notes: 已对照原文核对：srand($seed); rand(0,$max) 调用序列（code1/code2/cook/rkey）、max×seed 双层 0..1999 枚举、以 md5($sec_key.strval($cook)) 等于已知 cookie 值筛选、派生 md5(md5($rkey).strval($code1+$code2)) 候选口令、Base64 空格替换后逐候选解 OpenSSL Salted 密文，均与原文 0x03 段脚本一致；PHP 7.1+ rand 为 MT19937 别名及平台差异为补充事实且准确。dedup 仅命中自身草稿，与时间戳前缀种子卡、rand 输出空间枚举卡、上传文件名小种子卡等不同链。无受影响版本/CVE。
url: /docs/crypto/prng/crypto-prng-php-srand-rand-seed-max-joint-bruteforce/
draft: false
kb_aliases:
- PHP srand rand 种子爆破
- seed 与 max 联合枚举
- rand(0,max) 序列预测
- md5 校验值筛选种子
- 伪随机序列派生解密口令
- srand 小空间枚举
---

## 一句话结论

当服务端用 `srand($seed); rand(0,$max)` 生成一串随机值（如 code1/code2，以及被拼固定盐后 md5 存进 cookie 的第三个随机值），而 `$seed`、`$max` 都在小范围（原文取 0–1999）时：拿观察到的随机值和已知的 `md5(sec_key.strval($cook))` 校验值，双层枚举 max×seed 复现同版本 PHP 的 rand 序列，筛出唯一 (seed,max)，再按同一序列算 `md5(md5($rkey).strval($code1+$code2))` 等候选口令，逐个尝试解密 `U2FsdGVkX1…` 开头的 OpenSSL `Salted__` 密文。

## 原理

- **小空间弱播种**：`srand($seed)` 把全局种子设为小整数，之后每次 `rand(0,$max)` 的输出只由 seed、max 与调用序号决定；种子空间（<2000）与上界都小，2000×2000 组合即可穷举。
- **已知 md5 校验值当筛选 oracle**：服务端第三个随机值 `$cook` 拼固定盐后 md5 存入 cookie（`$the_ck = md5($sec_key.strval($cook))`）；登录成功后这个 md5 已知，枚举时执行 `srand($seed); code1=rand(0,$max); code2=rand(0,$max); cook=rand(0,$max); rkey=rand(0,$max);` 检查 `md5($sec_key.strval($cook))` 是否等于已知值，即可筛出正确的 (seed,max) 并同时得到 code1/code2/rkey。
- **派生口令**：`$verify = $code1 + $code2; $keyyy = md5(md5($rkey) . strval($verify))`；每个命中组合给出一个候选口令，用于解主密文。
- **主密文是 OpenSSL salted**：`U2FsdGVkX1…` 的 Base64 解码后以 `Salted__` 开头（8 字节魔数 + 8 字节 salt + 密文），口令经 EVP_BytesToKey 派生 key/iv；对每个候选口令尝试解密直到出现明文。
- **版本/平台一致性**：PHP 7.1+ 的 `rand`/`srand` 是 `mt_rand`/`mt_srand` 的别名（MT19937），旧版本 `rand` 为 libc rand（且平台相关）；必须在与目标相同版本/平台的 PHP 上复算，否则序列不同。
- **密文里的空格**：原文密文 Base64 中混入一个空格（原文箭头标出），解码前把空格替换为 `+` 或 `/` 逐个尝试（或删掉）才能正确解码。
- **为什么能成立**：攻击者拿到源码（调试开关可看源码、或经 `php://filter` 源码泄露）与一次成功响应的 cookie，未知量恰好落在可枚举范围。

## 触发条件

- 能读到源码或推断出 `srand($seed); rand(0,$max)` 的生成逻辑、调用顺序和固定盐。
- 已知（或可枚举取得）连续 rand 输出（code1/code2），以及由后续 rand 值经 md5 得到的已知校验值（cookie 的 login 等）。
- seed 与 max 的取值范围小（原文均 <2000）；可离线复算。
- 主密文为 OpenSSL Salted（`U2FsdGVkX1…`）Base64，需用候选口令解密。

## 利用步骤

1. 读源码确认随机数生成顺序与固定盐（若能从 config 直接读到 `$max`，如原文 `$max = 1777`，可缩为单层 seed 枚举）。
2. 取得已知校验值（cookie login = `md5($sec_key . $cook)`）与观察到的 code1、code2。
3. 双层枚举 `$max=0..1999 × $seed=0..1999`：每个组合 `srand($seed)` 后按服务端顺序取 4 个 `rand(0,$max)`，以 `md5($sec_key.strval($cook)) === 已知值` 筛选。
4. 对命中的组合计算 `$keyyy = md5(md5($rkey) . strval($code1+$code2))`，收集候选口令集合（原文得到数千个 32 位 hex）。
5. 修正密文 Base64：把空格替换为 `+` 或 `/`。
6. 用每个候选口令尝试解 OpenSSL Salted 密文（`openssl enc -d -aes-256-cbc -salt -pass pass:<候选>`，算法/引擎按题目提示），命中明文（如 flag 格式）即成功。

## PoC

原文枚举脚本（整理；`$sec_key` 为源码固定盐，右端为已知 cookie 校验值）：

```php
<?php
$sec_key = "this_is_cookie";          // 源码中的固定盐（读 config.php 可得）

for($max=0;$max<2000;$max++){
    for($seed=0;$seed<2000;$seed++){
        srand($seed);
        $code1 = rand(0,$max);
        $code2 = rand(0,$max);
        $cook  = rand(0,$max);
        $rkey  = rand(0,$max);

        $the_ck = md5($sec_key.strval($cook));
        if($the_ck === "5c123ab7af348c1a69c0dd3e8e948cef"){   // 已知 cookie login 值
            $verify = $code1 + $code2;
            $keyyy = md5(md5($rkey) . strval($verify));
            $out[] = $keyyy;
        }
    }
}
var_dump($out);
```

```text
# 密文示例（Base64，开头 U2FsdGVkX1 即 OpenSSL "Salted__"）；原文在 "MjsNdI" 与 "G23l7" 之间混入了空格，
# 需把空格替换成 + 或 / 后再解码，再对每个候选 key 当口令逐个尝试解密
U2FsdGVkX19tVP7nvEyDWQ7YFDa/DpAycAh5IZyMjsNdI G23l7xvNvl48GNFFkZJ68vlQQy4jy3l6DJ7IM7xrXtmqFw/rOqSFsVGJaXjwsoA0RgWg5pe2kVMK3GnoVw
```

说明：以上为原文脚本与密文节选整理（原脚本输出约 2660+ 个候选）；原文逐个尝试后得到正确口令并解出密文，未给出完整解题脚本。

## 变体与关联

- 关联：[[crypto-prng-php-mt-rand-small-seed-upload-filename-bruteforce]]（PHP 小种子枚举另一场景：猜上传文件名）、[[crypto-prng-php-mt-srand-time-prefix-seed-prediction]]（时间戳前缀播种直接推算）、[[crypto-prng-glibc-rand-small-seed-bruteforce]]（C glibc rand 小种子爆破）、[[ctf-web-php-mt-rand-coupon-seed-recovery-php-mt-seed]]（mt_rand 种子反推工具）。
- 关联：[[ctf-crypto-nibble-charmap-hex-md5-sequence-openssl-salted]]（`U2FsdGVkX1` OpenSSL Salted 识别与解密，含 EVP_BytesToKey）、[[ctf-web-php-weak-compare-php-filter-data-wrapper]]（同类 PHP 题里的 md5 弱比较 + php://filter 读源码入口）。
- 变体：能从源码直接读 `$max` 时只枚举 seed；已知更多输出可直接排除；PHP 版本/平台不同要换同版 PHP 复算（PHP 7.1+ rand 改 MT）；若密文不是 Salted__ 需先识别算法。
- 边界：`mt_srand` + 32 位大种子不能用小空间枚举；种子时间相关时可直接按时间推算（见时间戳前缀卡）；输出被截断/只知其一需改枚举策略。

## 检测与防御

- 检测（CTF/审计）：源码出现 `srand(变量); rand(0,变量)` 小范围、随机值拼 md5 做校验或派生口令等弱随机用法；调试开关（如 `?dev=debug`）泄露源码；密码/密钥由可预测随机数派生。
- 防御（开发）：不要用 srand/rand 生成口令、令牌、密钥；改用 `random_bytes`/`random_int`（CSPRNG）；固定盐与校验值不应可被外部观察后用于反推；线上关闭调试接口，防 `php://filter` 等源码读取。
- 防御（运维）：`expose_php`、display_errors 收敛；代码/配置泄露监测（日志、WAF 规则检测 `php://filter` 类请求）。
