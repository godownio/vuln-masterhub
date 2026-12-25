---
id: crypto-prng-rand-output-space-enum-derived-secret-known-plaintext
title: PRNG 输出空间枚举恢复派生密钥：PHP rand() 返回值只有 RAND_MAX+1 种，md5 前缀截断的 site_key 可离线枚举并用密文的已知明文特征校验
type: scenario
domain: crypto
path: crypto/prng
technique: prng-output-space-enumeration-derived-secret-known-plaintext-oracle
tags:
- prng
- php
- rand
- weak-secret
- key-recovery
- known-plaintext
- brute-force
- web
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1190
  verified_at: '2026-12-13T21:46:35+08:00'
  notes: 已对照原文全文与19张图片核对：rand输出空间枚举、md5截断派生与tmp/photos已知明文校验均与原文及图片一致；Windows/Linux的getrandmax取值核对无误
url: /docs/crypto/prng/crypto-prng-rand-output-space-enum-derived-secret-known-plaintext/
draft: false
kb_aliases:
- PHP rand 输出空间枚举
- site_key 弱密钥爆破
- OSSN Site_Key
- ossn_generate_site_secret
- RAND_MAX 枚举
- md5 截断派生密钥
- 已知明文校验恢复密钥
---

## 一句话结论

当站点密钥按 `substr(md5(固定前缀 . rand()), 3, 8)` 这类方式派生时，真正的不确定量只是 `rand()` 的返回值；PHP `rand()` 不带 min/max 时范围为 `0..RAND_MAX`（Linux/glibc 为 2^31-1，Windows 为 2^15-1），所以派生密钥的可能值至多 `RAND_MAX+1` 个（与截断出的 32 位名义空间取小）。攻击者不需要恢复 PRNG 种子或内部状态：直接枚举 `rand()` 的每一个可能返回值、按同样公式算出全部候选密钥，再用一条被该密钥加密的数据配合已知明文特征（例如解密后的临时文件路径必然含 `tmp/photos`）逐个试解，命中即还原出密钥，随后即可用站点自身的加密函数构造任意密文。

## 原理

- **派生式**：以 OSSN 的 `ossn_generate_site_secret()` 为例：`substr(md5('ossn' . rand()), 3, 8)`——`rand()` 无参调用返回 `0..getrandmax()` 的整数，拼接固定串 `"ossn"` 后取 md5 值下标 3 起的 8 个十六进制字符。截断给出 32 位名义空间，但真正的输入源只有 `rand()` 的输出，其值域在 Linux/glibc 上是 `2147483648` 个值（2^31），Windows 上仅 `32768` 个值（2^15）。
- **为什么枚举输出而不是种子**：`rand()` 在页面请求间可能被 PHP 自动播种，种子不可知；但无论种子是什么，输出必然落在 `0..RAND_MAX`。因此把“求种子”问题降维成“枚举输出值”问题：对 `r = 0..RAND_MAX` 计算候选密钥 `k(r) = substr(md5(prefix . r), 3, 8)`，其中必有一个等于真实密钥。密钥空间不是 2^32 而是 `min(16^8, RAND_MAX+1)`。
- **为什么截断不增加强度**：md5 的输出看起来随机，但它只有一个来自有限集合的输入 `r`；哈希与截断只是对候选做确定性重映射，不创造熵。`RAND_MAX` 越小（Windows 尤其）穷举越容易，2^15 次 md5 在任何机器上都是瞬时完成，Linux 的 2^31 次也仅需离线并行计算。
- **已知明文校验（密钥 oracle）**：以 OSSN 的 `ossn_string_decrypt($string)` 为例，它取数据库中的 `site_key`、经 `ossn_string_encrypt_key_cycled` 循环扩展后做 `openssl_decrypt(..., 'bf-ecb', $key, OPENSSL_RAW_DATA | OPENSSL_NO_PADDING)`。攻击者先获取任意一条用真实密钥加密的数据（例如未登录可见的评论图片预览链接里的 `image` 参数，其内层是双重 base64 包裹的 Blowfish 密文），并对明文有一个稳定预期：自己刚上传、尚未发布的图片临时文件必然存放在 `ossn_data/tmp/photos/` 下，解密结果应含 `tmp/photos`。于是对每个候选 `k(r)` 解密密文并检查该子串，命中者即真实密钥；由于密钥错误时 Blowfish 解出的是近似随机字节，误报概率极低，必要时再用第二条密文复核。
- **为什么成立**：安全性完全建立在“site_key 不可猜”之上——加密参数只负责把路径藏起来，不提供认证；一旦密钥可枚举，攻击者就等于拥有站点的加密/解密 oracle，可以任意构造被服务端正确解密的参数。
- **成本**：每个候选一次 md5 + 一次短密文 Blowfish 解密；Linux 目标上限约 21 亿次，可离线多进程/多机完成，Windows 目标仅 3 万多次。原文配套的 Key Recovery 与加解密工具即按此流程实现。

## 触发条件

- 目标使用 PHP `rand()`（或同类输出空间很小的 PRNG）派生安全敏感值，且未使用 `random_int()`/`random_bytes()`/CSPRNG。
- 派生公式与截断位置已知（开源应用直接读源码；闭源可逆向）。
- 攻击者能取得至少一条用该密钥加密的数据（页面公开的加密参数、cookie、下载链接等），并知道其明文的一个稳定特征（固定路径、固定字段、已知前缀等），或具备在线 oracle 可验证候选。
- 能本地复现解密算法（算法、模式、padding、编码层均可从源码或文档获得）。
- 枚举预算允许 `RAND_MAX+1` 次哈希与解密（Windows 2^15、Linux 2^31 量级），或能缩小 `RAND_MAX`/候选范围。

## 利用步骤

1. 阅读源码定位密钥生成函数，确认 PRNG 调用形式（是否传 min/max）、固定前缀、哈希与截断（起止下标、长度）、目标平台的 `getrandmax()`（Linux 2^31-1 / Windows 32767）。
2. 找一条密文样本：如 OSSN 评论图片未发布时的预览链接 `/comment/staticimage?image=<双重 base64 密文>`，并确认无需登录即可访问。
3. 确定已知明文特征：解密后的路径必然含 `tmp/photos`（临时上传目录）；也可用文件名时间戳格式、固定前缀等更严格特征降低误报。
4. 实现与站点一致的解密函数（双重 base64、`bf-ecb`、循环扩展密钥、`RAW_DATA|NO_PADDING`）。
5. 枚举 `r = 0..getrandmax()`：`k = substr(md5(prefix . r), 3, 8)`；用 `k` 解密密文，检查明文是否含特征串。命中即记录 `site_key = k`（可再用第二条密文确认）。
6. 用还原的 `site_key` 调用站点自身的加密函数加密任意目标路径，做两层 base64 后构造参数，访问接口读取文件（后续利用见关联的应用卡）。

## PoC

```php
<?php
// 已知：生成式 site_key = substr(md5('ossn' . rand()), 3, 8)
// 已知：wire 上的 image 参数 = base64( base64( bf_ecb_encrypt(path, cycled_key) ) )
function cycle_key($k) {            // 等价 ossn_string_encrypt_key_cycled：把短 key 循环扩展
    $out = '';
    while (strlen($out) < 16) { $out .= $k; }
    return $out;
}

$wire = $argv[1];                   // 观察到的 image 参数
$ct   = base64_decode(base64_decode($wire));
for ($r = 0; $r <= getrandmax(); $r++) {
    $k = substr(md5('ossn' . $r), 3, 8);
    $pt = openssl_decrypt($ct, 'bf-ecb', cycle_key($k),
                          OPENSSL_RAW_DATA | OPENSSL_NO_PADDING);
    if ($pt !== false && strpos($pt, 'tmp/photos') !== false) {
        echo "site_key = $k\n";
        break;
    }
}
```

```text
# Windows 目标：getrandmax()=32767，候选仅 32768 个；
# Linux 目标：getrandmax()=2147483647，候选约 21 亿个，建议 C 实现 + 多进程/多机。
# 原文调试输出示例：site_key=c1a725ed，循环扩展后解出 /var/www/ossn_data/tmp/photos/<ts>-<rand>.jpg
```

## 变体与关联

- 关联（枚举对象不同）：[[crypto-prng-glibc-rand-small-seed-bruteforce]] 枚举的是**小种子**（1 字节 `srand`），并用首个输出匹配；本卡枚举的是 `rand()` 的**返回值本身**，适用于种子不可知、输出空间有限的派生密钥场景。
- 变体：若 PRNG 以 `time()`/`getpid()` 播种且攻击者知道大致时间窗/PID 范围，则改用种子枚举（见 [[crypto-prng-srand-time-seed-2fa-code-prediction]]、[[crypto-prng-php-mt-srand-time-prefix-seed-prediction]]）；输出空间和种子空间哪个小就枚举哪个。
- 变体：若截断长度短于 `RAND_MAX` 输出位宽（如只取 4 个 hex），名义密钥空间`16^4`小于输出空间，此时按截断空间枚举更省；本卡为 8 hex（2^32）大于 Linux 的 2^31，故以 `RAND_MAX` 为界。
- 关联（消费方实例）：[[web-php-ossn-staticimage-site-key-encrypted-path-file-read]]（用本卡恢复的 site_key 构造密文路径，经未认证 staticimage 接口任意文件读取）。
- 边界：目标升级为 CSPRNG 派生、密钥带随机盐且盐不可得、无法获得任何密文样本、或明文无稳定可校验特征时，本手法不成立或需改为在线 oracle 逐候选取证。

## 检测与防御

- 防御：安全敏感值一律用 `random_int()`/`random_bytes()`/`openssl_random_pseudo_bytes()` 生成，至少 128 位熵；不要用 `rand()`/`mt_rand()` 派生密钥、令牌或盐；派生时加入不可预测的高熵盐，避免“固定前缀 + 哈希截断”式的可枚举映射。
- 检测：站点侧监控对同一加密参数接口的大规模、高频、参数不变的请求（在线枚举特征）；发现 `site_key` 疑似泄露后立即轮换并失效旧密文。
- 加固：不把依赖密钥保密的参数暴露给未认证用户（加密参数不提供认证，密钥泄露即全面失守）；对敏感接口叠加鉴权与速率限制；开源程序修复（如 OSSN 5.3 起）后及时升级。
