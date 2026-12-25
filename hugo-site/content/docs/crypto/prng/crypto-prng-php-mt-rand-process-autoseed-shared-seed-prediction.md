---
id: crypto-prng-php-mt-rand-process-autoseed-shared-seed-prediction
title: PHP mt_rand 进程级自动播种共享种子：同 worker 多请求共用 32 位种子，任一页面泄露一次输出经 php_mt_seed 反推后预测验证码/密码重置等随机值
type: scenario
domain: crypto
path: crypto/prng
technique: mt-rand-process-autoseed-single-output-seed-recovery
tags:
- prng
- mt19937
- php
- mt-rand
- php-mt-seed
- seed-recovery
- seed-bruteforce
- autoseed
- shared-seed
- process
- token-prediction
- weak-randomness
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:39:38+08:00'
  notes: 已对照原文全文核对：mt_rand.c 自动播种源码（mt_rand_is_seeded 仅首次播种）、Apache/nginx 进程复用实测、getmypid 跨页面共享序列、php_mt_seed 对单输出 1513334371 爆出 3 个候选种子并以 735487048 重放前 20 位及第 21 位 1515656265 均与原文一致；验证码逆推/找回密码场景为原文理想攻击场景描述，已如实标注；原文未给受影响版本，未设 affected_versions；cve 为空；dedup 4 条 related 均为不同种子来源/显式播种的独立链，非重复；另已修正一处正文 wikilink 目标 id 笔误
url: /docs/crypto/prng/crypto-prng-php-mt-rand-process-autoseed-shared-seed-prediction/
draft: false
kb_aliases:
- PHP mt_rand 进程级自动播种
- mt_rand 跨请求共享种子
- php_mt_seed 单次输出反推种子
- mt_rand 种子爆破序列预测
- PHP 验证码随机数预测
- mt_rand 自动播种只在首次调用
---

## 一句话结论

PHP 的 `mt_rand()` 基于 MT19937，自 PHP 4.2.0 起在**进程内首次调用**时自动播种一次（`BG(mt_rand_is_seeded)` 标志），此后同一 worker 进程服务的所有请求共享同一个 32 位种子；只要任一页面泄露了一次 `mt_rand()` 输出（直接回显，或验证码字符、随机文件名等可逆推出的值），即可用 `php_mt_seed` 枚举 2^32 种子空间得到少量候选种子，本地 `mt_srand(seed)` 重放确认后预测同进程内其它页面的 `mt_rand()` 结果（验证码、找回密码校验值、authkey 等）。

## 原理

- **mt_rand 是确定性 PRNG**：`mt_rand()` 基于 MT19937（Mersenne Twister）。同一种子下第 i 次调用的输出完全确定：知道了种子就能算出任意调用次数的输出，知道了足够多输出也能反推内部状态（本卡走前者——由一次输出反推 32 位种子）。
- **自动播种只在进程内首次调用发生**：PHP 源码 `ext/standard/mt_rand.c` 显示，每次 `mt_rand()` 先检查 `mt_rand_is_seeded` 标志，只有未播种时才调用 `php_mt_srand(GENERATE_SEED())` 用系统熵播种；此后该进程内所有调用都从同一 MT19937 状态继续推进，不再重新播种。

  ```c
  PHPAPI void php_mt_srand(uint32_t seed) {
      php_mt_initialize(seed, BG(state));
      php_mt_reload();
      /* Seed only once */
      BG(mt_rand_is_seeded) = 1;
  }
  PHPAPI uint32_t php_mt_rand(void) {
      register uint32_t s1;
      if (UNEXPECTED(!BG(mt_rand_is_seeded))) {
          php_mt_srand(GENERATE_SEED());
      }
      if (BG(left) == 0) {
          php_mt_reload();
      }
      --BG(left);
      s1 = *BG(next)++;
      s1 ^= (s1 >> 11);
      s1 ^= (s1 <<  7) & 0x9d2c5680U;
      s1 ^= (s1 << 15) & 0xefc60000U;
      return ( s1 ^ (s1 >> 18) );
  }
  ```

- **worker 进程跨请求复用 → 种子跨请求共享**：除每个请求启动新进程的 CGI 模式外，Apache（mod_php/prefork）与 nginx + PHP-FPM 等 SAPI 都是常驻 worker：一个进程处理完一个请求后 standby 等待下一个，处理多个请求后才被回收。原文在 Windows 环境实测（Apache 一个进程约处理 1000 个请求、nginx 约 500 个请求才换 pid——具体数值随环境/配置而变），说明多请求共用同一进程；而进程内的首次自动播种一旦发生，后续请求不再重新播种，所以同 worker 先后服务的不同页面共享同一条 `mt_rand()` 序列。
  - 原文用 `getmypid()` 验证：先轮询 `pid.php` 等 pid 变化（新 worker 启动），再在该进程内交替访问几个不同脚本（一个按 `?rand=1` 输出 `mt_rand()`，另一个固定输出 `mt_rand()`），拿到的 20 个 `mt_rand()` 输出是连续的（`1513334371 2014450250 1319669412 ...`），与种子 `735487048` 本地重放的序列完全一致——证明不同页面/脚本在同一进程内共用同一初始种子，与访问哪个页面无关。
- **单个 32 位输出即可反推种子**：`php_mt_seed` 穷举全部 2^32 个种子，对每个种子生成输出与目标值比对；原文环境速度约 2800 万种子/秒，全空间几分钟跑完。原文用单个原始 `mt_rand()` 输出 `1513334371` 爆出 3 个候选种子（`735487048`、`1337331453`、`3283082581`），再逐个 `mt_srand(seed)` 本地重放、与后续输出比对即可锁定真实种子。拿到种子后能算出任意调用次数的 `mt_rand()` 值：原文用 `735487048` 重放 21 次，第 21 位 `1515656265` 与随后新页面实际输出一致（期间没访问站点、仍由同一进程处理）。
- **有界输出同样可反推**：`php_mt_seed` 也支持 `mt_rand(1,100)` 这类限定了 MIN/MAX 的输出，把「取值落在一个区间内」写进约束（每个输出 4 个数：`取值 取值 范围下界 范围上界`，如字符集下标 `i i 0 61`；需要跳过前面已消耗但未知的输出时补 `0 0 0 0`），用于验证码字符这类只暴露「区间内取值、字符集下标可逆推」的场景。
- **为什么是安全问题**：`mt_rand()` 官方手册英文版明确警告它不是密码学安全的随机源、不应用于加密用途（中文版缺这条警告）；但大量代码仍用它生成验证码、随机文件名、找回密码校验值、加密 key、authkey 等安全敏感值。只要这些值与一个可见输出共享同一进程级种子，32 位种子空间就是可枚举、可对照的，秘密随机值因而可被预测。
- **原文给出的理想攻击场景**：等 worker 回收（确保后面会重新播种）→ 访问一次验证码页面，由验证码字符逆推出对应的 `mt_rand()` 取值 → `php_mt_seed` 爆出种子 → 访问同一进程下的找回密码页面，该页用 `mt_rand()` 生成找回密码链接/校验值 → 本地用同一种子重算出该链接/校验值，重置管理员密码。

## 触发条件

- 目标运行在**常驻 worker 进程**的 PHP SAPI（Apache mod_php / PHP-FPM 等，而非每请求新进程的 CGI），且敏感生成点没有重新播种（或重新播种仍只用 32 位种子）。
- 敏感值（验证码答案、找回密码校验码/链接、authkey、加密 key、随机文件名、token 等）由 `mt_rand()` 或其派生生成。
- 攻击者能观测到同一进程内的一次 `mt_rand()` 输出，或能把页面输出逆推回输出：页面直接 `echo mt_rand()`、验证码字符（按字符集映射回 `mt_rand(min,max)` 的下标/取值）、随机文件名等。
- 泄露页面与目标页面由同一 worker 先后处理（访问时机上落在进程复用窗口内），攻击者掌握随机值的生成顺序、字符集与映射关系。
- 目标 PHP 版本的 `mt_rand(min,max)` 取值实现与本地重放、`php_mt_seed` 约束一致（原始 32 位 `mt_rand()` 输出则与版本无关）。

## 利用步骤

1. **找泄露源**：审计代码中 `mt_rand()`（及等价随机串生成函数）的调用点，定位能直接或间接看到输出的页面：验证码（字符→字符集下标可逆推出 `mt_rand(0,N)` 值）、`echo mt_rand()` 的展示/调试页、随机文件名、随机 token 回显等。
2. **找目标**：同一应用内由 `mt_rand()` 生成的安全敏感值：找回密码校验码/重置链接、authkey/加密 key、CSRF token、验证码答案等；弄清每个请求消耗了多少次 `mt_rand()`、调用顺序与字符映射。
3. **抓一次输出**：在目标 worker 进程内访问泄露页拿到输出（原始 32 位值，或有界值与 MIN/MAX）。想对齐「泄露 → 目标」到同一进程，可按原文思路等 worker 回收出全新进程后按顺序访问，或在同一会话内尽快连续访问泄露页与目标页。
4. **反推种子**：原始输出直接 `./php_mt_seed <value>`；有界输出按 `取值 取值 范围下界 范围上界` 拼接（之前每有 1 次未知/已消耗调用补一组 `0 0 0 0` 对齐），运行得到候选种子列表。
5. **验证候选**：对每个候选 `mt_srand(seed)` 重放，与已观测输出及后续输出来比对（原文 3 个候选逐个手工试，看前 20 位是否一致），筛出真实种子。
6. **预测目标值**：按目标页面的 `mt_rand()` 调用顺序，用同一种子继续重放，算出目标值（验证码字符、找回密码链接中的随机串、authkey 字符等），再访问/提交该值。
7. **落地（原文场景）**：验证码页泄露输出 → 爆种子 → 同进程找回密码页的链接由 `mt_rand()` 生成 → 算出链接并重置密码。原文另举两个真实案例方向（某内容管理系统 mt_rand 种子爆破致 authkey 泄露；某论坛系统的 authkey 泄露，官方已修复），仅给外部链接未展开细节。

## PoC

单个原始输出反推种子并重放预测（原文实测）：

```bash
# 已知同进程内一次 mt_rand() 的 32 位原始输出
./php_mt_seed 1513334371
# Found 0, trying 704643072 - 738197503, speed 28562751 seeds per second
# seed = 735487048
# Found 1, trying 1308622848 - 1342177279, speed 28824291 seeds per second
# seed = 1337331453
# Found 2, trying 3254779904 - 3288334335, speed 28811010 seeds per second
# seed = 3283082581
# Found 3
```

```php
<?php
// 逐个候选种子验证：正确种子重放出的输出应与线上观测序列一致
mt_srand(735487048);
for ($i = 0; $i < 21; $i++) {
    echo mt_rand() . " ";
}
// 1513334371 2014450250 1319669412 499559587 117728762 1465174656
// 1671827592 1703046841 464496438 1974338231 46646067 981271768
// 1070717272 571887250 922467166 606646473 134605134 857256637
// 1971727275 2104203195 1515656265
// 第 21 位 1515656265 即随后其它页面 mt_rand() 的实际输出（同进程共享序列）
```

同进程共享种子验证思路（原文测试脚本要点）：

```php
<?php
// pid.php   : echo getmypid();
// 轮询 pid.php 直到 pid 变化（新 worker 进程启动），记录新 pid
// pid1.php  : { isset($_GET['rand']) ? echo mt_rand() : echo getmypid(); }
// pid2.php  : echo mt_rand();
// 在新进程内交替访问这些脚本收集 mt_rand() 输出序列，
// 与 mt_srand(候选种子) 本地重放序列前 20 位一致 => 同进程共享初始种子
```

## 变体与关联

- **有界输出（字符集下标）反推**：`mt_rand(0,61)`/`mt_rand(0,51)` 等需先按字符集把字符映射回下标再交给 `php_mt_seed`（`下标 下标 0 max`，前补 `0 0 0 0` skip 对齐）；同思路的实例：[[crypto-prng-dzzoffice-authkey-mt-seed-recovery-file-write-rce]]、[[crypto-prng-php-cms-installer-cookie-prefix-authkey-mt-seed-recovery]]、[[ctf-web-php-mt-rand-coupon-seed-recovery-php-mt-seed]]、[[web-generic-auth-emlog-authkey-mt-seed-cookie-forgery]]。这些是「同一次播种内可见随机串与秘密随机值同源」的具体应用；本卡是其通用机制：进程级自动播种共享种子 + 单次输出反推种子 + 跨请求预测。
- **种子直接可算/空间小**：种子取时间戳前若干位时无需爆破直接复现：[[crypto-prng-php-mt-srand-time-prefix-seed-prediction]]；种子空间本身很小（如 0~10000）可直接枚举：[[crypto-prng-php-mt-rand-small-seed-upload-filename-bruteforce]]。
- **不靠种子、靠内部状态**：拿够（624 个）32 位输出 untemper 恢复内部状态再预测：[[crypto-prng-mt19937-untemper-state-recovery-predict]]；只能看到序列中段时需逆 twist/回溯类方法（见 MT19937 相关卡）。
- **位置对齐**：`php_mt_seed` 用前导 `0 0 0 0` 组跳过已知次数之前的调用，从而从「第 k 个输出」反推种子；同一种子也能向后推算任意第 n 个输出。
- **PHP 版本边界**：`mt_rand(min,max)` 的缩放/取模实现随 PHP 版本变化，本地重放与 `php_mt_seed` 约束须与目标版本行为一致（PHP 7.1 起 `rand()`/`srand()` 为 `mt_rand()`/`mt_srand()` 的别名，同类代码同样受影响）；原始 32 位 `mt_rand()` 输出不受此影响。
- **进程模型边界**：CGI/`php-cgi` 每请求新进程则种子不跨请求共享，泄露页与目标页不在同一进程时跨请求预测不成立（同一请求内序列预测仍成立）；若敏感生成前显式 `mt_srand(random_int(...))` 则跨请求共享被切断，但种子仍只有 32 位，从一次输出仍可用 `php_mt_seed` 全空间爆破（分钟级），因此真正修复是换 CSPRNG 而非仅重新播种。

## 检测与防御

- **检测（代码审计）**：全局搜索 `mt_rand(`/`rand(` 与 `token`、`code`、`key`、`captcha`、`reset`、`authkey`、`password` 等安全语义共现；搜索 `echo mt_rand()` 或把 `mt_rand()` 结果（含可逆派生）直接输出到页面的地方；排查「可见输出 + 秘密随机值」来自同一进程、未重新播种的序列结构。
- **检测（运行时）**：验证码/找回密码接口短时间内大量请求且呈「先访问泄露页再访问目标页」的固定模式；同一 worker 连续响应中随机串呈可重放规律；预测出的 token/验证码被命中；监控异常的重置密码/验证码校验流量。
- **防御**：安全相关随机值（验证码答案、找回密码 token、authkey、加密 key、会话标识）一律用 CSPRNG：`random_int()`、`random_bytes()`、`openssl_random_pseudo_bytes()`；不要用 `mt_rand()`/`rand()` 生成不可预测值；不要只做 `mt_srand(random_int(...))` 式重新播种（种子仍 32 位）；下线会输出 `mt_rand()` 原值的调试/展示接口；token 绑定会话、一次性、短有效期并限速；认证/密钥类随机值 ≥128 bit 且支持轮换。
