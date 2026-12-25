# 随机数

## 这层是什么

弱随机、种子预测、MT19937 等。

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
| [/dev/urandom 打开或读取失败导致 srand 种子退化为固定序列](crypto-prng-urandom-open-fail-fixed-srand-sequence.md) | verified | medium | 2026-11-05 |
| [CVE-2023-39910（Milk Sad）：MT19937 32 位时钟种子导致钱包私钥可枚举](crypto-prng-mt19937-clock-seed-wallet-key-recovery.md) | verified | medium | 2026-11-05 |
| [DzzOffice/Discuz authkey 恢复链：可见 cookie 前缀反推 mt_rand 种子，爆破 24 位前缀后用 authcode 加密 path 任意文件写入 RCE](crypto-prng-dzzoffice-authkey-mt-seed-recovery-file-write-rce.md) | verified | high | 2026-11-15 |
| [glibc rand() 小种子空间爆破：复现 31/3 状态初始化，逐字节匹配首个输出还原 flag](crypto-prng-glibc-rand-small-seed-bruteforce.md) | verified | high | 2026-11-07 |
| [glibc rand() 状态数组泄漏：31 个状态字精确恢复 TYPE_3 并预测后续输出](crypto-prng-glibc-rand-state-array-leak-prediction.md) | verified | high | 2026-12-12 |
| [glibc rand() 连续输出泄露预测下一轮：31/3 线性递推恢复登录密码](crypto-prng-glibc-rand-output-sequence-prediction.md) | verified | high | 2026-11-05 |
| [Gröbner 基解 LCG 未知参数：两步单乘数 LCG 在 ZZ 上求基恢复 a/b/n，三项递推 LCG 在 Zmod(n) 上线性化恢复 a/b/c](crypto-prng-lcg-groebner-basis-parameter-recovery.md) | verified | high | 2026-12-10 |
| [initstate 小缓冲使 glibc rand() 退化为 TYPE_0 LCG：单次输出即可递推预测后续](crypto-prng-glibc-rand-type0-lcg-single-output-prediction.md) | verified | high | 2026-12-12 |
| [java.util.Random nextInt 预测：48 位 LCG 仅输出高 32 位，由前两个有符号 int 枚举低 16 位种子（补码还原负数）预测第三个](crypto-prng-java-random-nextint-48bit-lcg-predict.md) | verified | high | 2026-12-15 |
| [LCG 参数恢复：连续输出差分 gcd 求模数、乘数与种子](crypto-prng-lcg-parameter-recovery-delta-gcd.md) | verified | high | 2026-11-06 |
| [LCG 状态逐字节恢复：利用后续消息只含数字字符的约束](crypto-prng-lcg-digit-charset-bytewise-state-recovery.md) | verified | high | 2026-11-07 |
| [LCG 高 16 位输出恢复初始状态：枚举低 16 位并用下一输出验证，预测第 100 位](crypto-prng-lcg-high16-state-recovery-enumeration.md) | verified | high | 2026-11-06 |
| [Math.random 生成会话密钥的可预测性：小程序 32 位 shareKey 恢复](crypto-prng-math-random-sharekey-recovery.md) | verified | high | 2026-11-05 |
| [MT19937 624 输出 untemper 恢复内部状态并预测后续随机数（含 GF(2) 矩阵法）](crypto-prng-mt19937-untemper-state-recovery-predict.md) | verified | high | 2026-11-06 |
| [MT19937 回溯恢复观测窗口之前生成的隐藏随机量（IV 序列中夹带的挑战值）](crypto-prng-mt19937-backtrack-prewindow-hidden-output.md) | verified | high | 2026-12-13 |
| [MT19937 状态恢复：异常 oracle 排序 + random_prime 消耗间隙与 B0/B1 约束](crypto-prng-mt19937-random-prime-gap-oracle-recovery.md) | verified | high | 2026-11-06 |
| [MT19937 种子恢复：输出混入 LFSR 干扰与随机批次起点](crypto-prng-mt19937-seed-recovery-lfsr-noise-batch-alignment.md) | verified | medium | 2026-11-06 |
| [MT19937 逆 twist 恢复上一轮状态：已知一轮输出 untemper 后仍需反推 twist，才能还原更早被隐藏的随机数](crypto-prng-mt19937-inverse-twist-previous-state-recovery.md) | verified | high | 2026-12-10 |
| [MT19937 间接输出恢复：next_prime 小间隙枚举 + randrange 结果反推 + 直接打印的 32 位块，拼够 624 词后预测后续 AES 密钥](crypto-prng-mt19937-indirect-mixed-leak-state-recovery.md) | verified | medium | 2026-12-13 |
| [mt_srand 以 Unix 时间戳前 7 位为种子导致 mt_rand 校验值可预测](crypto-prng-php-mt-srand-time-prefix-seed-prediction.md) | verified | high | 2026-11-08 |
| [PHP mt_rand 小种子空间爆破上传文件名：mt_srand 种子仅 0~10000，枚举种子复算第二个 mt_rand 得到 <随机>_<原文件名> 前缀并 HTTP 探测落地文件](crypto-prng-php-mt-rand-small-seed-upload-filename-bruteforce.md) | verified | high | 2026-12-20 |
| [PHP mt_rand 进程级自动播种共享种子：同 worker 多请求共用 32 位种子，任一页面泄露一次输出经 php_mt_seed 反推后预测验证码/密码重置等随机值](crypto-prng-php-mt-rand-process-autoseed-shared-seed-prediction.md) | verified | high | 2026-12-22 |
| [PHP srand+rand(0,$max) 种子与上界双未知小空间枚举：用已知 md5(固定盐.随机值) 校验值筛出 (seed,max)，复算后续随机数派生口令解 OpenSSL Salted 密文](crypto-prng-php-srand-rand-seed-max-joint-bruteforce.md) | verified | medium | 2026-12-22 |
| [PRNG 输出空间枚举恢复派生密钥：PHP rand() 返回值只有 RAND_MAX+1 种，md5 前缀截断的 site_key 可离线枚举并用密文的已知明文特征校验](crypto-prng-rand-output-space-enum-derived-secret-known-plaintext.md) | verified | high | 2026-12-13 |
| [Python random 以毫秒时间戳为种子生成 token：单连接 50 次按相邻毫秒枚举种子，多连接平移窗口补偿时钟偏差](crypto-prng-python-random-ms-time-seed-token-prediction.md) | verified | high | 2026-12-10 |
| [Python random 小整数种子空间爆破：按首个 randint 输出枚举种子预测下一输出](crypto-prng-python-random-small-int-seed-bruteforce.md) | verified | medium | 2026-12-13 |
| [srand(time(NULL)) 时间种子 2FA 验证码预测绕过](crypto-prng-srand-time-seed-2fa-code-prediction.md) | verified | high | 2026-11-05 |
| [time()+glibc rand() 生成 RC4 会话密钥：预测并伪造认证报文](crypto-prng-time-seeded-rand-rc4-auth-forge.md) | verified | high | 2026-11-05 |
| [V8 Math.random xorshift128+ 状态恢复：用 5 个连续浮点输出经 Z3 求解 128 位状态并预测后续随机数](crypto-prng-v8-math-random-xorshift128-state-recovery-z3.md) | verified | medium | 2026-11-09 |
| [V8 Math.random xorshift128+ 逆步进沿流滑窗恢复会话签名密钥：4 个泄露 sid 解出 128 位状态，回溯 randomId(30) 候选并用泄露的 keygrip HMAC-SHA1 签名离线自校验（HFS 3.0.0–3.2.0）](crypto-prng-hfs-math-random-invstep-slide-session-key-recovery.md) | draft | high | 2026-12-25 |
| [从 Python random 内部状态逆推种子（init_by_array 逆向）](python-random-seed-recovery.md) | verified | high | 2026-11-08 |
| [已知模数 2^32 的 LCG：前三输出恢复 A/C/seed，输出作 XOR keystream 解密](crypto-prng-lcg-known-modulus-xor-keystream.md) | verified | high | 2026-11-06 |
| [截断 LCG 状态恢复：Coppersmith 求 p 高位缺失 + 格 CVP 求低 256 位](crypto-prng-truncated-lcg-coppersmith-lattice-cvp.md) | verified | high | 2026-11-06 |
| [截断 LCG（a/b/n 已知、只给状态高位）：s_i=h_i+e_i 展开递推，A_i=a^i 与 B_i 累计常数建 HNP 格恢复低位与 seed](crypto-prng-truncated-lcg-known-params-hnp-lattice-state-recovery.md) | verified | high | 2026-12-13 |
| [条件更新 LFSR 的 SAT 求解：前缀和 one-hot 计数器 + 翻转约束](crypto-prng-conditional-lfsr-sat-onehot-counter.md) | verified | high | 2026-11-06 |
| [某 PHP CMS 安装程序同一次播种生成 Cookie 名前缀与 auth_key：可见 5 位 cookie 前缀经 php_mt_seed 反推 mt_rand 种子，直接预测 20 位 auth_key](crypto-prng-php-cms-installer-cookie-prefix-authkey-mt-seed-recovery.md) | verified | medium | 2026-12-22 |
| [滤波 LFSR 非线性输出状态恢复：48 位状态 + 80 位密钥流建模为 Z3 布尔约束](crypto-prng-filtered-lfsr-wg-anf-z3-state-recovery.md) | verified | high | 2026-11-06 |
| [状态接口泄露 pid/uptime：枚举启动时间复现确定性派生密钥并伪造管理 token](crypto-prng-observable-pid-uptime-derived-admin-secret-token-forgery.md) | verified | high | 2026-11-05 |
| [硬编码 PRNG 种子 + 自定义 LCG：按调用顺序预测 session secret 与管理员密码](crypto-prng-hardcoded-seed-custom-lcg-admin-password-predict.md) | verified | high | 2026-11-06 |
| [自定义 4-word ARX PRNG 状态恢复：untemper 逆变换 + 连续输出反推并预测下一次](crypto-prng-custom-arx-state-recovery-predict.md) | verified | high | 2026-11-06 |
| [魔改 _randbelow k=bit_length-1 导致输出截断：Z3 恢复 MT19937 状态并逆转 shuffle](ctf-crypto-mt19937-buggy-randbelow-z3-shuffle.md) | verified | high | 2026-11-06 |
| [齐博CMS mymd5 密钥恢复与激活序列伪造：mt_srand((double)microtime()*1000000) 六位种子 + passport cookie 已知明文爆破出 $webdb[mymd5]](crypto-prng-qibo-cms-mymd5-microtime-seed-brute-passport-cookie-key-recovery.md) | verified | high | 2026-12-20 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
