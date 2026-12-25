# CTF Crypto

## 这层是什么

Crypto 题型技巧。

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
| [(U,U+V) 码在 SGP 伪装下的可区分性：C·Cᵀ=S·(G·Gᵀ)·Sᵀ 中 G·Gᵀ 左上块为 0 且 rank(VUᵀ)≤50，使 dim(G·Gᵀ)≤100 可观察](ctf-crypto-uuv-code-distinguisher-gram-matrix-rank.md) | verified | medium | 2026-12-11 |
| [0/1 子集和折半中间相遇：枚举 2^(n/2) 半和建字典，另一半查表配平恢复选择位](ctf-crypto-subset-sum-mitm-half-split.md) | verified | high | 2026-12-11 |
| [3 字节短盐循环 XOR + HMAC-SHA256 截断验证：已知前缀恢复盐](ctf-crypto-short-salt-repeating-xor-hmac-trunc4-verify.md) | verified | high | 2026-11-06 |
| [3DES 密钥分发 ZCMK 恢复：主密钥 = 三段密钥分量异或，KCV（全零块 3DES-ECB 密文前 3 字节）比对确认主密钥，解出被包裹的 3DES 消息密钥并先用其 KCV 识别再解 enc_message](ctf-crypto-3des-zcmk-three-part-xor-kcv-verify-unwrap.md) | verified | high | 2026-12-20 |
| [3×3 矩阵群上的离散对数：取行列式把非交换问题降到 F_p*，再 Pohlig-Hellman + CADO-NFS 分解阶并用行列式等式定解](ctf-crypto-matrix-group-dlp-determinant-reduce-pohlig-hellman.md) | verified | medium | 2026-11-08 |
| [48 位密钥拆两段的双层自定义 SPN 加密：已知明密文正反向各枚举 2^24 半密钥、以哈希表碰撞做中间相遇](ctf-crypto-double-spn-split-key-mitm-known-plaintext.md) | verified | high | 2026-12-18 |
| [6 轮 ARX 块密码选择明文差分攻击：x^rot(x,a)^rot(x,b) 可逆迭代 8 次撤销末轮，单比特差分旋转定位 + 进位权重奇偶统计逐位恢复 256 位密钥，尾部 6 位与错位暴力修正](ctf-crypto-arx-xor-rot-invert-differential-carry-weight-key-recovery.md) | verified | high | 2026-11-08 |
| [6 轮 Pure Feistel（F-box=x³，GF(2^24)）插值攻击：猜末轮密钥 + 拉格朗日插值验次数，29 组 (X,C) 明文恢复轮密钥](ctf-crypto-mini-pure-feistel-interpolation-attack.md) | verified | medium | 2026-12-15 |
| [AES S-box 重复/缺失字节侧信道：区分随机块与密文 + z3 解双重 Base64 乱序表](ctf-crypto-aes-sbox-duplicate-missing-byte-random-block-z3-base64.md) | verified | high | 2026-11-06 |
| [AES 两段式脚本：用固定密钥对明文加密后要求等于常量（ECB 确定性）→ 直接 decrypt 该常量得 plain_text，再以 plain_text[::-1] 为密钥 AES-CBC 解密出图](ctf-crypto-aes-ecb-fixed-ciphertext-check-decrypt-recover-next-stage-key.md) | verified | high | 2026-12-20 |
| [AES 实现仅 S 盒被替换：用题目给的 s_box 建逆表 inv_s_box[s_box[i]]=i，密钥扩展同用该表，按标准逆轮序解密](ctf-crypto-aes-replaced-sbox-inverse-decrypt.md) | draft | high | 2026-12-25 |
| [AES-CBC 密钥哈希 cookie 服务：padding oracle 区分 Invalid padding/Invalid hash + hashpump 长度扩展追加 ;admin:1，借重复键后者覆盖前者伪造管理员](ctf-crypto-aes-cbc-padding-oracle-hash-length-extension-cookie-admin.md) | verified | high | 2026-12-16 |
| [AES-CBC 已知密钥与完整明文逆推 IV：C_{i-1}=D_K(C_i)⊕P_i 逐块反推，IV 即 flag；key 由 hint 与重复 hex 前缀 XOR 恢复](ctf-crypto-aes-cbc-known-key-plaintext-reverse-iv.md) | verified | high | 2026-11-20 |
| [AES-CBC 自定义前置填充 + key⊕首块 hint：已知 flag{ 前缀爆破单字符恢复 key](ctf-crypto-aes-cbc-prefix-padding-key-xor-hint.md) | verified | high | 2026-11-06 |
| [AES-CBC 解密 oracle 相同块求 IV（o1⊕o2⊕b1）+ iv=Enc(K)(key) 逆推 key：魔改 AES（改 Sbox/T 表/列混合系数）还原与求逆](ctf-crypto-aes-cbc-decrypt-oracle-duplicate-block-iv-recover-custom-aes-inverse.md) | verified | high | 2026-12-16 |
| [AES-ECB 加密 oracle 把操作数逐字节 XOR/ADD 到 key 上：同一位置 XOR(i) 与 ADD(j) 密文相等 ⇒ i^k == (j+k) mod 256，收集命中对得 key 字节候选集，离线枚举候选解 flag 密文](ctf-crypto-aes-ecb-key-xor-add-oracle-byte-candidates-bruteforce.md) | verified | high | 2026-12-20 |
| [AES-GCM nonce 复用：tag 差分在 GF(2^128) 求根恢复 GHASH 子密钥 H](ctf-crypto-aes-gcm-nonce-reuse-ghash-subkey-root.md) | verified | high | 2026-11-06 |
| [AES-GCM tag 低 64 位被 GHASH^MT19937 污染：线性方程恢复 H 与种子](ctf-crypto-aes-gcm-tag-fault-mt19937-linear-recovery.md) | verified | medium | 2026-11-06 |
| [ARX+Feistel PRF 的 mod 17 不变量：T⋘20+T ≡ (2²⁰+1)T ≡ 0 (mod 17)，单轮 L'-R 仅取 {-k} 三值，15 轮分布卷积可区分随机](ctf-crypto-arx-feistel-prf-mod17-invariant-distinguisher.md) | verified | medium | 2026-12-11 |
| [Asmuth-Bloom 秘密共享 + RSA 加密 share：CRT 重构 zip 密码](ctf-crypto-asmuth-bloom-rsa-share-crt-recovery.md) | verified | high | 2026-11-06 |
| [Base32 自定义字母表识别与解码：从二进制取出 32 字符换表后用 CyberChef From Base32 一键还原](ctf-crypto-base32-custom-alphabet-cyberchef-decode.md) | verified | high | 2026-11-11 |
| [Base64 串大小写被篡改时枚举全部大小写组合还原明文：2^n 次解码并过滤非打印结果](ctf-crypto-base64-case-permutation-bruteforce.md) | verified | high | 2026-11-14 |
| [Base91 + Rabbit 分层还原：按字符集识别 basE91 后逐层剥 Base64/Base62/Base16，再用题目提示的弱口令做 Rabbit 口令解密](ctf-crypto-base91-rabbit-weak-password-layered-decode.md) | verified | medium | 2026-12-10 |
| [Berlekamp-Welch 有理函数插值：从带 30 个噪声点的 98 个样本恢复分子分母](ctf-crypto-berlekamp-welch-rational-function-interpolation.md) | verified | high | 2026-11-06 |
| [BSGS/EXBSGS 离散对数求解：把 x=kp−q 拆成大小步用哈希表在 O(√n) 内解 a^x≡c (mod n)，gcd(a,n)≠1 时先约简](ctf-crypto-bsgs-exbsgs-discrete-log-sqrt-n.md) | verified | high | 2026-11-09 |
| [b≡a·m+c (mod p) 双小未知量：首列缩放 3D 格 LLL 同时恢复短消息 m 与小加性项 c](ctf-crypto-lll-small-message-additive-noise-scaled-3d.md) | verified | high | 2026-12-11 |
| [C 自实现 AES-ECB 用 int[16] 存 state：sbox 越界索引读 0，解密逆字节代换泄露 key⊕0x52，爆破前 3 字节恢复完整密钥](ctf-crypto-aes-int-state-sbox-oob-key-leak.md) | verified | high | 2026-11-08 |
| [CBC 票据 IV 替换伪造：用户名拼接进加密模板并对齐块边界，丢弃原 IV 把前一块密文当新 IV，解密出 admin JSON 票据](ctf-crypto-aes-cbc-ticket-iv-substitution-prefix-block-forgery.md) | verified | high | 2026-12-20 |
| [CDF 注释藏 Kyber 风格 u/v 块：q/2 偏移编码 bit 恢复 AES key 并解 CBC](ctf-crypto-cdf-comments-qhalf-bit-encoding-aes.md) | verified | high | 2026-11-06 |
| [CTF 认证题哈希拼接边界歧义：SHA-512 直接拼接 name||password 无分隔符，注册 ro/ot1 后以 root/1 登录因摘要相同通过认证](ctf-crypto-hash-concat-boundary-ambiguity-register-split-login-root.md) | verified | high | 2026-12-20 |
| [DES 已知全部 16 个轮密钥与某一轮中间态：改开源 DES，枚举替换第 i 轮后的 (L,R) 继续跑完剩余轮，输出可读串（79307572394F6F64 → y0ur9Ood）](ctf-crypto-des-round-keys-known-round-state-substitution-bruteforce.md) | verified | high | 2026-12-16 |
| [DES-ECB 满块 PKCS5 填充（08×8）当已知明密文对 + DES 奇偶位等价类：小写字母密钥空间 26^8 折半成 13^8 爆破恢复 DES 密钥](ctf-crypto-des-ecb-pkcs5-padding-known-plaintext-parity-key-bruteforce.md) | verified | high | 2026-12-20 |
| [DH 随机数取自时间戳：从流量取服务器时间附近递减爆破 n1 == pow(base, i*0xdeadbeef, p)，共享密钥按 256 位分块循环 XOR 折叠成 AES-CBC 密钥](ctf-crypto-dh-timestamp-nonce-brute-aes-cbc-key-fold.md) | verified | medium | 2026-12-19 |
| [DSA 两次签名 nonce 差已知：联立签名方程代数解出 k1 与私钥 x（无需格）](ctf-crypto-dsa-known-nonce-offset-two-signatures-key-recovery.md) | verified | high | 2026-12-11 |
| [DSA 两次签名的 nonce 满足 k2=k1²：消去私钥得 k1 的二次同余方程，用 Tonelli-Shanks 开方解出私钥](ctf-crypto-dsa-square-related-nonce-quadratic-congruence-key-recovery.md) | verified | high | 2026-11-09 |
| [DSA 多次签名 nonce 线性相关：构造 q-对角格 + A_i/B_i 关系，LLL 恢复 k0 后伪造 admin 签名](ctf-crypto-dsa-linear-related-nonce-lattice-k0-forgery.md) | verified | medium | 2026-11-08 |
| [DSA 签名 nonce 由公开确定性函数从消息与 q 复算（k=nonce(msg,q)）：用一次公开签名的 (r,s) 与 k 反解私钥 x=(s·k−h)·r⁻¹ mod q 并伪造任意消息签名](ctf-crypto-dsa-deterministic-public-nonce-function-key-recovery-forgery.md) | verified | high | 2026-12-19 |
| [DSA 签名 nonce 由未知参数 LCG 生成：签名方程与 nonce 递推联立，Zmod(q) 上 Gröbner 基消元恢复长期私钥](ctf-crypto-dsa-lcg-nonce-groebner-private-key-recovery.md) | verified | high | 2026-12-13 |
| [easymath：N 隐藏为三次方程三根之积，解多项式得三个素数后模平方根 + CRT 恢复明文](ctf-crypto-rsa-cubic-roots-prime-factors-rabin-crt.md) | verified | high | 2026-12-12 |
| [ECDH 公钥替换中间人：向 Bob 谎称自己的公钥是 Alice 的，用己方私钥 + Bob 公钥算出共享密钥解密 AES-ECB 密文](ctf-crypto-public-key-substitution-mitm-shared-secret-aes-ecb.md) | verified | medium | 2026-12-21 |
| [ECDH 协商点 x/y 低 211 位泄露：曲线方程构造双变量多项式，Coppersmith 求小根恢复完整坐标](ctf-crypto-ecdh-lowbits-bivariate-coppersmith-flatter.md) | verified | medium | 2026-11-10 |
| [ECHNP 椭圆曲线隐藏数问题：多次 x 坐标低位泄露恢复 ECDH 共享密钥（低比特改造 + flatter）](ctf-crypto-ecdh-echnp-multi-lowbit-lattice-flatter.md) | verified | medium | 2026-11-10 |
| [FEAL-6 回旋镖攻击绕过加密黑名单：用 boomerang 四元组构造被禁明文（cat flag）的密文](ctf-crypto-feal6-boomerang-forbidden-plaintext-encrypt-bypass.md) | verified | high | 2026-12-14 |
| [Feistel 立方轮函数 GF(2^16) 代数攻击：多项式基秩下降恢复 16-bit 轮密钥](ctf-crypto-feistel-gf2-16-cubic-rank-drop-key-recovery.md) | verified | high | 2026-11-06 |
| [flag 仅由数字字符组成且只泄露 flag mod p：按 '0' 居中、base-256 权重构格 BKZ 恢复数字串](ctf-crypto-flag-digits-only-mod-p-lattice-bkz-recovery.md) | verified | medium | 2026-12-11 |
| [GF(3) HFE/UOV 公钥超定方程组：msolve F4 逐块直接求解，无需私钥](ctf-crypto-gf3-hfe-uov-msolve-f4.md) | verified | high | 2026-11-06 |
| [GF(3) LFSR 已知明文恢复：前 40 输出取初态，模 3 高斯消元解 mask 并解密](ctf-crypto-gf3-lfsr-known-plaintext-state-mask-recovery.md) | verified | high | 2026-11-07 |
| [GF(41) 拉格朗日插值还原替换表：已知前缀定多项式 + 反查候选 + SHA-256 约束穷举](ctf-crypto-gf41-lagrange-substitution-inverse-hash-brute.md) | verified | high | 2026-11-07 |
| [Hidden Number Problem（HNP）MSB 泄露：pI 与 t 行构造格，Babai 最近平面恢复 α](ctf-crypto-hnp-msb-oracle-babai-nearest-plane.md) | verified | high | 2026-11-06 |
| [HNP 小误差形式 t_i·key+z_i≡g_i (mod p)：q 对角 + t/g 行 + K 缩放构 LLL 格恢复 key](ctf-crypto-hnp-small-additive-error-lll-key-recovery.md) | verified | high | 2026-12-11 |
| [HNP-2H 连分数降维 + Kannan Embedding：双小未知量模方程恢复大 secret](ctf-crypto-hnp-2h-continued-fraction-kannan-embedding.md) | verified | medium | 2026-11-06 |
| [JSFuck 再套一层仿射字符加密 (e*0xb1+0x1b)&0xff：0xb1 与 256 互素有唯一逆，逐字节爆破逆映射还原 JSFuck 代码，控制台执行得 flag](ctf-crypto-jsfuck-affine-byte-encode-inverse-console-eval.md) | verified | high | 2026-12-20 |
| [LFSR B-M 算法：仅 504 位连续输出、爆破缺失 8 位后建 256×256 GF(2) 方程恢复 mask 与 KEY](ctf-crypto-lfsr-bm-missing-bits-mask-recovery.md) | verified | medium | 2026-11-07 |
| [LFSR 初始状态只有 19 位：枚举 2^19 个初态比对 96 位输出字节流直接恢复 flag](ctf-crypto-lfsr-small-state-space-bruteforce.md) | verified | high | 2026-12-19 |
| [LFSR 已知反馈 mask 与输出比特反推初始状态：按抽头位回代求解 32 位 flag](ctf-crypto-lfsr-known-mask-output-state-backsubstitution.md) | verified | high | 2026-11-13 |
| [LFSR 抽头 mask 恢复：initState 与 outputState 前 128 位建 GF(2) 方程](ctf-crypto-lfsr-mask-recovery-output-state.md) | verified | medium | 2026-11-06 |
| [LFSR 流密码已知明文恢复：64 比特帧头建立 GF(2) 方程组解初始状态](ctf-crypto-lfsr-known-plaintext-state-recovery.md) | verified | medium | 2026-11-06 |
| [LFSR 流密码未知反馈系数恢复：已知前缀 flag{ 反推 40 位密钥，枚举 2^5 个 0/1 抽头系数向量（a=[1,0,0,1,0]）后解全密文](ctf-crypto-lfsr-unknown-taps-known-plaintext-bruteforce.md) | verified | high | 2026-12-15 |
| [LinearCasino：pqsigRM (U|U+V) 结构恢复启发式 + 超时侧信道区分随机/结构化矩阵猜决策位](ctf-crypto-linear-casino-uuv-structure-recovery-timeout-oracle.md) | verified | medium | 2026-12-11 |
| [LLL 恢复小系数多项式：偏移 B 构造短向量，8 组精确求值还原后 SHA-256 派生 AES-CTR key](ctf-crypto-lll-polynomial-small-coeff-evaluation-recovery.md) | verified | medium | 2026-11-06 |
| [LLL 恢复打乱基中的短向量 + Kannan embedding 解小误差 LWE](ctf-crypto-lll-hidden-short-vector-kannan-embedding-lwe.md) | verified | high | 2026-11-06 |
| [LLL 恢复高精度 sin 背后的整数角：m=arcsin(c)+2kπ 构造三维格，2^320 配平后约出明文整数 m](ctf-crypto-lll-sin-high-precision-angle-recovery.md) | verified | medium | 2026-11-09 |
| [LLL 解三角函数整数关系：高精度 sin/cos 与密文构造格恢复小系数 a,b](ctf-crypto-lll-trig-integer-relation.md) | verified | high | 2026-11-06 |
| [LWE 误差问题：把 A·x+e=b 增广成嵌入格，LLL 找短向量恢复小秘密 x](crypto-lattice-lwe-error-embedding-lll-recover-secret.md) | verified | medium | 2026-12-13 |
| [MT19937 位流状态恢复：中文位才消耗 bit 的错位修正与 getrandbits(50000) 预测](ctf-crypto-mt19937-bitstream-chinese-alignment-state-recovery.md) | verified | high | 2026-11-06 |
| [MT19937 截断输出 GF(2) 线性恢复：624×19968 状态矩阵、6 维零空间枚举与 shuffle 逆置换](ctf-crypto-mt19937-truncated-output-gf2-linear-recovery.md) | verified | medium | 2026-11-07 |
| [Noise CRT：带噪 CRT 余数用 Pi·inv(Pi) 系数与 2^nbits 对角构造格恢复 N](ctf-crypto-noise-crt-lattice-recovery.md) | verified | medium | 2026-11-06 |
| [NTRU 公钥 + 高精度 (8hp−1)/(16p²) hint：连分数还原 p 与 h，二维格 [[h,1],[p,0]] 的 LLL 短向量 (g,f) 恢复私钥 f，再分解 n=f·q 解密 RSA](ctf-crypto-ntru-hint-continued-fraction-lll-factor-rsa.md) | verified | high | 2026-12-13 |
| [NTRU 样本模 x+1 投影 LLL 区分：恢复 coin 位后预测 MT19937 解 AES](ctf-crypto-ntru-xplus1-lll-distinguish-mt.md) | verified | medium | 2026-11-07 |
| [NTRU 格攻击：构造 [[1,h],[0,p]] 用 LLL 恢复私钥 (f,g) 并解密密文](ctf-crypto-ntru-lattice-lll-private-key-recovery.md) | verified | high | 2026-11-09 |
| [OTP 每字节随机填充不含 0：同一位置多次采样时 c=p⊕f 永远不会等于 f，密文列中唯一没出现过的字节就是明文字节](ctf-crypto-otp-nonzero-random-pad-missing-byte-per-position-recover.md) | verified | high | 2026-12-20 |
| [Paillier CTF 解密（g=n+1）：分解 n 后用 n 在 φ(n) 上的模逆恢复随机数 r，再按 n 整除取出明文 m](ctf-crypto-paillier-gn1-recover-r-divide-n-decrypt.md) | verified | medium | 2026-11-11 |
| [Paillier 同态密文运算构造验证值：c1·c2·c3·c4⁻¹ mod n² 让服务端解密出 (n1+n2)+(n3−n4)](ctf-crypto-paillier-homomorphic-linear-combination-oracle.md) | verified | high | 2026-12-10 |
| [RC4 流密钥已知明文攻击：cookie 明文 JSON 已知、密文可读，逐字节推出流密钥 ks=c⊕p，与 29 字节目标明文（admin:true）异或伪造密文](ctf-crypto-rc4-known-plaintext-keystream-forge-cookie-admin.md) | verified | high | 2026-12-20 |
| [RLWE 挑战：泄露私钥 s 后用 c0+s·c1 解出 delta·m，模 delta 与负噪声修正恢复明文](ctf-crypto-rlwe-leaked-secret-decrypt-delta-noise-correction.md) | verified | high | 2026-11-11 |
| [RSA e=5 同模两份密文 m^5 与 (m xor k)^5（k<2^40）：xor 只改低 40 位使两明文差有界，按 Coppersmith 短填充/相关消息攻击先恢复小差再解明文](ctf-crypto-rsa-xor-related-message-coppersmith-short-pad.md) | verified | medium | 2026-12-20 |
| [RSA hint=2d+246810·e·φ 取半仍是等价私钥；powmod 解出合数 q 按素因子求 φ；Coppersmith 前按两位十进制拼候选明文](ctf-crypto-rsa-hint-phi-multiple-equivalent-d-composite-q-coppersmith.md) | verified | high | 2026-11-20 |
| [RSA 公钥 PEM 到明文：openssl 取 N/e → yafu 分解 256 位小模数 → rsatool 生成私钥 → openssl 解密 → 栅栏还原](ctf-crypto-rsa-pem-small-modulus-yafu-rsatool-openssl-railfence.md) | verified | high | 2026-12-15 |
| [RSA 变体 n=p·q^4 且泄露 p^4+a：四次方根取整误差仅约 a/(4p^3)，小范围爆破还原 p；c≡(s^3+1)^m mod s^5 用二项式一次项直接提取消息](ctf-crypto-rsa-pq4-p4-plus-a-fourth-root-small-error-binomial.md) | verified | high | 2026-12-13 |
| [RSA 多步综合：4 组 e=4 广播 CRT 开方得 p → 未知底数小指数 iroot 恢复 e1/e2 → gcd(e,φ)=14 约分 + 广义 CRT 降幂开平方还原 flag](ctf-crypto-rsa-multistep-broadcast-unknown-exponent-noncoprime-gcrt.md) | verified | high | 2026-12-15 |
| [RSA 密文与模数不互素：gcd(N, c) 直接分解模数并解出 AES key](ctf-crypto-rsa-ciphertext-gcd-factor-leak.md) | verified | medium | 2026-11-07 |
| [RSA 小指数广播攻击：三组 e=3 同明文 CRT 合成后开立方](ctf-crypto-rsa-hastad-broadcast-e3-crt.md) | verified | high | 2026-11-06 |
| [RSA 已知 p、q、e 求私钥 d：n=pq、φ=(p−1)(q−1)、d=e⁻¹ mod φ（RSA-Tool 2 填数点 Calc D，或 pow(e,-1,φ) 一行算）](ctf-crypto-rsa-given-p-q-e-compute-private-exponent-d.md) | verified | high | 2026-12-20 |
| [RSA 广播攻击恢复出 OAEP 填充块后的离线 EME-OAEP 解包：MGF1-SHA1 解 maskedSeed/maskedDB 两重掩码，校验首字节 0x00 与 label 哈希，取 0x01 分隔符后明文（改造 python-pkcs1 跳过 RSA 解密直接喂 em）](ctf-crypto-rsa-broadcast-recovered-oaep-em-mgf1-sha1-offline-unpad.md) | verified | high | 2026-12-20 |
| [RSA 未知指数 e：小范围暴力解密 + 明文字符集筛选 + 栅栏还原](ctf-crypto-rsa-unknown-e-rail-fence-filter.md) | verified | high | 2026-11-07 |
| [RSA 模数为素数幂 p^r：用递减步长扫描/二分找 p^r 的底数 p（原文 r=4），按 φ(p^k)=(p−1)p^{k−1} 求 d 并解密 base64 密文](ctf-crypto-rsa-prime-power-modulus-pk-binary-search-root-phi.md) | verified | high | 2026-12-16 |
| [RSA 泄露 d+p^q+q^p：费马小定理把幂项化简为 p、q，再用 φ=n+1−(p+q) 消去 p+q，c^(leak−n−1) 直接解出明文](ctf-crypto-rsa-leak-d-plus-primepow-fermat-euler-cancel.md) | verified | high | 2026-12-13 |
| [RSA 私钥校验只验 pow(c,D,N)==m：任选 d 令 N=c^d-m 伪造过检，因 c^d mod N 恒等于 m](ctf-crypto-rsa-fake-private-key-pow-check-n-equals-cd-minus-m.md) | verified | high | 2026-12-20 |
| [RSA 结构化素数 p=(D·V²+1)/4：Jacobi 选判别式后用二次型/类群分解 n](ctf-crypto-rsa-structured-prime-class-group-factor.md) | verified | medium | 2026-11-07 |
| [RSA 解密服务只禁解 c 本身：提交 c·2^e mod n 得 2m mod n，偶数 /2、奇数 (M+n)/2 还原 m](ctf-crypto-rsa-decrypt-except-c-multiply-2e-double-message-div2.md) | verified | high | 2026-12-20 |
| [RSA 非互素指数共模攻击：gcdext 得 m^g 后加 n 开 g 次根恢复明文](ctf-crypto-rsa-noncoprime-common-modulus-iroot-wiener-chain.md) | verified | high | 2026-11-07 |
| [RSA-OT 恶意构造 v 使两路盲化密钥成任意已知比例 a=−2^256：c1−a·c2 泄露 p+2^256·q 的 768 位部分位，Coppersmith 小根分解 n=pqr 并解 RSA](ctf-crypto-rsa-ot-linear-relation-v-coppersmith-factor.md) | verified | high | 2026-12-10 |
| [RSA-OT 恶意构造 v=(x1+x2)/2 使两路盲化密钥互为相反数：c1+c2 泄露 key⊕密文结构，按位恢复 flag^e 后以素模数 P 解 RSA](ctf-crypto-rsa-ot-half-sum-v-parity-secret-recovery.md) | verified | high | 2026-12-10 |
| [Semi-ADFGX 5×6 Polybius 方阵 + 爬山/模拟退火替换还原英文贺词](ctf-crypto-semi-adfgx-5x6-polybius-hillclimb-substitution.md) | verified | high | 2026-11-06 |
| [Shamir 秘密共享（GF(p) 拉格朗日插值）：先用 3 份份额恢复组织1/组织2 两级密钥，再把两组织密钥当外层份额插值恢复最终秘密](ctf-crypto-shamir-secret-sharing-two-level-lagrange-recovery.md) | verified | high | 2026-12-16 |
| [SIDH/SIKE 公钥私钥恢复：Castryck-Decru 攻击用扭点图像构造乘积同源，套公开 Sage 脚本解出 Bob 私钥](ctf-crypto-sidh-castryck-decru-key-recovery.md) | verified | high | 2026-12-13 |
| [Simon 型周期测量恢复隐藏周期：GF(2) 零空间求 80 bit 周期](ctf-crypto-simon-period-measurement-gf2-nullspace.md) | verified | high | 2026-11-06 |
| [SM3 链式单次签名伪造：按步长数组逐段收集其他消息的签名拼接目标签名](ctf-crypto-sm3-chain-ots-step-collision-forgery.md) | verified | high | 2026-11-07 |
| [ss0HURT：矩阵迭代自定义 hash 反解——z 分量泄漏 5^m，y 分量线性方程直接解出 m](ctf-crypto-custom-matrix-hash-invert-linear-recurrence.md) | verified | high | 2026-12-12 |
| [UDS 0x27 SecurityAccess 弱 seed-key 算法逆推：XOR/ROL/ADD 从 seed 计算 key](ctf-crypto-uds-securityaccess-seed-key-recovery.md) | verified | high | 2026-11-06 |
| [Wagner 广义生日求 SHA3-512 模素数 k-sum：8 路合并构造哈希碰撞过服务端校验](ctf-crypto-wagner-generalized-birthday-sha3-mod-collision.md) | verified | medium | 2026-11-07 |
| [WPA2-PSK 密钥推导 + CCMP 帧解密：PBKDF2-SHA1 4096 得 PMK，PRF-512（Pairwise key expansion）得 PTK 取 TK，按 QoS||SA||PN 构造 nonce 用 AES-CTR 解 802.11 密文帧取明文 challenge](ctf-crypto-wpa2-psk-pbkdf2-prf512-ptk-ccmp-aes-ctr-frame-decrypt.md) | verified | high | 2026-12-20 |
| [XOR 折叠 AES-ECB 块的自定义 keyed hash 可线性伪造：收集 128 个明密文块，GF(2) 高斯消元求子集异或等于目标 hash，再用 PKCS#7 填充块拼出碰撞输入登录管理员](ctf-crypto-xor-aes-ecb-block-fold-hash-linear-gaussian-elimination-forge.md) | verified | high | 2026-12-20 |
| [XSLT math:random() 时间种子可预测：Xalan 底层用 C rand() 且 srand(time)，同秒复现或 log 读值后立即构造输入](ctf-crypto-xalan-math-random-time-seed-predict.md) | verified | high | 2026-12-18 |
| [Z3 求解 6 字节输入的 128 位状态约束：模乘异或链的逆问题](ctf-crypto-z3-short-input-128bit-state-constraint.md) | verified | high | 2026-11-06 |
| [z3 解 262 位 BitVec 的模 m 线性同余组（a,b,c∈(2^256,2^257)）+ 扩展欧几里得 Bezout 系数：负指数取模逆后 p^s1·q^s2 mod M 还原 flag](ctf-crypto-z3-mod-linear-congruence-xgcd-pow-combination.md) | verified | low | 2026-12-20 |
| [ZIP 伪加密内藏 RSA 私钥：ZipCenOp 修复/清加密位解压后，用包内私钥 PEM 执行 openssl rsautl -decrypt 解出 flag](ctf-crypto-zip-pseudo-encryption-rsa-private-key-openssl-decrypt.md) | verified | high | 2026-12-20 |
| [三组 x_i=a_i·p+b_i·q 小系数 hint：LLL 求二阶关系 + Groebner 还原 a_i/b_i，再用 a2·x1−a1·x2 与 n 取 gcd 分解](ctf-crypto-rsa-three-linear-hints-lll-groebner-gcd.md) | verified | medium | 2026-12-13 |
| [两次维吉尼亚加密同一明文：差分周期恢复密钥流并解 flag](ctf-crypto-vigenere-two-ciphertext-differential-period.md) | verified | high | 2026-11-06 |
| [乱序超递增私钥背包：升序排序恢复超递增结构贪心求解，再按原下标把 0/1 位写回打乱前的顺序](ctf-crypto-shuffled-superincreasing-knapsack-reorder-decrypt.md) | draft | high | 2026-11-10 |
| [二维格解线性同余双小未知量：[[1,A],[0,M]] 约出 (x,y)，余数/偏移未知时再枚举收尾](ctf-crypto-lll-linear-congruence-two-small-unknowns-2d.md) | verified | high | 2026-11-09 |
| [仿射 LCG 迭代密钥协商：固定点变换把共享秘密化为 a^n，离散对数恢复迭代次数](ctf-crypto-lcg-affine-key-exchange-fixedpoint-discrete-log.md) | verified | high | 2026-12-13 |
| [低密度 0/1 子集和：[[2I, N·a],[1…1, N·S]] 格 LLL 约出 ±1 向量恢复选择位](ctf-crypto-subset-sum-low-density-lll-svp-recovery.md) | verified | high | 2026-12-11 |
| [光滑阶素数域离散对数：Pohlig-Hellman 逐因子子群求解 + CRT 合并（DH 私钥恢复）](ctf-crypto-pohlig-hellman-smooth-order-prime-dlp.md) | verified | high | 2026-11-11 |
| [公钥系数线性组合的 LLL 明文恢复与无校验私钥伪造](ctf-crypto-lll-public-key-linear-combination-forge-private-key.md) | verified | medium | 2026-11-07 |
| [六组模数两两共享素因子 + 同一明文被同一指数连乘两层：gcd 分解后必须按「后加密的先解」逆序解密（先 d_2 再 d_1）才能还原](ctf-crypto-rsa-shared-prime-double-encryption-reverse-order.md) | verified | high | 2026-11-09 |
| [共享秘密派生 next_prime 模数因子 + e=4 模素因子开四次方根 CRT 恢复明文](ctf-crypto-rsa-shared-secret-nextprime-factor-e4-root-crt.md) | verified | high | 2026-12-13 |
| [半直积群小阶共轭元：枚举 c 的阶后用 BSGS 解离散对数](ctf-crypto-semidirect-product-small-order-discrete-log.md) | verified | high | 2026-11-06 |
| [单字节种子递推流密码：已知明文前缀爆破 256 个种子](ctf-crypto-single-byte-seed-recurrence-stream-cipher-bruteforce.md) | verified | high | 2026-11-06 |
| [单表随机替换 + 明文打乱：已知明文字符多重集（打乱版 plain.txt）与 crypted.txt 按字频排序一一配对，代换还原整段明文](ctf-crypto-substitution-shuffled-plaintext-frequency-rank-mapping.md) | verified | high | 2026-12-20 |
| [变形 Shamir 线性组合份额：筛选随机填充系数矩阵秩亏的样本，用左核向量消去随机项后解线性方程组恢复秘密](ctf-crypto-deformed-shamir-linear-share-rank-deficiency-kernel-elimination.md) | verified | high | 2026-12-13 |
| [可调 AES 后门：构造 tweak 使每轮轮 tweak 抵消轮常数，单次选择明文恢复主密钥](ctf-crypto-tweakable-aes-round-constant-cancel-key-recovery.md) | verified | medium | 2026-11-10 |
| [周期 XOR 流密码（flag 作循环密钥 + 固定盐）：按密钥长度枚举 × 可打印字符集剪枝，英文频率相关性逐位恢复密钥](ctf-crypto-repeating-xor-keypool-frequency-correlation.md) | verified | high | 2026-12-15 |
| [四元代数 CSIDH 群作用合成：由 a1⋆O0、a2⋆O0 用 connect ideal 与 Z[√-p] 嵌入交换化，类 Diffie-Hellman 还原 (a1a2)⋆O0](ctf-crypto-csidh-quaternion-order-connect-ideal-combine.md) | verified | medium | 2026-12-11 |
| [四元数环离散对数：范数同态降维到素域后 BSGS，MD5(secret) 派生 AES 密钥](ctf-crypto-quaternion-norm-dlp-bsgs.md) | verified | medium | 2026-11-07 |
| [四轮 DES 非标准 S 盒线性密码分析：PL[19]⊕PR[9]⊕CL[9]⊕CR[19] 偏差猜 K4 子密钥恢复主密钥](ctf-crypto-4round-des-custom-sbox-linear-cryptanalysis.md) | verified | medium | 2026-11-10 |
| [多元对称方程消元：把 a³+b⁶ 与 ac 表示为 b 的多项式，降为单变量高次方程](ctf-crypto-multivariate-elimination-univariate-polynomial.md) | verified | high | 2026-11-06 |
| [多层 AES 串联且密钥空间小：已知明密文前后各半枚举取中间态交集的中间相遇攻击](ctf-crypto-multi-layer-aes-mitm-known-plaintext.md) | verified | high | 2026-12-13 |
| [多层 Base64 套娃剥壳后接栅栏换位：按总长因数枚举每栏字符数（2/4/5/10）暴力解出 flag](ctf-crypto-base64-nested-railfence-column-width-bruteforce.md) | verified | medium | 2026-12-17 |
| [多层古典编码链：摩斯码 → 十六进制 ASCII → 凯撒移位（按 flag 前缀定位）→ 2 轨栅栏解密](ctf-crypto-morse-hex-ascii-caesar-railfence-chain.md) | verified | high | 2026-12-17 |
| [多层编码链：Base58 → W 型栅栏（3 栏）→ ROT13](ctf-crypto-base58-wrailfence-rot13.md) | verified | high | 2026-11-07 |
| [多层自造加密逐层反解：2048-bit RSA 只加密 4 位十六进制 ASCII（0x10000 码本枚举）+ 256 字节块 XOR 链接 + 64 位 LCG 低字节流 + mod 251 乘 17 逆元](ctf-crypto-chained-rsa-small-codebook-block-xor-lcg-mod251-decode.md) | verified | medium | 2026-12-20 |
| [多底数幂 GCD 消元恢复模数 + discrete_log_lambda 小范围离散对数](ctf-crypto-multibase-power-gcd-modulus-lambda-dlp.md) | verified | high | 2026-11-11 |
| [多模数 RSA 广播变体：n_i=p_iq_i·k_i、c_i=m^e·(i+1) mod n_i，乘 (i+1) 的逆消因子后 CRT 合成 m^e，遍历未知小指数整数开根](ctf-crypto-rsa-multimodulus-scaled-crt-small-exponent-root.md) | verified | high | 2026-12-10 |
| [多组未知系数的 a_i·p + b_i·q 提示：把 hints 放大后拼单位阵做两轮 LLL 找整数关系，再用关系系数构造 a1·c2−a2·c1 与 n 取 gcd 分解](ctf-crypto-rsa-unknown-coefficient-linear-hints-lattice-gcd.md) | verified | medium | 2026-12-13 |
| [多维子集和：同一 0/1 向量满足多组背包和时 BKZ 约出共享位向量](ctf-crypto-multidimensional-subset-sum-bkz-recovery.md) | verified | medium | 2026-12-11 |
| [多项式求值 oracle 取 x=2^7 按 7 位分段直接读出 ASCII 系数，再用等值校验 oracle 还原乱序索引](ctf-crypto-polynomial-eval-oracle-base128-coeff-extraction.md) | verified | high | 2026-12-11 |
| [大整数左移 k 位后的十进制低位还原：分解 10^n=2^n·5^n，消去 2 幂后在 5^n 下求逆恢复明文](ctf-crypto-shifted-suffix-mod10n-crt-recover-plaintext.md) | verified | high | 2026-12-10 |
| [天书 + 与佛论禅双层中文编码：64 符号 base64 变体与 128 字表高位标志，套 CryptoJS EVP_BytesToKey AES](ctf-crypto-tianshu-foshuo-double-layer-cryptojs-evp-bytes-to-key.md) | verified | high | 2026-11-06 |
| [字符重复 + AES-ECB 块循环移位异或：已知前缀逐字符唯一推出 flag](ctf-crypto-aes-ecb-duplicated-char-circular-xor.md) | verified | high | 2026-11-06 |
| [字节型 LFSR 反馈掩码即 flag 位、新字节被随机右移 1~3 位后泄露：丢弃 MSB 侧置零填充位按位平面建 GF(2) 递推方程直接解出掩码](ctf-crypto-bytewise-lfsr-truncated-shift-mask-flag-recovery.md) | verified | high | 2026-12-13 |
| [字节移位异或 f(x)=x⊕(x 右移一位最高位补 1) 的逐位求逆：移位首恒为 1，从 MSB 到 LSB 依次 x_i=f_i⊕x_{i-1} 恢复；再逆 ⌽⊖10⊖ 矩阵变换与 20×16 重塑还原 ASCII](ctf-crypto-shift-xor-right-shift-leading-one-bitwise-inverse.md) | verified | high | 2026-12-20 |
| [定宽 2^k 槽随机系数线性编码：槽内无进位，逐段剥离枚举并用字符集约束还原明文](ctf-crypto-fixed-width-slot-linear-encoding-segment-brute.md) | verified | high | 2026-12-13 |
| [对小模数取余泄露转 HNP：res=(t·m mod p) mod q，乘 q⁻¹ 把商变误差后用 LLL 恢复 m](ctf-crypto-hnp-small-modulus-residue-quotient-leak.md) | verified | high | 2026-12-13 |
| [小模数离散对数 + CRT 枚举真通道：从 18 条投影中恢复隐藏整数 x](ctf-crypto-small-discrete-log-crt-channel-selection.md) | verified | high | 2026-11-06 |
| [小误差 LWE 多方程：qI/A 构造格用 Babai 最近向量恢复 s，再按 65537 进制还原明文](ctf-crypto-lwe-small-error-babai-cvp-mixed-radix-flag.md) | verified | high | 2026-12-13 |
| [已知 x+x⁻¹ mod M 求 x^n+x⁻ⁿ：Chebyshev/Lucas 型递推 X_{a+b}=X_aX_b−X_{|a−b|} 与记忆化快速计算](ctf-crypto-power-reciprocal-recurrence-chebyshev.md) | verified | high | 2026-12-13 |
| [已知格式前后缀的子集和：CVP 格约减恢复 64 位二进制明文](ctf-crypto-subset-sum-known-prefix-lll-cvp.md) | verified | high | 2026-11-08 |
| [已知格式前缀的 SHA1 哈希离线爆破：40 位 SHA1 + 11 位手机号前 3 位，枚举后 8 位数字命中即得完整号码](ctf-crypto-known-format-prefix-sha1-offline-brute.md) | verified | high | 2026-11-07 |
| [带 1/3 结构化噪声的线性码加密已知明文攻击：每 3 bit 翻 1 bit，枚举 3^16 噪声掩码求逆矩阵恢复 48bit 密钥](ctf-crypto-code-based-noisy-linear-known-plaintext-noise-mask-bruteforce.md) | verified | high | 2026-12-18 |
| [幂塔模合数：三因子分解 + 欧拉降幂逐素数求值 + CRT 后 XOR 解明文](ctf-crypto-power-tower-composite-modulus-crt.md) | verified | high | 2026-11-06 |
| [异或密钥流重用：已知一段明文恢复另一段密文（two-time pad）](ctf-crypto-xor-keystream-reuse-known-plaintext.md) | verified | high | 2026-11-06 |
| [截断哈希碰撞：输入空间仅 26^3 时全量预计算 Floyd 判圈的 m0→m1 碰撞对字典，按服务端 m0 反查提交](ctf-crypto-truncated-hash-small-space-collision-dictionary.md) | verified | high | 2026-12-14 |
| [批量 RSA 模数两两 gcd：共享素因子直接分解并恢复明文](ctf-crypto-rsa-shared-prime-batch-gcd.md) | verified | high | 2026-11-06 |
| [折叠输出 LFSR 流密码未知 mask 与 key：已知明文前缀爆破 8 位有效 mask，回填位逐位分支按可打印字符剪枝解密](ctf-crypto-lfsr-folded-output-unknown-mask-key-known-plaintext.md) | verified | high | 2026-12-19 |
| [指数级枚举定义的密钥参数：用有限状态动态规划替代 2^l 循环精确计数](ctf-crypto-exponential-count-dp-automaton-key.md) | verified | high | 2026-12-13 |
| [挑战响应认证的 XOR 折叠校验：8 字节比较降为单字节，1/256 概率通过](ctf-crypto-challenge-response-xor-fold-checksum-1in256.md) | verified | high | 2026-11-06 |
| [摩斯码伪装字符还原：。→空格、o→点、0→划 预处理后按摩斯表解码（结果转小写）](ctf-crypto-morse-disguised-lookalike-symbol-replace.md) | verified | high | 2026-12-20 |
| [明密文异或得提示文本 + 大写字母 THEKEYIV 是诱饵：md5(整段提示) 的 hexdigest 作 AES-256-ECB 密钥解密 base64 密文](ctf-crypto-xor-hint-md5-hexdigest-aes-ecb-key.md) | verified | medium | 2026-12-20 |
| [椭圆曲线点提交服务只校验 X == c*P + d*Q 与同 groupID 数量阈值：P、Q 参数公开时离线批量生成 201 个合法 (c,d,cP+dQ) 同组提交，直接越过阈值拿 flag](ctf-crypto-ec-point-formula-public-params-threshold-batch.md) | verified | high | 2026-12-20 |
| [模 2^k 离散对数：底数取奇数即落在单位群，群阶 2^(k−1) 完全光滑，sympy/sage discrete_log 直接解出指数还原消息](ctf-crypto-dlp-mod-two-power-unit-group-discrete-log.md) | verified | high | 2026-12-13 |
| [模乘分组加密 + 每块密钥递减：已知 flag 前缀爆破 2 字节恢复首块密钥，再按 key-i*step 逐块解密](ctf-crypto-multiplicative-mod-block-cipher-decrement-key-known-prefix.md) | verified | high | 2026-12-13 |
| [模逆隐藏数：data = t·m⁻¹ mod g，2×2 格配平缩放恢复短 t 与明文 m](ctf-crypto-lll-modular-inverse-small-multiplier.md) | verified | high | 2026-11-08 |
| [环卷积线性系统恢复稀疏向量：F_65537[x]/(x^70+1) 上的 NTRU 类方程](ctf-crypto-ring-convolution-linear-system-sparse-vector.md) | verified | high | 2026-11-06 |
| [用 Hamming 距离线性约束 + 整数规划恢复 256 位密钥：浮点泄露 + SHA-256 哈希对](ctf-crypto-hamming-distance-linear-program-secret-recovery.md) | verified | high | 2026-11-07 |
| [相邻三字节求和 mod 256 自定义编码的链式还原：已知前缀给两个种子，逐字符由密文唯一推出下一明文](ctf-crypto-neighbor-sum-mod256-chain-recovery.md) | verified | high | 2026-12-10 |
| [稀疏分组指纹覆盖 + meet-in-the-middle：从 7 组告警恢复 14 列异或路径](ctf-crypto-sparse-group-fingerprint-mitm-xor-path.md) | verified | high | 2026-11-06 |
| [稀疏错误线性系统：校验矩阵枚举 4 个错误位置并恢复单项式向量](ctf-crypto-sparse-error-linear-system-nullspace-enumeration.md) | verified | high | 2026-11-06 |
| [类 Dilithium 签名缺少误差项：t = A·s 精确线性方程组在 Z_q 上直接解出私钥](ctf-crypto-dilithium-like-exact-t-as-linear-system-secret-recovery.md) | verified | high | 2026-11-06 |
| [类双峰（TwinPeaks）6 轮 Feistel 变体的选择明文插值攻击：f/finv 共轭换元 + S(ay2)=ay3⊕ax1 构造 S 值 oracle，7 次加密还原 secret](ctf-crypto-obscured-twinpeaks-conjugate-7query-interpolation-attack.md) | verified | medium | 2026-12-15 |
| [线性内积 challenge-response 认证的抓包密钥恢复：39 条等式解 40 元一次方程组（Sage solve_right 特解）](ctf-crypto-inner-product-challenge-response-linear-system-key-recovery.md) | verified | low | 2026-12-18 |
| [线性模哈希碰撞：把 Σ(2g)^{i-k}g·e_k≡0 mod N 转成 [E|R;0|N] 格，LLL 求短差分向量](ctf-crypto-linear-hash-collision-lll.md) | verified | high | 2026-11-06 |
| [结构化素数 p=s²+s+3 与椭圆曲线阶泄露：模平方根枚举 t 恢复 p 并解 AES-CTR](ctf-crypto-structured-prime-squares-plus-s-tonelli-aes-ctr.md) | verified | high | 2026-11-07 |
| [维吉尼亚 + 凯撒复合密码：数字位凯撒 +5、字母位维吉尼亚，密钥计数器覆盖整串而非仅花括号内](ctf-crypto-vigenere-caesar-digit-letter-branch-counter-scope.md) | verified | high | 2026-11-06 |
| [置换群三轮非交换加密 (x,y)→(y, x·k⁻¹·y·k)：由两组明密文对推出 k·A=B·k（A=x⁻¹·y3，B=y·x3），用不动点 i=B[i] 定种子 k[29]=58，再按 A[k[i]]=k[B[i]] 链式还原密钥置换 k](ctf-crypto-permutation-group-two-pairs-fixed-point-key-recovery.md) | verified | medium | 2026-12-16 |
| [自参考密钥分组密码：先逆可逆混合层取回密钥，再解 TEA 变体](ctf-crypto-self-referential-key-tea-variant.md) | verified | medium | 2026-11-06 |
| [自反馈密钥流（autokey）XOR 流密码恢复：密钥流 = 未知串 md5 前缀（32 字节）+ 已加密明文本身，c[i]=p[i]^p[i-32]，已知明文尾部按 32 步长向后递推还原全文](ctf-crypto-autokey-xor-stream-md5-prefix-known-tail-backward-recovery.md) | verified | medium | 2026-12-20 |
| [自定义 4 位字符表编码的还原（每位十六进制 → 表内一个字符）+ 认出「连续 MD5(1)/MD5(2)/MD5(3)…」十六进制串作为钥匙，再处理 U2FsdGVkX1 开头的 OpenSSL Salted__ 密文](ctf-crypto-nibble-charmap-hex-md5-sequence-openssl-salted.md) | verified | high | 2026-11-09 |
| [自定义 AE 模式均一 XOR 篡改 + unpad 长度 oracle：对 IV 与全部密文块同一偏移翻转同一 Δ，所有明文块同位置同翻而末尾明文块==IV 的 MAC 校验仍通过；借服务端 a==b 等式 oracle 先伪造命令明文换 flag 密文，再逐字节爆破 flag](ctf-crypto-custom-ae-uniform-xor-mac-malleability-unpad-oracle.md) | verified | high | 2026-12-20 |
| [自定义 Base64 字母表含重复字符：密文字符多义，按 4 字符块枚举候选索引并用字符集过滤还原](ctf-crypto-custom-base64-duplicate-char-ambiguity-bruteforce.md) | verified | high | 2026-12-13 |
| [自定义 Base64 字符集还原：AA+X 探测第 4 字符反推 64 字符索引表](ctf-crypto-custom-base64-charset-oracle-recovery.md) | verified | high | 2026-11-07 |
| [自定义 Feistel（L'=R, R'=R^L^K）已知明文对攻击：两段密文异或消去轮密钥，差分 3 轮周期 ΔR6=ΔR0，恢复另一段明文](ctf-crypto-feistel-two-ciphertext-xor-key-cancel-period3-recover.md) | verified | medium | 2026-12-20 |
| [自定义 S 盒分组密码 unpad 只按末字节切片且不验填充：追加到 256 字节免填充控末字节截断状态，再用加密预言机从尾到头逐字节密文比对爆破 flag](ctf-crypto-custom-sbox-unpad-lastbyte-truncate-append-encrypt-oracle-bruteforce.md) | verified | medium | 2026-12-20 |
| [自定义位运算分组密码：已知明文块时用 Z3 位向量约束解轮密钥并求 S 逆](ctf-crypto-custom-bitcipher-known-plaintext-z3-key.md) | verified | medium | 2026-12-13 |
| [自定义分组密码 key 高位已知：已知明文头爆破剩余 20bit 恢复密钥](ctf-crypto-custom-block-cipher-partial-key-known-plaintext-bruteforce.md) | verified | high | 2026-12-13 |
| [自定义分组密码轮密钥内存取证：利用轮密钥递推关系定位任意一轮，反推密钥扩展还原主密钥并解密](ctf-crypto-custom-block-cipher-roundkey-memory-recovery.md) | verified | high | 2026-11-16 |
| [自定义双反馈分组模式可延展构造 iv‖(iv⊕x)‖iv：解密恒等于 iv⊕AES.decrypt(x) 且 MAC 自洽，明文相等 oracle 逐字节恢复 D(x)](ctf-crypto-custom-two-feedback-mode-malleability-equality-oracle.md) | verified | medium | 2026-12-20 |
| [超递增背包密码（Merkle-Hellman）解密：密文乘 n 的模逆元还原 W 后，从最大项倒序贪心还原 0/1 明文](ctf-crypto-superincreasing-knapsack-merkle-hellman-decrypt.md) | draft | high | 2026-11-10 |
| [近似 GCD（AGCD）SDA 格攻击：x_i=pq_i+e_i 用小误差差分构造短向量恢复 p](ctf-crypto-agcd-sda-lattice-small-error-recovery.md) | verified | high | 2026-11-06 |
| [重复 CRC32 超大次数循环用状态周期化简：鸽巢原理求周期后对大指数取模](ctf-crypto-crc32-repeated-hash-cycle-period-reduction.md) | verified | high | 2026-12-14 |
| [重复 XOR 密钥恢复：Base32 密文已知前缀反推 4 字节 key，加密 oracle 全零明文直接泄露 key](ctf-crypto-repeating-xor-key-known-plaintext-oracle.md) | verified | high | 2026-11-06 |
| [非互素模数广义 CRT：逐对 gcdext+lcm 合并余数，解同余类按 Lcm 周期枚举匹配哈希前缀](ctf-crypto-noncoprime-crt-lcm-class-hash-prefix-enumeration.md) | verified | high | 2026-12-13 |
| [黑盒加密选择明文建表：构造非线性输入让密文保持一一映射，再查表解 flag](ctf-crypto-blackbox-chosen-input-mapping.md) | verified | medium | 2026-11-06 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
