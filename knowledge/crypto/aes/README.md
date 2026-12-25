# AES

## 这层是什么

模式误用、IV、padding oracle、侧信道。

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
| [AES 密钥仅缺少量字节：已知前缀 + 24 位后缀爆破解密](crypto-aes-partial-key-suffix-bruteforce.md) | verified | high | 2026-11-06 |
| [AES-128-ECB 选择明文逐字节恢复 salt：LFI 读 PHP Session 文件把 encryptData(用户名+salt) 的十六进制密文当 oracle，改用户名比对首块密文猜出 16 字节 salt，再伪造 sha256(admin+salt) 的 _role Cookie 提权](crypto-aes-ecb-byte-at-a-time-salt-recovery-session-lfi-role-cookie-forge.md) | verified | high | 2026-12-21 |
| [AES-CBC padding oracle 反向当加密机：逐块反推中间值，构造解密为任意指定明文的密文（PadBuster 原理）](crypto-aes-cbc-padding-oracle-arbitrary-plaintext-encryption.md) | verified | high | 2026-12-14 |
| [AES-CBC 填充预言机：证书校验服务用两种错误响应逐字节恢复密文](crypto-aes-cbc-padding-oracle-certificate-service.md) | verified | high | 2026-11-06 |
| [AES-CBC 服务的 pad/unpad 长度操纵：设置尾部字节可让 flag 缩短或加长，截断 1 字节后枚举追加字节比较密文，逐字节向前爆破出完整 flag](crypto-aes-pad-unpad-length-oracle-ciphertext-compare-byte-bruteforce.md) | verified | low | 2026-12-20 |
| [AES-CBC 选择明文加密预言机伪造目标明文：IV 可预测/可控与弱填充约束下的密文块拼接](crypto-aes-cbc-encryption-oracle-iv-control-plaintext-forgery.md) | verified | high | 2026-12-13 |
| [AES-CFB 加密 token 的比特翻转 + NUL 截断伪造：把 admim 改成 admin、让密码段被 \x00 截成 123456 登录管理员](crypto-aes-cfb-token-bitflip-null-truncate-admin-forge.md) | verified | high | 2026-12-13 |
| [AES-CFB 已知明文密文伪造：改写 Shadowsocks 首块密文让服务端连接攻击者指定地址](crypto-aes-cfb-known-plaintext-ciphertext-forgery-shadowsocks-redirect.md) | verified | medium | 2026-11-17 |
| [AES-CTR 无完整性校验的已知明文 keystream 伪造：用等长可控明文/密文对伪造恶意序列化数据密文](crypto-aes-ctr-keystream-known-plaintext-ciphertext-forgery.md) | verified | high | 2026-12-10 |
| [AES-ECB 分块独立拼接：两次注册截取末块作为 auth cookie 伪造 admin 登录](crypto-aes-ecb-block-splice-admin-cookie-forgery.md) | verified | high | 2026-12-09 |
| [AES-ECB 字节恢复 Oracle：可控前缀 + 固定隐藏后缀逐字节还原水印](crypto-aes-ecb-byte-at-a-time-hidden-suffix-oracle.md) | verified | high | 2026-11-06 |
| [AES-GCM nonce 复用：同 key/nonce 两段密文异或恢复目标明文](crypto-aes-gcm-nonce-reuse-keystream-xor.md) | verified | high | 2026-11-06 |
| [AES-OFB 已知明文-密文对异或出 keystream 伪造等长新明文；明文不可猜时先用 RSA 低指数线性填充广播攻击（Coppersmith）从三份密文恢复明文](crypto-aes-ofb-known-plaintext-keystream-forgery-rsa-broadcast-recover.md) | verified | medium | 2026-12-15 |
| [KMS 固定 nonce AES-CTR：import_dek(全零) 泄露 keystream 还原被包装 DEK](crypto-aes-ctr-fixed-nonce-keystream-dek-unwrap.md) | verified | high | 2026-11-06 |
| [PHP AES-256-CBC 数据库文件加密的弱密钥：md5(日期) 作 key、sha256 常量前 16 字节作固定 IV，可按日期枚举还原](crypto-aes-date-md5-fixed-iv-db-file-encryption.md) | verified | high | 2026-11-10 |
| [三重 AES-CBC + sha256(3 字符) 密钥穷举：PKCS7 与 UUID 格式剪枝恢复 flag](crypto-aes-short-password-sha256-triple-cbc-bruteforce.md) | verified | medium | 2026-11-07 |
| [二进制内固定 key/明文的 AES-128 ECB 识别与密文复现](crypto-aes-fixed-key-ecb-ciphertext-reproduce.md) | verified | high | 2026-11-05 |
| [固定 salt/IV + PBKDF2(uid) 派生 AES key：批量还原脱敏数据](crypto-aes-pbkdf2-uid-fixed-salt-iv-mask-decrypt.md) | verified | high | 2026-11-06 |
| [复现自建 KDF 解 AES-128-CBC 数据库密文：md5(pass+saltseed/IVseed) 作 salt/IV、SHA-256 迭代 10000 派生 key](crypto-aes-custom-kdf-md5-salt-iv-sha256-iter-db-decrypt.md) | verified | high | 2026-11-09 |
| [已知 AES-CBC KEY/IV 的明文条件伪造：按约束构造明文再加密通过校验](crypto-aes-cbc-known-key-constraint-plaintext-forgery.md) | verified | high | 2026-11-06 |
| [硬件加密 USB 盘使用 AES-ECB：相同 16 字节明文生成相同密文，密文保留数据模式](crypto-aes-hardware-encrypted-usb-ecb-pattern-leak.md) | verified | high | 2026-11-11 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
