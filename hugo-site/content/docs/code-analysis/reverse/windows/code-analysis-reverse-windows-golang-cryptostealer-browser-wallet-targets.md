---
id: code-analysis-reverse-windows-golang-cryptostealer-browser-wallet-targets
title: Go 窃密木马 CryptoStealer 目标清单：19 条浏览器 User Data 路径、Chrome credit_cards/autofill_profiles SQL、桌面 TXT 与 Electrum/Exodus/Bitcoin 钱包，ZIP 上传 landing.php
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: golang-cryptostealer-browser-sqlite-wallet-targets
tags:
- windows
- go
- malware-analysis
- stealer
- credential
- browser
- crypto-wallet
- sqlite
- reverse
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-18'
verification:
  verified_by: V1362
  verified_at: '2026-12-18T14:31:21+08:00'
  notes: 已对照 content.md 全文核对：原文列出 19 条浏览器 User Data 路径、5 条 SQL（credit_cards/autofill_profiles/autofill_profile_emails/autofill_profile_phone/autofill_profile_names）、桌面 TXT 复制到 %APPDATA%、钱包与 Telegram 路径（Electrum/Exodus/Ethereum/Bitcoin 等 wallet.dat/keystore）、zip 上传 C&C cu23880.tmweb.ru/landing.php，均与卡片一致；已修正卡片：标题/正文浏览器数量“18 个”改为原文 19 条路径、删除原文没有的 QQ、去掉原文未明写的 POST 与“伪装游戏外挂”推断表述；原文图片为外链未下载（img 目录为空），图片未能逐张核对；原文未写受影响版本，无 CVE；dedup 首位 azorult 目标清单卡 related 0.88 非同样本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-golang-cryptostealer-browser-wallet-targets/
draft: false
kb_aliases:
- Trojan.CryptoStealer.Go
- Go 窃密木马
- 浏览器信用卡 SQL 窃取
- credit_cards autofill_profiles SQL
- 加密货币钱包路径窃取
- HyperCheats.exe
---

## 一句话结论

Malwarebytes 命名的 `Trojan.CryptoStealer.Go`（样本伪装为 HyperCheats.exe，UPX 打包、Go 1.2 编译）遍历原文列举的 19 条浏览器 User Data 路径（Uran/Amigo/Torch/Chromium/Nichrome/Chrome/360Browser/Maxthon3/Comodo/Comodo Dragon/CocCoc/Vivaldi/Opera/Kometa/Sputnik/Google (x86) Chrome/Orbitum/Yandex/K-Melon 等），用 SQLite 查询 `credit_cards`、`autofill_profiles*` 等窃取信用卡/自动填充/邮箱电话姓名数据，收集桌面 TXT 与 Electrum/Exodus/Bitcoin/Ethereum 等钱包文件、Telegram 注册表路径，zip 打包后上传到 C&C（`cu23880.tmweb.ru/landing.php`）。

## 原理

- Chrome 系浏览器把信用卡、自动填充与 Cookie 存在 SQLite 数据库（Login Data / Web Data / Cookies）中；样本用静态链接的 go-sqlite3 直接打开读取：
  - `select name_on_card, expiration_month, expiration_year, card_number_encrypted, billing_address_id FROM credit_cards`
  - `select * FROM autofill_profiles`
  - `select email FROM autofill_profile_emails`
  - `select number FROM autofill_profile_phone`
  - `select first_name, middle_name, last_name, full_name FROM autofill_profile_names`
- 浏览器路径枚举：`%LocalAppData%\<浏览器>\User Data\` 等（列表含 Yandex——在俄罗斯常用——以及 Uran、Amigo、Torch、Nichrome、360Browser、Maxthon3、Comodo/Dragon、CocCoc、Vivaldi、Kometa、Sputnik、Orbitum、K-Melon、Google (x86) Chrome 等）。
- 桌面文件收集：搜索 `C:\Users\<user>\Desktop\*` 及子目录的 TXT 文件，复制到 `%APPDATA%` 下新建目录。
- 钱包与通讯软件路径（部分以 base64 字符串存储）：`\AppData\Roaming\Electrum\wallets\default_wallet`、`\AppData\Roaming\Exodus\seed.seco`、`\AppData\Roaming\Ethereum\keystore`、`\AppData\Roaming\Bitcoin\wallet.dat`、BBQCoin/Franko/IOCoin/Ixcoin/Mincoin/YACoin/Zcash/devcoin 的 `wallet.dat`，以及 `Software\Classes\tdesktop.tg\shell\open\command`（Telegram）。
- 行为链：`os.Mkdir` 建目录 → `runtime.newproc` 起 goroutine 并行搜文件/SQLite 查询 → zip 打包 → HTTP 上传 `cu23880.tmweb.ru/landing.php`。
- 为什么要针对这些：浏览器 SQLite 里的 credit_cards/autofill 是明文/可解密的高价值数据；钱包文件（wallet.dat/keystore/seed）可直接掌控加密货币；TXT 桌面文件常含口令与助记词。

## 触发条件

- 用户运行该 Go 程序（HyperCheats.rar → HyperCheats.exe，文件名伪装为作弊工具样式）。
- 目标 Windows 机器有 Chromium 系浏览器、加密货币钱包或桌面 TXT 文件。
- 能出网访问 C&C 的 landing.php。

## 利用步骤

1. 运行 HyperCheats.exe（UPX 壳），进程在主目录创建收集目录（os.Mkdir）。
2. goroutine 遍历浏览器 User Data 目录，SQLite 查 credit_cards/autofill_profiles* 等表。
3. 复制桌面 TXT（含子目录）到 %APPDATA% 下目录；读取钱包/Telegram 路径。
4. 全部数据 zip 压缩后上传到 C&C `cu23880.tmweb.ru/landing.php`。
5. 分析侧：按 SQL/路径字符串做特征匹配定位同族样本。

## PoC

```sql
-- 样本内嵌 SQL（Go 字符串块按 offset/len 取出）
select name_on_card, expiration_month, expiration_year, card_number_encrypted, billing_address_id FROM credit_cards;
select * FROM autofill_profiles;
select email FROM autofill_profile_emails;
select number FROM autofill_profile_phone;
select first_name, middle_name, last_name, full_name FROM autofill_profile_names;
```

```text
# 目标路径示例（base64 字符串解码后）
Software\Classes\tdesktop.tg\shell\open\command
\AppData\Local\Yandex\YandexBrowser\User Data\
\AppData\Roaming\Electrum\wallets\default_wallet
\AppData\Roaming\Exodus\seed.seco
\AppData\Roaming\Bitcoin\wallet.dat
```

## 变体与关联

- 同族“窃密目标清单”卡：[[code-analysis-reverse-windows-azorult-stealer-config-target-list]]（AZORult 32 个 Chromium 浏览器 + Firefox NSS + 钱包）。
- 分析流程见关联卡（Go 恶意样本逆向：UPX + IDAGolangHelper）。
- 关联：浏览器凭据解密/离线提取 [[pentest-privilege-escalation-chromium-v10-dpapi-credential-decrypt]]、[[defense-forensics-chromium-artifact-offline-decrypt]]。
- 变体：同类窃密软件（Evrial、PredatorTheThief、Vidar）也把数据 zip 上传 C&C；家族归属仅凭行为相似不足以证明。

## 检测与防御

- 检测：进程访问多个浏览器 `User Data` 目录与 SQLite 文件；新增 `%APPDATA%` 收集目录与 zip；桌面前往 %APPDATA% 的 TXT 复制；网络侧 `landing.php` 上传；YARA/字符串特征（credit_cards 查询串、钱包路径、cu23880.tmweb.ru）；样本 UPX + Go 特征。
- 防御：最小权限、限制浏览器配置目录读取（EDR）、AppLocker 阻止未知 exe；C&C 封禁与 IOC 检测；及时轮换受影响信用卡/钱包资产。
