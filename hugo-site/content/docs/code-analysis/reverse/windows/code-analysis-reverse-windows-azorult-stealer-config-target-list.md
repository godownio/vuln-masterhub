---
id: code-analysis-reverse-windows-azorult-stealer-config-target-list
title: AZORult 变种 C2 下发配置解析：窃密目标覆盖 Firefox/Thunderbird NSS 登录、32 个 Chromium 系浏览器密码/Cookie/自动填充/信用卡、IE/Edge、Outlook、FileZilla、Windows Vault 与 Electrum/Exodus 等钱包
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: azorult-stealer-config-browser-wallet-mail-credential-targets
tags:
- windows
- malware-analysis
- azorult
- stealer
- credential
- browser
- crypto-wallet
- config
- reverse
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1356
  verified_at: '2026-12-17T10:56:47+08:00'
  notes: 已对照原文配置清单逐项核对：Firefox/Thunderbird NSS（PK11_*、logins.json、cookies.sqlite/formhistory.sqlite）、Chromium 系 32 个浏览器名称/User Data 路径与 SQL、IE/Edge Cookie 与 IntelliForms\Storage2、Outlook Profiles、FileZilla recentservers.xml、vaultcli（CLSID）、Electrum/Ethereum/Exodus/Jaxx/MultiBitHD/Bitcoin-Qt 等钱包及 Psi+ 均与原文一致；本次核对已将原文实为 32 个的 Chromium 系浏览器数量由 35+ 更正为 32；无 CVE/版本。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-azorult-stealer-config-target-list/
draft: false
kb_aliases:
- AZORult 配置
- AZORult 窃密目标
- AZORult C2 配置解析
- 浏览器凭据 加密货币钱包 窃密清单
- 32 个 Chromium 系浏览器窃密
- NSS PK11SDR_Decrypt 窃密
- FileZilla recentservers.xml 窃取
---

## 一句话结论

AZORult 变种从 C2（`ssl.admin.itybuy.it`）收到一份明文配置，明确列出其窃密目标：Firefox/Thunderbird（通过 nss3.dll 的 `PK11_*` API 解密 `logins.json`、读 `cookies.sqlite`/`formhistory.sqlite`）、30 多个 Chromium 系浏览器（Login Data/Web Data 的 login、cookie、autofill、credit_cards SQL 查询）、IE/Edge Cookie 与 IntelliForms\Storage2、Outlook 邮件配置、FileZilla `recentservers.xml`、Windows Vault（vaultcli.dll）、以及 Electrum/Ethereum/Exodus/Jaxx/MultiBitHD/Bitcoin-Qt 等加密货币钱包与 Psi+ 配置——是识别该 stealer 家族与评估失窃范围的关键指纹。

## 原理

- 动态分析期间 `RuntimeBroker5.exe` 从 AZORult C2 收到一份配置文件，从运行中的恶意软件中提取并解码，内容即 stealer 的“工作清单”（图内配置）。配置多次引用浏览器 Cookie 与 CryptoWallets，据此确认其是 AZORult 的变化版本。
- **Firefox / Thunderbird（NSS）**：注册表 `SOFTWARE\Wow6432Node\Mozilla\Mozilla Firefox\`、`SOFTWARE\Mozilla\Mozilla Firefox`、`SOFTWARE\Clients\StartMenuInternet\FIREFOX.EXE\shell\open\command`、`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe`、`%appdata%\Mozilla\Firefox\Profiles\`、Thunderbird 同理；加载 `nss3.dll`，调用 `NSS_Init`、`PK11_GetInternalKeySlot`、`PK11_Authenticate`、`PK11SDR_Decrypt`、`NSS_Shutdown`、`PK11_FreeSlot` 解密 `logins.json` 中的 `encryptedUsername`/`encryptedPassword`；SQL：`SELECT host, path, isSecure, expiry, name, value FROM moz_cookies`、`SELECT fieldname, value FROM moz_formhistory`；同样覆盖 Waterfox、Comodo IceDragon、Cyberfox、Pale Moon（`%appdata%\Moonchild Productions\Pale Moon\Profiles\`）。
- **Chromium 系**：32 个浏览器名称/User Data 路径——GoogleChrome、GoogleChrome64、InternetMailRu、YandexBrowser、ComodoDragon、Amigo、Orbitum、Bromium、Chromium、Nichrome、RockMelt、360Browser、Vivaldi、Opera、GoBrowser、Sputnik、Kometa、Uran、QIPSurf、Epic、Brave、CocCoc、CentBrowser、7Star、ElementsBrowser、TorBro、Suhba、SaferBrowser、Mustang、Superbird、Chedot、Torch 等；读取 `Login Data`、`Web Data`，SQL：`SELECT origin_url, username_value, password_value FROM logins`、`SELECT host_key, name, encrypted_value, value, path, secure, (expires_utc/1000000)-11644473600 FROM cookies`、`SELECT name, value FROM autofill`、`SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted value FROM credit_cards`。
- **IE / Edge**：`%APPDATA%\Microsoft\Windows\Cookies\`（含 Low）、`%LOCALAPPDATA%\Microsoft\Windows\INetCache\`、`%LOCALAPPDATA%\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC\...Cookies\` 多处 Edge Cookie 路径；注册表 `Software\Microsoft\Internet Explorer\IntelliForms\Storage2`（IE 自动完成凭据）；输出 `CookieList.txt`、`Browsers\AutoComplete`。
- **邮件客户端**：`Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook`、`Software\Microsoft\Office\15.0\Outlook\Profiles\Outlook`（及 16.0），POP3/IMAP/SMTP/HTTP 配置。
- **FileZilla**：`%APPDATA%\filezilla\recentservers.xml`，解析 `<RecentServers>`/`<Server>`/`<Host>`/`<Port>`/`<User>`/`<Pass>`（含 `<Pass encoding="base64">`）。
- **Windows Vault**：`ole32.dll` 的 `CLSIDFromString` + `vaultcli.dll` 的 `VaultOpenVault`/`VaultEnumerateItems`/`VaultGetItem`（CLSID `{4BF4C442-9B8A-41A0-B380-DD4A704DDB28}`、`{3CCD5499-87A8-4B10-A215-608888DD3B55}`）。
- **加密货币钱包**：Electrum/Electrum-LTC/ElectrumG/Electrum-btcp（`%appdata%\Electrum*\wallets\`）、`%APPDATA%\Ethereum\keystore\`、Exodus（`*.json,*.seco`）、Jaxx Local Storage、MultiBitHD（`mbhd.wallet.aes` 等）、`wallet.dat`、`electrum.dat`、monero-core（`wallet_path`）、Bitcoin-Qt/BitcoinGold/BitCore/Litecoin/BitcoinABC-Qt 数据目录、Exodus Eden。
- **其他**：Psi+/Psi（`%Appdata%\Psi+\profiles\` 的 `<roster-cache>`/`<jid>`/`<password>`）、sqlite3 系列 API（`sqlite3_open`/`prepare_v2`/`step`/`column_text` 等）用于读取各 sqlite 文件。

## 触发条件

- 主机已感染 AZORult（或如本样本的 RuntimeBroker5.exe 等 AZORult 变种）且 C2 可达，能够下发配置并回传窃密结果。
- 受害者主机上存在上述浏览器/钱包/邮件客户端/凭据存储。

## 利用步骤

样本窃密流程（分析视角）：

1. 从 C2 获取配置（本样本为明文清单）。
2. 按配置枚举浏览器/钱包/邮件/etc. 路径与注册表，读取 `logins.json`、`Login Data`、`Web Data`、`cookies.sqlite`、`formhistory.sqlite`、`recentservers.xml`、钱包文件等。
3. 用 NSS（`PK11SDR_Decrypt`）等解密加密凭据；SQL 查询提取用户名/密码/Cookie/自动填充/信用卡。
4. 调用 Windows Vault API 导出保存的凭据；收集后回传 C2。
5. 分析/防御侧可据这份配置清单反推失窃面（例如某浏览器被列入就要按该清单排查）。

## PoC

无独立 PoC（原文为从样本提取的 C2 配置）。关键 SQL 与 API 样本：

```text
SELECT origin_url, username_value, password_value FROM logins
SELECT host_key, name, encrypted_value, value, path, secure, (expires_utc/1000000)-11644473600 FROM cookies
SELECT name, value FROM autofill
SELECT name_on_card, expiration_month, expiration_year, card_number_encrypted value FROM credit_cards
SELECT host, path, isSecure, expiry, name, value FROM moz_cookies
```

```text
nss3.dll: NSS_Init, PK11_GetInternalKeySlot, PK11_Authenticate, PK11SDR_Decrypt, NSS_Shutdown, PK11_FreeSlot
vaultcli.dll: VaultOpenVault, VaultEnumerateItems, VaultGetItem
```

## 变体与关联

- 变体：配置中的浏览器/钱包清单是家族演进的一部分，不同 AZORult 版本覆盖的浏览器不同。
- 关联：[[code-analysis-reverse-windows-gootkit-azorult-js-stager-cab-delivery-chain]]（本样本的投递链）、[[code-analysis-reverse-windows-gootkit-nodejs-implant-modules-leaked-source]]（同活动的 Gootkit 植入）。
- 边界：无感染/无 C2 通信时取不到该配置；不同变种配置格式可能不同。

## 检测与防御

- 检测：进程访问 `Login Data`/`Web Data`/`logins.json`/`cookies.sqlite`/`recentservers.xml`/钱包目录；加载 `nss3.dll` 调 `PK11SDR_Decrypt`；访问 `vaultcli.dll` Vault API；`%APPDATA%\Local\Temp\` 出现 `nss3.dll`/`mozglue.dll` 等（本样本 Temporary 子目录）；按浏览器的 `Login Data` 等文件被复制/读取的审计。
- 防御：浏览器密码不落地/用专用密码管理器；钱包不在日常主机存放私钥（硬件钱包）；启用 Windows 凭据保护；主机 EDR 对上述路径访问与 `vaultcli` 调用告警。
