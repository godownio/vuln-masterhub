---
id: mobile-android-chat-db-md5-imei-uin-reassemble-decrypt
title: Android 即时通讯聊天库解密：密钥为 MD5(IMEI+uin) 前 7 位小写 hex，IMEI/uin 取自应用 shared_prefs（免 READ_PHONE_STATE、免双卡混淆），数据库从厂商备份 file_index/8192 字节 BLOB 分块按 data_index 重组
type: scenario
domain: mobile
path: mobile/android
technique: android-chat-db-md5-imei-uin-key-reassemble-decrypt
tags:
- android
- chat-database
- encryption
- md5
- imei
- uin
- shared-prefs
- sqlite
- backup
- forensics
- mobile
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1488
  verified_at: '2026-12-21T22:41:34+08:00'
  notes: 已对照原文及备份库/消息表截图核对 MD5(IMEI+uin) 前 7 位密钥、shared_prefs 取 uin/IMEI、file_index 与 8192 字节分块按 data_index 重组；品牌名/包名已匿名化；原文未给受影响版本，未设 affected_versions；dedup 仅 self 命中与 related 候选，非同链。
url: /docs/mobile/android/mobile-android-chat-db-md5-imei-uin-reassemble-decrypt/
draft: false
kb_aliases:
- MD5(IMEI+uin) 数据库密钥
- Android 聊天数据库解密
- shared_prefs 取 IMEI uin
- 备份 file_index 重组数据库
- 聊天记录离线解密
- 应用锁绕过查看聊天
---

## 一句话结论

Android 上某即时通讯应用的聊天数据库是加密 SQLite，密钥为 `(IMEI + uin)` 拼串后取 MD5 的前 7 位小写十六进制。原文在拿到厂商本地备份后，先从备份库 `apk_file_info`（file_path ↔ file_index）找到聊天库及附属文件的 `file_index`，再按 `apk_file_data` 中同一 `file_index` 的 8192 字节 BLOB 以 `data_index` 顺序拼接还原数据库；之后从该应用的 `shared_prefs` 里读 uin 与 IMEI（IMEI 取自应用自己的 shared_prefs，既不用考虑双卡，也不需申请 `READ_PHONE_STATE`），拼出密钥即可解密并直接浏览 message 表的聊天记录。

## 原理

- **密钥派生**：数据库口令 = `md5(IMEI + uin)` 的十六进制取前 7 位（小写）。IMEI 是设备号、uin 是账号在该应用内的数字 ID，都不是高熵秘密，所以该加密只防"拿到文件但不知道设备/账号身份"的场景。
- **IMEI 与 uin 都在 shared_prefs**：应用的 shared_prefs（XML）里保存登录账号的 uin，也被应用自己缓存了 IMEI；原文指出从 shared_prefs 取 IMEI 的好处：不用处理双卡问题、不用申请 `READ_PHONE_STATE` 权限。
- **备份的存储结构**：厂商本地备份不是原样打包，而是用两张表记录：
  - `apk_file_info`：`file_path`、`file_index`、`permission`——原文示例 `file_index=301` 对应 `/data/data/<即时通讯包名>/<子目录>/<聊天库>.db`，302/303/315 对应 `-journal`/`.ini`/`.sm`；
  - `apk_file_data`：`data_index`、`file_index`、`file_length`、`file_data`（BLOB）——大文件按每块 8192 字节切块，最后一块 3072 字节，末尾还有 length=0 的空块。
  - 按 file_index 过滤、按 data_index 升序拼接 BLOB 即还原原始数据库文件。
- **解密后浏览**：还原并解密后的库中 `message` 表含 `msgId/msgSvrId/type/status/isSend/createTime/talker/content` 等字段，可直接读聊天内容（原文 demo 读到"你已添加了…现在可以开始聊天了""你好""晚上打球吗?"等）。
- **与 PC 端方案的区别**：PC 端多用 SQLCipher 的 32 字节 raw key（从内存/配置取）；Android 端该版本用 IMEI+uin 的 MD5 前 7 位作为口令。

## 触发条件

- 能拿到数据库文件或厂商本地备份（例如经无障碍模拟点击完成的未加密备份，见 [[mobile-android-accessibility-simulated-click-local-backup-theft]]）；
- 目标版本使用 `MD5(IMEI+uin)[:7]` 这一密钥方案（旧版本；新版本可能改动）；
- 能读到该应用 shared_prefs 中的 uin 与 IMEI（IMEI 也可由其他途径取得）；
- 有匹配该版本参数的 SQLCipher 解密脚本/工具。

## 利用步骤

1. 打开厂商备份 SQLite，在 `apk_file_info` 按路径/文件名筛选聊天库及其 `-journal`/`.ini`/`.sm` 的 `file_index`（原文为 301/302/303/315）。
2. 在 `apk_file_data` 中 `WHERE file_index=<目标>` 按 `data_index` 升序拼接 `file_data`（每块 8192 字节，最后一块 3072），写回 `<聊天库>.db`。
3. 从该应用 `shared_prefs` 的 XML 中取出 uin 与 IMEI。
4. 计算 `key = md5(IMEI + uin).hexdigest()[:7]`（小写）。
5. 用 SQLCipher 兼容工具/脚本以该 key 解密数据库（页大小等参数按该版本设置）。
6. 用 SQLite 浏览器查看 `message` 表等读聊天记录。

## PoC

```python
import hashlib

imei = "861234567890123"   # 从目标应用 shared_prefs 取（或其它途径）
uin  = "1234567890"        # 从目标应用 shared_prefs 取
key  = hashlib.md5((imei + uin).encode()).hexdigest()[:7]
print(key)  # 7 位小写十六进制，作为数据库解密口令
```

```sql
-- 从厂商备份重组文件（在备份 SQLite 中执行）
SELECT file_path, file_index FROM apk_file_info WHERE file_path LIKE '%<聊天库>.db';
SELECT data_index, file_length, file_data
FROM apk_file_data WHERE file_index = 301 ORDER BY data_index;
-- 依次拼接 file_data 写盘即还原聊天库 .db，再以上述 7 位密钥解密
```

原文未给解密脚本全文与工具名，以上为按原文步骤整理的最小化形态。

## 变体与关联

- 关联：[[mobile-android-accessibility-simulated-click-local-backup-theft]]（备份来源：无障碍模拟点击驱动厂商本地备份）；PC 端同款即时通讯软件的 SQLCipher 取证卡（从内存/配置取 32 字节 raw key，与本卡 Android 端 MD5(IMEI+uin) 派生不同）；[[mobile-android-allowbackup-adb-backup-restore-account-takeover]]（adb backup 也可取出应用数据）。
- 变体：IMEI 也可经旧版 `TelephonyManager.getDeviceId`（需权限）或设备信息接口取得；若 shared_prefs 无 uin 可从登录配置/数据库头确认；`-journal` 可提供未提交事务线索。
- 边界：新版本更换密钥派生/加密方案、Android 10+ 限制读 IMEI、应用关闭备份或备份加密、多账号切换时需相应调整。

## 检测与防御

- 检测：外置存储出现厂商备份目录与异常 SQLite 文件；短时间内对应用 shared_prefs 的 uin/IMEI 读取与数据库解密特征；设备数据被整体带出/备份（取证或恶意行为特征）。
- 防御：本地备份强制加密；数据库密钥改用高熵随机值并存入 Keystore；不要用 IMEI 等可预测标识派生密钥；敏感应用设 `allowBackup=false` 或放 noBackup；升级应用与系统版本；设备开启强锁屏。
