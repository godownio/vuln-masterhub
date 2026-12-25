---
id: defense-forensics-android-misc-adb-keys-bt-config
title: Android 全盘镜像 misc 目录（/data/misc）取证：adb_keys 统计授权主机数、bt_config.conf 提取蓝牙 MAC 与设备名
type: scenario
domain: defense
path: defense/forensics
technique: android-misc-adb-keys-bt-config-forensics
tags:
- android
- forensics
- adb
- bluetooth
- misc
- dd-image
- evidence
- mobile
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1144
  verified_at: '2026-12-13T10:39:30+08:00'
  notes: 已对照原文与23张图核对：adb_keys/adb_temp_keys.xml 两条授权、bt_config.conf [Adapter] Address 48:87:59:76:21:0f 与设备名均属实；已修正 misc 分区表述为数据分区 /data/misc 目录（原文口径称 misc 分区，实际两个文件属 /data/misc）
url: /docs/defense/forensics/defense-forensics-android-misc-adb-keys-bt-config/
draft: false
kb_aliases:
- adb_keys 连接设备数
- bt_config.conf 蓝牙地址
- Android misc 分区取证
- 手机检材 ADB 授权记录
- 蓝牙 MAC 取证
- adb_temp_keys.xml
---

## 一句话结论

拿到 Android 手机的 `dd` 全盘镜像后，很多"设备连接史/硬件身份"问题不用进应用层：`/data/misc/adb/adb_keys` 里每行一个已授权 ADB 主机公钥，条目数即该机授权过的调试主机数（配合 `adb_temp_keys.xml` 判断临时授权）；`/data/misc/bluedroid/bt_config.conf` 的 `[Adapter]` 段落里 `Address=` 即本机蓝牙 MAC、`Name=` 即设备名——两个文件都在数据分区的 `misc` 目录（`/data/misc`）下，挂载/解包后直接读取即可。

## 原理

- **misc 目录的定位**：Android 将系统级、非应用私有状态放在 `/data/misc`（数据分区内；原文称“misc 分区”，取证镜像挂载后表现为数据分区顶层的 `misc` 目录）。它不随应用卸载清除，是设备历史行为的可靠来源，取证工具（如各大手机取证软件）也直接从这里提取证据。
- **ADB 授权钥匙串**：`/data/misc/adb/adb_keys` 是 `adbd` 的授权公钥列表，每成功配对一台主机追加一行（`QAAA...` 形式的 base64 公钥），主机后续连接无需再次确认；`adb_temp_keys.xml` 保存带有效期的临时授权 key。因此统计 `adb_keys` 的行数即可回答"连接过几个设备"——同一台主机多次配对可能产生多把 key，严谨结论应结合公钥指纹去重。
- **蓝牙身份文件**：`/data/misc/bluedroid/bt_config.conf`（早期版本为 `/data/misc/bluetooth/`）保存蓝牙协议栈持久化配置：`[Adapter]` 段的 `Address` 是控制器 MAC，`Name` 是设备名（如 `2869665763的Redmi 10A`），`FileSource`、`TimeCreated` 可作时间线参考；同文件还包含已配对设备信息。
- **完整性/时间线**：提取时保留文件 mtime（镜像内 ext4 元数据），与开机记录、adb 使用日志交叉验证；`misc` 目录通常不大，适合先整体导出再定向分析。

## 触发条件

- 已取得 Android 手机的物理镜像/分区镜像（含数据分区 `/data/misc`），且未加密或已解密。
- 具备只读挂载/解包工具（取证软件、7-Zip、ext4 读取工具等）。
- 需要回答设备连接史、蓝牙身份或排查未授权调试等取证问题。
- 仅限授权取证。

## 利用步骤

1. 定位数据分区（userdata）中的 `misc` 目录（原文称 misc 分区；取证工具常把镜像挂载为目录，按 `misc/adb`、`misc/bluedroid` 浏览）。
2. 只读挂载或解包分区，按路径提取 `/data/misc/adb/adb_keys`、`adb_temp_keys.xml`、`/data/misc/bluedroid/bt_config.conf`。
3. 统计 ADB 授权主机：`adb_keys` 每条公钥一行，计算条目数并与 `adb_temp_keys.xml` 中的临时 key 区分；如需精确到"设备"，用公钥指纹去重。
4. 读取蓝牙身份：在 `bt_config.conf` 中定位 `[Adapter]`，记录 `Address`（MAC）与 `Name`（设备名），并保存 `TimeCreated` 等时间字段。
5. 交叉验证：结合 `adb` 历史、开发者选项使用记录、配对设备列表与文件 mtime，形成时间线并写入取证报告。

## PoC

```bash
# 统计授权过的 ADB 主机公钥条数（每行一个公钥）
grep -c . /mnt/misc/adb/adb_keys

# 查看临时授权钥匙串（XML，含有效期）
cat /mnt/misc/adb/adb_temp_keys.xml

# 提取蓝牙适配器 MAC 与设备名
grep -A 8 '^\[Adapter\]' /mnt/misc/bluedroid/bt_config.conf
```

示例输出（节选）：`adb_keys` 2 条 → 授权过 2 个调试主机；`[Adapter] Address = 48:87:59:76:21:0f`、`Name = 2869665763的Redmi 10A`。

## 变体与关联

- **iOS 侧同类硬件/网络身份取证**：Wi-Fi 配置 plist 中的首次加入时间见 [[defense-forensics-ios-wifi-plist-nsdate-first-join]]；iOS 加密备份口令破解见 [[defense-forensics-ios-encrypted-backup-pin-bruteforce-plist]]。
- **应用层取证**：Android 应用数据、聊天记录与多开/删除记录定位可结合取证查看器的程序列表与即时通讯分类；恶意 App 的配置提取见 [[mobile-android-apk-aes-hardcoded-config-mail-decrypt]]。
- **蓝牙协议取证**：BLE 广播/配对报文重建见 [[ctf-forensics-ble-eir-name-spoof-hid-injection-reconstruct]]。
- **边界**：`adb_keys` 只证明"曾授权"，不证明"通过 ADB 传输过数据"；用户手动删除 key 或恢复出厂后记录消失；部分厂商把 `misc` 数据放在专有路径，需按 ROM 调整。

## 检测与防御

- **设备安全**：关闭不必要的开发者选项与无线调试，定期检查/清除 `adb_keys` 中的陌生公钥；企业设备用 MDM 禁用 ADB 授权。
- **取证规范**：镜像哈希校验、只读挂载、保留原始时间戳；对 `adb_keys` 用公钥指纹去重后再下"连接设备数"结论。
- **隐私**：`/data/misc` 目录含蓝牙身份等硬件标识，提取与报告过程需按证据链管理。
