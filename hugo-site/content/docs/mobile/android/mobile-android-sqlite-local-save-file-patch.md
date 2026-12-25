---
id: mobile-android-sqlite-local-save-file-patch
title: Android 本地 SQLite 存档篡改：拷出 test.db 改通关奖励与解锁标志后替换回应用目录
type: scenario
domain: mobile
path: mobile/android
technique: android-sqlite-save-file-patch
tags:
- android
- sqlite
- game-cheat
- local-save
- reverse
- client-side-trust
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V898
  verified_at: '2026-11-17T10:19:15+08:00'
  notes: 已对照原文与 17 张截图核对：图03 AndroidKiller 显示包名 com.kx.hockey、图14 文件管理器路径 Android/data/com.kx.hockey/files/test.db、图15 CashShop 及图16 LevelConfig 表（列 id,num,full_score,aiLevel,border,obstacle,extr_reward,reward,unlocked,stars），reward=5201314、unlocked=True 与图17 通关 +5201314 一致。修正 PoC SQL：id 为文本 level_x/level_1（原写 id=1/id=2 与截图不符），替换路径改为 /sdcard/Android/data/com.kx.hockey/files/test.db，触发条件改为外部存储私有目录（非 /data/data）。dedup 与 SharedPreferences/smali 改币卡为不同载体，判 new 成立。未设置 affected_versions。
url: /docs/mobile/android/mobile-android-sqlite-local-save-file-patch/
draft: false
kb_aliases:
- 游戏数据库改金币
- test.db 存档修改
- SQLite format 3 存档
- 单机游戏解锁关卡
- 本地存档替换
---

## 一句话结论

单机/弱联网 App 把游戏进度与金币直接存本地 SQLite 数据库（如 `test.db`，文件头为 `SQLite format 3`）时，把该库从设备拷到电脑，用任意 SQLite 工具修改通关奖励数值、把锁定标志 `False` 改为 `True`，再替换回应用数据目录，游戏读取篡改后的存档即发放金币并解锁关卡——不需要修改代码或重打包。

## 原理

- **客户端信任本地存档**：游戏的关卡解锁状态、金币奖励等数据存于应用私有目录下的 SQLite 数据库；没有服务端权威校验时，客户端读到的库内容就是最终事实。
- **文件可识别**：SQLite 文件头为 `SQLite format 3`（魔数 `SQLite format 3\0`），任何数据库工具（如 DB Browser for SQLite/Navicat）都能打开并查看表结构、执行 UPDATE。
- **读-改-写即可生效**：应用每次进入关卡/启动时从库中读取奖励与解锁标志并据此发奖，替换后的文件在下次读取时立即生效；无需改 smali、无需重签名。
- **前提是能访问私有目录**：模拟器（root）或用 `adb`/文件管理器可直接读写应用数据目录下的文件；原文实例为 `/sdcard/Android/data/com.kx.hockey/files/test.db`（外部私有目录，文件管理器可直接访问），其它 App 也常在 `/data/data/<包名>/` 下；未 root 的真实设备通常需要 `run-as`（debuggable 应用）或备份提取。
- **改写内容**：把「通关第一关的奖励值」改为 `5201314`，进入关卡结算时即获得该金币数；把布尔状字段由 `False` 改为 `True` 可解锁后续关卡，属同类改法。

## 触发条件

- 单机或弱联网游戏，进度/货币完全或主要存本地 SQLite，服务端无校验或无服务端账本。
- 能读取并替换应用数据目录中的数据库文件（原文为外部存储 `Android/data/<包名>/files`，模拟器上文件管理器/`adb` 可读写；`/data/data/` 内部私有目录则需 root、`run-as`（debuggable）或备份提取）。
- 应用启动/结算时无存档完整性校验（签名、哈希、加密）。

## 利用步骤

1. 用 DDMS/Logcat、文件管理器或 `adb shell` 定位应用生成/使用的数据库文件（原文路径为 `/sdcard/Android/data/com.kx.hockey/files/test.db`，文件管理器可达）。
2. 把 `test.db` 拷到本机，用文件头 `SQLite format 3` 确认格式，再用 SQLite 工具打开查看表结构。
3. 定位存档表：找到记录金币/奖励值、关卡解锁状态（布尔）的列。
4. 修改数据：把第一关奖励改为大数值（如 `5201314`）；把锁定标志 `False` 改为 `True` 以解锁关卡。
5. 把修改后的 `test.db` 覆盖回应用数据目录（注意文件权限/属主与进程是否占用；必要时先停止应用）。
6. 启动游戏进入第一关结算，验证金币入账、关卡解锁；其它关卡按同样方式修改。

## PoC

识别数据库文件头：

```text
$ head -c 16 test.db
SQLite format 3
```

修改思路（列名/表名以目标库实际结构为准，先用 `.schema` 查看）。原文实例库包含 `CashShop`、`DailyReward`、`GroupConfig`、`ItemShop`、`LevelConfig` 等表；`LevelConfig` 列为 `id,num,full_score,aiLevel,border,obstacle,extr_reward,reward,unlocked,stars`，其中 `id` 是文本（如 `level_x`、`level_1`），`unlocked` 为文本 `True/False`。截图中 `id='level_1'` 的 `reward` 被改为 `5201314`（`id='level_x'` 行同为 `5201314`），`id='level_x'` 的 `unlocked` 为 `True`：

```sql
-- 查看表结构
.schema

-- 原文实例：改关卡奖励为 5201314（列为截图中结构）
UPDATE LevelConfig SET reward = 5201314 WHERE id = 'level_1';

-- 原文实例：解锁关卡（文本 True/False）
UPDATE LevelConfig SET unlocked = 'True' WHERE id = 'level_x';
```

替换回设备（原文实例路径，包名 com.kx.hockey）：

```text
adb push test.db /sdcard/Android/data/com.kx.hockey/files/test.db
```

## 变体与关联

- 若存档不是 SQLite 而是 SharedPreferences/smali 静态字段，可通过改 `getCoins`/`loadStore` 重打包实现，见 [[mobile-android-local-save-currency-smali-patch-repack]]；本卡不改代码，直接替换数据库文件，路径与前提不同。
- 同类思路适用于任何客户端本地数据文件（XML、JSON、prefs、Room 数据库）：定位 → 拷出 → 改值 → 放回。
- 若服务端只信任客户端上报的结算结果，篡改本地存档可进一步伪造战绩/奖励，属客户端信任问题。

## 检测与防御

- 检测（对 App 开发者）：服务端校验关键进度与货币来源、对存档文件做 HMAC/加密、检测应用私有目录文件被外部修改（mtime/权限异常）。
- 防御：关键数值（货币、关卡解锁）由服务端下发或校验；本地存档加密并绑定设备/账号；加固与反调试；单机游戏可接受本地存档，但联网部分不能信任本地数据。
- 说明：本场景为客户端存档篡改，severity 低，仅适用于无服务端校验的单机/弱联网应用。
