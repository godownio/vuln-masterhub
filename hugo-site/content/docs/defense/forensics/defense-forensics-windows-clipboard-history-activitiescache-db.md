---
id: defense-forensics-windows-clipboard-history-activitiescache-db
title: Windows 剪贴板历史磁盘取证：Pinned 目录元数据与 ActivitiesCache.db ClipboardPayload 还原
type: scenario
domain: defense
path: defense/forensics
technique: windows-clipboard-history-activitiescache-db
tags:
- windows
- forensics
- clipboard
- activitiescache
- sqlite
- base64
- artifact
- incident-response
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1076
  verified_at: '2026-12-11T23:01:35+08:00'
  notes: 已对照原文全文与15张图片核对；Pinned目录metadata.json结构与Base64文件名（TG9jYWxl→Locale、VGV4dA==→Text）、ActivitiesCache.db的ActivityOperation表ClipboardPayload JSON content base64解码得flag均有截图实证；卡片如实标注Pinned内容文件加密未打通、Base64非加密；未填affected_versions（原文仅述Win10 1803+开始记录剪贴板活动）
url: /docs/defense/forensics/defense-forensics-windows-clipboard-history-activitiescache-db/
draft: false
kb_aliases:
- 剪切板取证
- Windows 剪贴板历史提取
- ActivitiesCache.db 剪贴板
- ClipboardPayload 解码
- Pinned 剪贴板目录
- 活动缓存取证
---

## 一句话结论

开启剪贴板历史的 Windows 10 1803+ 会在磁盘留下两处剪贴板痕迹：`%LocalAppData%\Microsoft\Windows\Clipboard\Pinned\<GUID>\` 下的元数据与 Base64 命名的加密内容文件，以及 `%LocalAppData%\ConnectedDevicesPlatform\<用户标识>\ActivitiesCache.db` 中 `ActivityOperation` 表的 `ClipboardPayload` 列——后者是 JSON，`content` 字段为剪贴板文本的 Base64，直接解码即可还原用户复制过的内容，是获取口令、令牌、命令等敏感数据的取证入口。

## 原理

- **活动缓存记录剪贴板**：开启剪贴板历史（Win+V）后，Windows 把每次复制作为一条活动写入 SQLite 数据库 `ActivitiesCache.db`，`ActivityOperation` 表的 `ClipboardPayload` 列保存形如 `{"content":"<base64>","formatName":"Text"}` 的 JSON。Base64 只是编码不是加密，解码即得原文。
- **Pinned 目录是另一条留痕**：被固定（Pin）的剪贴板项持久化在 `Clipboard\Pinned\<GUID>\`：`metadata.json` 以 `items` 记录每个条目的 GUID 及 `timestamp`/`source`/`cloud_id`；其下子 GUID 目录里还有 `metadata.json`，数据文件的文件名本身是 Base64（例如 `TG9jYWxl` 解码为 `Locale`、以 `VGV4dA==` 开头对应 `Text`），文件名解码后即内容格式。原文实测文件内容为加密/二进制，无密钥无法还原，因此 Pinned 目录主要提供条目数量、格式、时间线与固定行为的元数据。
- **数据库按用户分目录且带 WAL**：`ConnectedDevicesPlatform` 下以用户标识串命名的子目录中同时存在 `ActivitiesCache.db`、`-wal`、`-shm`。取证副本必须三者一起取，或让 SQLite 正常 checkpoint 后复制，否则最近的剪贴板记录可能只存在于 WAL 中而漏检。
- **为什么有取证价值**：用户经常把口令、API token、私聊内容、内网地址和命令复制到剪贴板；活动缓存不受“粘贴到别处”影响，复制动作本身即留痕。CTF 场景中还原剪贴板可直接得到 flag（原文演示即如此），应急场景中可作为凭据泄漏的佐证与时间线。
- **前提**：系统设置里“剪贴板历史记录”必须开启，否则活动缓存中没有 `ClipboardPayload` 记录；跨设备同步不是必需项。

## 触发条件

- 已获得目标用户的离线 profile/镜像/取证副本，或能访问其 `%LocalAppData%`。
- 目标系统开启了剪贴板历史（设置 → 系统 → 剪贴板），且复制动作发生在采集之前。
- 数据库副本可被 SQLite 工具打开（活动文件被进程占用时应在副本上操作）。

## 利用步骤

1. 浏览 `%LocalAppData%\Microsoft\Windows\Clipboard\Pinned\`：记录 GUID 目录与 `metadata.json` 中的条目 GUID、时间戳、来源；进入子 GUID 目录，对文件名做 `base64 -d` 得到格式名（Locale/Text 等）。文件内容为加密数据，原文未给出解密方法，按元数据处理。
2. 定位 `%LocalAppData%\ConnectedDevicesPlatform\<用户标识>\ActivitiesCache.db`，连同 `-wal`、`-shm` 一起复制出来。
3. 用 sqlitebrowser（或任意 SQLite 客户端）打开副本，浏览 `ActivityOperation` 表，按 `ClipboardPayload` 排序，筛出非 NULL 行。
4. 取出 `ClipboardPayload` 的 JSON，提取 `content` 字段并 Base64 解码；可写脚本批量导出并按时间排序。
5. 将解出的文本与时间线、账号活动对照，判断敏感内容（口令、令牌）是否曾进入剪贴板。

## PoC

```sql
-- 导出所有剪贴板记录（时间 + 载荷）
SELECT StartTime, ClipboardPayload
FROM ActivityOperation
WHERE ClipboardPayload IS NOT NULL
ORDER BY StartTime DESC;
```

```bash
# ClipboardPayload 示例：{"content":"aGVsbG8gd29ybGQ=","formatName":"Text"}
echo 'aGVsbG8gd29ybGQ=' | base64 -d
# 输出：hello world
```

## 变体与关联

- 内存侧剪贴板读取（进程仍运行时）：枚举剪贴板格式并 `GetClipboardData`，或对剪贴板历史服务 `cbdhsvc` 做内存扫描，参见 `code-analysis-reverse-windows-ntuser-getclipboarddata-localmemhandle-read`、`code-analysis-reverse-windows-cbdhsvc-clipboard-history-vtable-memory-scan`。
- 同一思路可迁移到其他 SQLite 型证据：定位数据库 → 识别 Base64/加密列 → 离线解码或解密（如浏览器制品离线解密）。
- Pinned 内容加密的真正解密需要系统密钥材料（如 DPAPI/账户凭据），原文未打通，不应把该目录当作可直接还原明文的来源。

## 检测与防御

- 取证注意：`Clipboard\Pinned` 与 `ActivitiesCache.db`（含 WAL/SHM）应作为高敏证据整体固定，避免只拷主库漏掉最近记录。
- 防御：处理敏感数据的环境关闭剪贴板历史与跨设备同步（组策略 `AllowClipboardHistory`、`AllowCrossDeviceClipboard` 置 0）；避免把口令/令牌复制到剪贴板，改用密码管理器直接填充；应急排查时把上述路径纳入凭据泄漏检查清单。
