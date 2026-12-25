---
id: ctf-forensics-wechat-db-key-wechatuserdb-decrypt
title: 微信 PC 聊天数据库加密取证：内存/镜像中取 wechat.db 与 32 字节密钥，WeChatUserDB 解密后查聊天记录得 flag
type: scenario
domain: ctf
path: ctf/forensics
technique: wechat-pc-sqlcipher-db-key-decrypt
tags:
- ctf
- forensics
- memory
- wechat
- sqlcipher
- database
- decryption
- volatility
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1081
  verified_at: '2026-12-12T15:37:19+08:00'
  notes: 已对照原文全文与img 49/52/53/54/55核对；Base64密钥、WeChatUserDB解密与Session查询一致；修正PoC dumpfiles偏移为wechat.txt实际偏移0x7dae0420
url: /docs/ctf/forensics/ctf-forensics-wechat-db-key-wechatuserdb-decrypt/
draft: false
kb_aliases:
- WeChatUserDB 解密
- 微信数据库解密
- wechat.db SQLCipher
- 微信聊天记录取证
- 内存镜像微信取证
---

## 一句话结论

Windows 内存镜像/磁盘中可同时残留微信 PC 端的加密聊天数据库与密钥：`filescan`/`dumpfiles` 把伪装成 `wechat.txt` 的数据库文件导出，配合压缩包或内存中得到的 Base64 密钥，用 WeChatUserDB 执行 `python main.py -d windows -k <key>` 即可得到解密后的 SQLite，查询 `Session`/消息表的 `strContent` 字段直接读出聊天记录中的 flag。

## 原理

- **微信 PC 库是 SQLCipher 加密的 SQLite**：数据库页面整体加密，`file`/010 看不到 `SQLite format 3` 头，直接打开只会报错或显示乱码；表结构与消息内容（`Session`、`ChatInfo` 等）在解密后才可见。
- **密钥与库分离存放**：微信把数据库密钥保存在本地配置/进程内存中，可能被其他线索（压缩包内的 gift 文本、进程内存、注册表）带出。本例密钥形如 44 字符 Base64（解码 32 字节），与微信 PC 端 SQLCipher 的 raw key 长度一致。
- **解密工具为什么能还原**：WeChatUserDB 按微信版本的 SQLCipher 参数（页大小、KDF 迭代等）用给定 raw key 派生加密 key，逐页解密并用 HMAC 校验，输出标准 SQLite 文件；密钥错误时页面校验失败、无法解密。
- **取证价值**：聊天记录的 `strContent` 字段保存消息原文，题目常把 flag 放在某条聊天/会话名中；解密后可直接 SQL 查询或用关键字搜索工具扫描。
- **文件伪装的识别**：导出的 `wechat.txt` 实际是数据库本体，文件头不是文本；经验上先看文件头熵与大小，再按 SQLCipher 处理。

## 触发条件

- 已获取 Windows 内存镜像或磁盘镜像，其中存在微信 PC 端数据（`WeChat Files`、`Msg`、`FileStorage` 等目录或以其文件对象形式驻留）。
- 能拿到数据库对应的 32 字节密钥（题目线索、gift 文本、进程内存、配置）。
- 有可用的解密工具（WeChatUserDB 等）且版本兼容。

## 利用步骤

1. `filescan | grep -E "txt|db"` 定位可疑数据库文件（本例 `wechat.txt`）与提示文件，`dumpfiles -Q <偏移>` 导出。
2. 检查文件头确认不是文本（无 SQLite 明文头、熵高），按 SQLCipher 数据库处理。
3. 从线索文件（如压缩包内 gift.txt）取得 Base64 密钥，确认解码后为 32 字节。
4. 运行 `python main.py -d windows -k <Base64Key>` 解密，得到 `wechat.db`（解密成功会打印提示）。
5. 用 Navicat/DB Browser/sqlite3 打开，查询 `Session`、`ChatInfo` 等表的 `strContent` 字段；或对解密输出目录做 `flag{` 关键字搜索。
6. 记录所用密钥、工具版本与输出文件作为证据。

## PoC

```bash
# 1) 内存镜像中定位并导出数据库与线索（wechat.txt 位于 0x000000007dae0420；原文示例的 0x7d84af20 是 hint.txt 且未导出成功）
vol.py -f secret.raw --profile=Win7SP1x64 filescan | grep -E "wechat|txt"
vol.py -f secret.raw --profile=Win7SP1x64 dumpfiles -Q 0x000000007dae0420 -D ./

# 2) 用 gift 文本中的 Base64 密钥解密
python main.py -d windows -k wHeMscYvTluyRvjf5d7AEX5K4VlZeU2IiGpKLFzek1Q=
# 输出：数据库 wechat.db解密成功

# 3) 查询聊天记录
sqlite3 wechat.db "SELECT strNickName,strContent FROM Session;"
# 命中：klll | flag{...}
```

## 变体与关联

- 密钥来源变体：微信进程内存中的 32 字节 key、注册表/配置文件、备份包；拿到 key 后同样走解密。
- 工具变体：WeChatUserDB、wechat-dump、PyWxDump 等；核心是 SQLCipher raw key + 微信参数。
- 检索变体：解密后直接用 010/Navicat 搜索 `flag`，或用破空等关键字搜索工具扫整个解密目录。
- 关联：[[ctf-forensics-http-range-fragment-reassembly-sqlcipher]]（SQLCipher 口令恢复的另一种入口）、[[defense-forensics-sqlcipher-im-db-memory-key-extraction]]（内存取 SQLCipher key 的防御视角）。
- 边界：无密钥、工具不支持对应微信版本参数、库被额外加密时无法解密。

## 检测与防御

- 取证侧：数据库与密钥常同时可获取，优先在内存中找 key；解密输出按敏感数据保管。
- 防御侧：微信库密钥应存于系统保护存储；终端内存/休眠文件按敏感数据管理；企业终端禁止明文导出聊天数据库。
- 检测特征：磁盘出现无 SQLite 头但结构规整的数据库文件；进程内存出现 32 字节高熵 key 与微信进程共存；解密工具运行痕迹。
