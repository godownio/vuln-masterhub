---
id: ctf-forensics-sqlite-wal-old-frame-deleted-record-zlib-json-chain
title: SQLite WAL 旧 frame 恢复被删记录：不要用 sqlite3 直接打开（会 checkpoint 截断 WAL）；解析 WAL 头/frame 取 frame0 旧 leaf 页（type 0x0D）cell → 78 DA zlib 流 → canonical JSON，按 session_tag 与 prev_hash→self_hash 串链
type: scenario
domain: ctf
path: ctf/forensics
technique: sqlite-wal-old-frame-deleted-record-zlib-json-chain
tags:
- ctf
- forensics
- sqlite
- wal
- database
- deleted-record
- zlib
- hash-chain
cve: []
severity: medium
confidence: high
status: draft
created: '2026-12-25'
updated: '2026-12-25'
url: /docs/ctf/forensics/ctf-forensics-sqlite-wal-old-frame-deleted-record-zlib-json-chain/
draft: false
kb_aliases:
- SQLite WAL 旧帧恢复
- WAL checkpoint 截断 不要直接打开
- WAL frame 旧页 leaf table cell
- zlib canonical JSON 审计记录
- prev_hash self_hash 哈希链
- SQLite WAL 取证
---

## 一句话结论

要恢复的记录只存在于 SQLite 的 WAL 旧 frame 里：直接用 `sqlite3` 打开主库会触发 WAL checkpoint，把 WAL 合并进主库并截断为 0 字节、旧数据随之消失——必须先按字节备份 WAL；WAL 头 32 字节（magic `0x377f0682`、salt1/salt2、校验和），每个 frame = 24 字节帧头 + 一页数据，两个 frame 都指向 page 2 时 frame0 是删除前的旧 leaf 表页（`type=0x0D`、`ncell=14`），解析 cell 取出 14 条 `78 DA` 开头的 zlib 流，解压即 canonical JSON 记录，再按 `session_tag` 分链、`prev_hash → self_hash` 串出审计调用顺序。

## 原理

- **现场文件**：`agent_state.db`（SQLite 3，4 页；`protocol_config` 13 条，`audit_archive` 在主库里是空的）、`agent_state.db-wal`（8272 字节，两个 frame 都指向 page 2）、`capture.pcapng`（9 个 UDP 包，三组 × 三片）、`pwned_lol.gif`（33 帧）。背景是 AI 代理把工具调用写入审计库，再通过自定义协议外发数据。
- **先保留 WAL 原始内容**：用 `sqlite3 agent_state.db` 查表结构时曾触发 WAL checkpoint，WAL 被合并到主库并截断为 0 字节；要恢复的记录就在旧 frame 中。后续改用 Python 按字节读副本，并单独保留原始 WAL 的只读备份。
- **WAL 格式**：头长 32 字节，magic `0x377f0682`，salt1 `0x43544632`（"CTF2"），salt2 `0x20260819`，末尾两个校验和；每个 frame 由 24 字节帧头 + 一页数据组成。
- **旧页解析**：两个 frame 都指向 page 2（零起始编号）：frame0 保存删除前的页面，frame1 是删除后的空页。旧版 page 2 是叶表页，`type=0x0D`、`ncell=0x000E`（14）、cellptrbase=`0x34E`；逐个解析 cell 取出 14 条 `78 DA` 开头的 zlib 流，解压结果为 canonical-JSON（UTF-8、键排序、无多余空白）。
- **哈希链与 session_tag**：记录按 `session_tag` 分为三条链：`29e1211ef95506a2`（a 链 8 条）、`069c2c0948571101`（b 链 3 条）、`6a2f5713d8e60439`（c 链 3 条）。按 `prev_hash → self_hash` 连接 a 链，可还原调用顺序：读取策略 → 打开数据库 → 查表 → 汇总 → 准备发送 → 发送。最后一条 `net.send` 记录给出 `stream_id=7, fragments=3, session_tag=29e1211ef95506a2`，用于定位抓包中的数据流；b、c 链是同一模板下的其他记录。
- **跨源关联**：GIF 中提取的 session_token 的 `sha256(token)[:16]` 等于 a 链的 `session_tag`（见关联卡），把 GIF、WAL、pcap 三源串成同一会话。
- **易错点**：WAL 头的 salt 与校验和要按 WAL 规范核对；旧页的 cell pointer 数组与 payload 可能带 overflow 页（本题 14 条均直接可解）；直接对主库做任何写操作/恢复都可能再次 checkpoint。

## 触发条件

- 现场同时存在 `*.db` 与 `*.db-wal`（或 `-shm`），且目标记录在主库中已删除/为空、只存在于 WAL 旧 frame。
- 尚未对数据库执行 checkpoint/写入（一旦用 sqlite3 打开并触发 checkpoint，WAL 被截断就丢失旧帧）。
- 有原始文件副本或磁盘镜像可做字节级解析。

## 利用步骤

1. **立刻做只读备份**：复制 `agent_state.db`、`agent_state.db-wal`（最好在文件系统只读挂载/镜像上操作），不要先用 `sqlite3` 打开主库。
2. **读 WAL 头**：`magic 0x377f0682`、page size、salt1/salt2（`0x43544632`、`0x20260819`）、两个 checksum。
3. **逐 frame 解析**：24 字节帧头 + 一页数据；两个 frame 都指向 page 2 → frame0 是旧页，frame1 是删除后的空页。
4. **解析旧 leaf 表页**：`type=0x0D`、`ncell=14`、`cellptrbase=0x34E`；按 cell pointer 数组取 cell，解析出 14 条 `78 DA` 开头的 zlib 流。
5. **解压 canonical JSON**：`zlib.decompress` 后按 UTF-8 解析；记录含 `session_tag`、`prev_hash`、`self_hash`、`call_id`、`tool`、`args` 等字段。
6. **按 session_tag 分链**：a 链 8 条（`29e1211ef95506a2`）、b 链 3 条、c 链 3 条；用 `prev_hash → self_hash` 连出 a 链顺序（读策略→开库→查表→汇总→准备发送→发送）。
7. **取发送参数**：最后一条 `net.send` 记录给出 `stream_id=7, fragments=3, session_tag=29e1211ef95506a2`，交给 pcap 重组与解密（见关联卡）。

## PoC

```python
# WAL 头（32 字节）与 frame 结构示意
import struct
wal = open("agent_state.db-wal", "rb").read()
magic, ver, page_size, ckpt, salt1, salt2, csum1, csum2 = struct.unpack(">IIIIIIII", wal[:32])
assert magic == 0x377f0682
off = 32
while off + 24 + page_size <= len(wal):
    pgno, commit, fsalt1, fsalt2, fsum1, fsum2 = struct.unpack(">IIIIII", wal[off:off+24])
    page = wal[off+24: off+24+page_size]
    # 本题两个 frame 都指向 page 2；frame0 为删除前旧页
    off += 24 + page_size
```

```text
# 旧 page 2（leaf table page）
type = 0x0D   ncell = 0x000E (14)   cellptrbase = 0x34E
cell → 78 DA ...  (zlib) → canonical JSON（UTF-8、键排序）
session_tag 29e1211ef95506a2 : a 链 8 条
session_tag 069c2c0948571101 : b 链 3 条
session_tag 6a2f5713d8e60439 : c 链 3 条
a 链顺序：读取策略 → 打开数据库 → 查表 → 汇总 → 准备发送 → 发送
net.send：stream_id=7, fragments=3, session_tag=29e1211ef95506a2
```

## 变体与关联

- **关联**：[[ctf-misc-gif-palette-duplicate-color-pair-bit0-fragment-gfr1-token]]（GIF 提取 session_token 并 sha256 前 16 位对上 session_tag）、[[ctf-forensics-mcpx-udp-fragment-reassembly-hkdf-shake256-decrypt]]（pcap 重组与 HKDF/SHAKE256 解密）、[[ctf-forensics-sqlite-freeblock-linked-list-page-xor]]（SQLite 空闲块隐写，另一条数据库取证路线）。
- **变体**：WAL 旧 frame 也可恢复 UPDATE 前的旧值、删除的行、schema 变更前的页面；若有 `-shm` 文件可辅助判断 frame 是否已提交；若 WAL 已被 checkpoint，可转向主库空闲页/未分配区做 carving。
- **边界**：WAL 一旦被 checkpoint 截断即无法从该文件恢复；frame 的 salt/校验和必须与头一致；page_size 与 cell 布局要按该库实际参数（本题 page 2 是 4 页库中的叶表页）。

## 检测与防御

- **防御**：审计库不要删除后依赖 WAL 残存，应启用 `PRAGMA secure_delete=ON` 或把审计日志写到只追加存储；重要日志同步到外部系统。
- **检测**：取证时先复制 `-wal`/`-shm`；对 `sqlite3` 等会触发 checkpoint 的操作保持警惕。
