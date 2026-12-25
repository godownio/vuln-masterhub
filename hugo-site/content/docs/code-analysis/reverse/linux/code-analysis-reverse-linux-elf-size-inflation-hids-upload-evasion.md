---
id: code-analysis-reverse-linux-elf-size-inflation-hids-upload-evasion
title: ELF 文件体积膨胀规避 HIDS 样本上报：末尾追加、稀疏文件、debugfs 伪造 inode 大小与节区填充
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
description: 在 Linux 主机上把可执行 ELF 的逻辑体积膨胀到 TB 级而保持可执行，绕过 HIDS 对可疑文件的上传与云端沙箱分析，并拖慢应急取证与样本下载。
technique: elf-file-size-inflation-evasion
tags:
- linux
- elf
- evasion
- anti-analysis
- hids
- sparse-file
- inode
- file-format
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V884
  verified_at: '2026-11-17T01:57:04+08:00'
  notes: 已对照原文逐段核对：四类手法（末尾追加以问题中 echo 1111>>id、truncate -s 10T 稀疏文件 10T/实占40K、debugfs mi 改 Size 100000 + drop_caches、patchkit 节区填充未实测）与原文一致；strip 将 10T 还原 37K、10M/s 下载约291小时、sparse 不占盘、debugfs 不改变实际传输量等结论均与原文吻合；HIDS 按体积跳过上报为原文作者推断，卡片已在局限中标注，confidence medium 合理；无图片需核对。未验证点：未本机复跑 PoC；该卡为反分析/规避思路，非可打通的利用链。
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-elf-size-inflation-hids-upload-evasion/
draft: false
kb_aliases:
- 制作大文件
- 大文件免杀
- 稀疏文件免杀
- truncate 撑大 ELF
- debugfs 修改文件大小
- HIDS 样本上报绕过
- 样本体积膨胀
---

# 一句话结论

在 Linux 主机上先用正常小体积 ELF 落地，再通过末尾追加、`truncate`/`fallocate` 稀疏化、`debugfs` 直接改写 inode 大小或节区填充把文件逻辑体积膨胀到 TB 级且不影响执行，可使依赖「上传整文件到云端沙箱」的 HIDS 放弃上报，并让样本下载、IDA 静态分析等应急/取证环节变得极其困难甚至不可行。

# 原理

- ELF 加载器只按 program header 中记录的段偏移/长度映射文件内容，文件末尾超出最后一个段的字节不会被映射，因此**追加数据不改变执行行为**；同理，在节之间/节内塞入垃圾数据、删掉不参与运行的非必要节，程序仍可正常运行。
- 文件系统记录的大小（`inode.st_size`）与真实占用的磁盘块（`st_blocks`）是两个维度。稀疏文件（sparse file）通过只改 `st_size`、不为空洞分配数据块实现「逻辑 10T、实占 40K」；`truncate`/`fallocate` 可瞬间完成。对空洞的读取会返回零字节，因此 `cat`/`scp`/`HTTP` 下载会实打实产生 10T 流量与 10T 时长（按 10M/s 约 291 小时），而本地磁盘占用仍很小。
- `inode` 元数据本身存放在磁盘扇区中，文件大小只是其中一个字段；拿到块设备写权限（root）可用 `debugfs` 的 `mi`（modify inode）直接把 Size 改成任意值。修改的是磁盘上的 inode，需清 inode 缓存（`drop_caches`）后其他路径才能看到新大小；文件数据区未变，程序照常执行。
- HIDS agent 把「可疑文件」整包上传云端做恶意分析时，大文件在上传带宽、云端配额、分析资源上都不可行，实践中常设大小上限直接跳过——这正是攻击者可利用的判定盲区：**体积阈值策略把「大」等同于「不值得看」**。同理，安全研究员下载/分析超大样本也受网速、磁盘与 IDA 内存限制。

# 触发条件

- 目标为 Linux 主机，攻击者已获得本地代码执行/命令执行权限（能落文件、能执行本地命令），且：
  - 主机侧 HIDS/EDR 采用「可疑文件上传云端沙箱分析」的模式，且对上传文件大小有上限（文章动机即此）；
  - 或攻击者需要给后续应急响应/样本分析制造障碍。
- 稀疏文件手法只需普通写权限即可（`truncate` 自己的文件）；`debugfs` 改 inode 需要 root 与直接写块设备（如 `/dev/vda1`），并需 `drop_caches` 使修改生效；末尾追加大文件受实际磁盘空间限制，无法做成 TB 级。

# 利用步骤

1. 落地原始小样本（如恶意 ELF），确认可执行。
2. 在该主机上把文件膨胀，四选一（见 PoC）：
   - 末尾追加数据：最简单，真实占用磁盘，仅适合把文件做大到磁盘允许的量级；
   - 稀疏文件：`truncate -s 10T`，秒级完成、不占磁盘，可做到 TB 级逻辑大小，下载/读取代价真实存在；
   - `debugfs mi` 改 inode Size：伪造 `ls`/`stat` 显示的大小，速度快且不占磁盘，但读取/传输按实际数据块，拖慢效果有限（原文测试结论），且有直接写盘风险；
   - 节区填充：用 patchkit 等工具向 `.data`/`.text`/`.bss` 等节写垃圾数据，属于真实改内容，同样受磁盘空间限制。
3. 执行膨胀后的文件验证仍正常运行（`./id` 正常输出）。
4. 等待 HIDS 巡检/云端分析师处理；期望结果是超过上传阈值不被上报，或上报/下载/分析失败。

# PoC

环境：Linux root 或普通用户，测试对象为 `id` 命令副本。

```bash
cp /usr/bin/id /tmp/y/id && cd /tmp/y

# 方式 1：文件末尾追加数据（不改执行行为，占真实磁盘）
echo 1111 >> ./id
./id          # 仍正常执行

# 方式 2：稀疏文件（逻辑 10T，实占几十 K，秒级完成）
truncate -s 10T ./id
./id          # 仍正常执行
ls -alh ./id  # 显示 10T
du -sh ./id   # 显示仅几十 K

# 方式 3：debugfs 伪造 inode 大小（root，直接写块设备，先在无数据机器测试）
debugfs -w /dev/vda1
# debugfs 会话内：
#   mi /tmp/y/id
#   Size [37400] 100000     # 将 Size 字段改为目标值
#   quit
echo 3 > /proc/sys/vm/drop_caches   # 清理 inode 缓存后新大小才可见
ls -l /tmp/y/id                     # 显示 100000
./id                                # 仍正常执行

# 方式 4：节区填充（原文未实测，仅工具线索）
# patchkit / patchelf 向 ELF 节写入垃圾数据，保持可执行；strip 后体积可还原
```

`debugfs` 操作注意：会对磁盘数据做写操作，勿在有数据的生产机测试；用文件充当 loop 设备挂载时修改大小可能不生效（原文现象，原因未明）。

# 变体与关联

- 膨胀速度与「代价转移」的取舍：末尾追加/节区填充真实占盘（受磁盘上限约束），稀疏文件与 inode 伪造则把成本转嫁给读取方（下载流量、分析内存）；稀疏文件是唯一能低成本制造 TB 级逻辑体积的方式。
- 与「垃圾代码/注释撑大 WebShell 让静态解析器与 AI 判读提前放弃」属同一类反分析思路：用体积与噪声压垮分析流水线。
- 还原/对抗：`strip` 可去掉节区填充与追加的节级垃圾，使体积回落（原文演示 10T 的 sparse 文件经 strip 后回到 37K，因为 strip 重写文件、抛弃空洞）；`cp --sparse=never`、`tar`/`scp`/HTTP 下载则会实体化空洞，暴露真实内容。
- 该手法与具体恶意载荷无关，可叠加在任意 Linux ELF 恶意样本或 Webshell 二进制组件上。

# 检测与防御

- 体积/占用双指标：同时看 `ls`/`stat` 的 Size 与 Blocks，或 `du -sh` 与 `du --apparent-size -sh` 对比；稀疏文件表现为 Size 远大于 Blocks（如 10T vs 40K）。
- 可疑文件初筛不要整包下载：先哈希头部/尾部块 + 抽样块 + 节表结构解析；`strip` 后再比对体积变化，快速识别「人为撑大」。
- HIDS 策略：对超大文件不要简单跳过——至少对文件头（ELF header/program header）、尾部追加区与抽样块做哈希与规则匹配，并记录体积异常（Size vs Blocks 比例）作为告警特征。
- inode 伪造检测：`debugfs` 写块设备需 root，可结合文件完整性监控、块设备写审计与文件系统日志；伪造后 Size 与实际 Blocks 长期严重不匹配也是信号。
- 应急/取证侧：遇到超大 ELF 先 `strip` 看体积是否回落，再用稀疏感知工具（`cp --sparse`、`tar --sparse`）拷贝，避免打爆磁盘与网络。

# 局限

- 原文未在真实对抗中实践，HIDS 是否按体积阈值跳过上传是作者的合理推断而非实测；不同 HIDS 行为不同。
- `debugfs` 改大小后实际数据传输仍近似按真实数据块，对上传耗时/流量影响有限（原文测试结论）。
- 节区填充手法原文未做测试，仅给出工具线索，置信度低。
