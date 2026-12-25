---
id: ctf-forensics-wine-foxmail-storage-transplant-mail-password
title: Wine Foxmail 邮件取证：移植 Storage/FMStorage.list 到本地 Foxmail 读邮件，每日字符串+四位掩码爆破附件密码
type: scenario
domain: ctf
path: ctf/forensics
technique: wine-foxmail-storage-transplant-mail-mask-password
tags:
- ctf
- forensics
- disk-image
- foxmail
- wine
- email
- mask-attack
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1053
  verified_at: '2026-12-10T21:49:22+08:00'
  notes: 已对照原文及18张图片核对：Wine前缀Foxmail Storage与FMStorage.list移植、remember.txt周六字符串nmi3SDQ2、2025-01-25为周六、ARPR掩码nmi3SDQ2????得nmi3SDQ22580均与原文一致；已修正原卡把ARPR统计2581误写为2.5万的细节
url: /docs/ctf/forensics/ctf-forensics-wine-foxmail-storage-transplant-mail-password/
draft: false
kb_aliases:
- Foxmail 邮件取证
- Wine 应用取证
- FMStorage.list
- 每日字符串口令
- 掩码爆破 zip
---

## 一句话结论

Linux 磁盘镜像里通过 Wine 运行的 Foxmail，其邮件正文与附件保存在 `~/.wine` 对应前缀下的 `Foxmail 7.2/Storage` 目录；把 `Storage` 文件夹与 `FMStorage.list` 移植到本地同版本 Foxmail 后启动，即可像原用户一样阅读邮件，再按邮件提示（如「每日字符串+随机四位数字」）结合桌面 `remember.txt` 中的当日字符串做掩码爆破，解出加密附件密码。

## 原理

- **Wine 前缀结构**：Wine 在 `~/.wine/drive_c/` 下模拟 Windows 文件系统，Windows 程序的安装目录与数据目录都落在该前缀内；Foxmail 的邮件数据（正文、附件、索引）在安装目录的 `Storage` 文件夹，`FMStorage.list` 记录存储映射。
- **为什么移植可读**：Foxmail 本地邮箱不依赖服务器即可浏览已同步邮件；同版本客户端启动时读取 `Storage` 与 `FMStorage.list` 即可重建邮箱视图，相当于离线打开证据。
- **口令线索链**：邮件正文说明附件密码规则（每日字符串+四位随机数），桌面 `remember.txt` 给出周一到周日的字符串；用邮件日期确定星期几取对应字符串，再做 `字符串+????` 掩码爆破即可。
- **为什么四位可爆**：四位数字仅 10000 种组合，掩码攻击在普通机器上秒级完成（原文 Advanced Archive Password Recovery 统计已处理 2,581 个候选、约 10,000 掩码空间的 25%，耗时 36ms）。

## 触发条件

- 已获得包含用户家目录的 Linux 磁盘镜像，且 Foxmail 通过 Wine 运行、数据目录完整。
- 本地可安装同版本 Foxmail（原文为 7.2）用于打开移植的 Storage。
- 加密附件存在且密码规则可由邮件/笔记推断（或可掩码爆破）。

## 利用步骤

1. 挂载镜像，读 `~/.wine/drive_c/Foxmail 7.2/`（或 `.desktop` 中 `Path=` 指向的目录），确认 `Storage` 文件夹与 `FMStorage.list` 存在。
2. 在取证机安装同版本 Foxmail；**启动前**把证据中的 `Storage` 文件夹与 `FMStorage.list` 拷贝覆盖到本地 Foxmail 对应目录。
3. 启动 Foxmail，浏览收件箱/重要文件夹，导出邮件正文与附件。
4. 从邮件内容与用户桌面笔记（如 `remember.txt`）提取密码规则；按邮件日期确定当日字符串。
5. 对加密附件做掩码爆破：`<每日字符串>????`（四位数字），得到密码后解压取得 flag/附件。
6. 记录时间线与文件哈希，保留原始 Storage 作为证据。

## PoC

```text
# 证据目录（Wine 前缀内）
~/.wine/drive_c/Foxmail 7.2/Storage/
~/.wine/drive_c/Foxmail 7.2/FMStorage.list
~/Desktop/remember.txt
    SAT: nmi3SDQ2
# 邮件正文：密码 = 每日字符串 + 随机四位数字
# 邮件日期 2025-01-25 为星期六 => nmi3SDQ2
```

```text
# 掩码爆破（Advanced Archive Password Recovery / hashcat -a 3）
nmi3SDQ2????
=> nmi3SDQ22580
```

## 变体与关联

- **Windows Foxmail**：数据目录直接在 `%Foxmail%\Storage`，同样可移植到本地 Foxmail；无需 Wine。
- **其他邮件客户端**：Thunderbird 使用 profile 目录 + NSS 凭据（[[ctf-forensics-linux-firefox-logins-key4-firepwd]] 同族 NSS 思路）；Outlook 为 PST/OST，可用 libpst/readpst 解析。
- **口令规则变体**：日期/星期映射、用户名+数字、键盘模式、掩码位数更多时改用规则字典或 hashcat 掩码/混合攻击。
- **边界**：Foxmail 版本不一致可能无法识别旧 Storage 索引；附件若为强加密（非 zip 传统加密）掩码爆破成本高。

## 检测与防御

- **检测（防守方/取证方）**：镜像中出现 Wine 前缀下的 Foxmail 数据目录被复制；邮件附件为加密压缩包且邮件正文含密码规则描述。
- **防御**：全盘加密；邮件客户端与桌面笔记不要明文保存口令规则；敏感附件使用强密码而非短掩码可爆的规则。
- **取证要点**：先备份 Storage 与 FMStorage.list 再操作；用同版本客户端只读打开，避免写回污染证据。
