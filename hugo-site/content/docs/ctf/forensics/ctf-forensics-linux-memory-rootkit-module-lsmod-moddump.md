---
id: ctf-forensics-linux-memory-rootkit-module-lsmod-moddump
title: Linux 内存镜像 rootkit 排查：Volatility 自定义 Ubuntu profile + linux_lsmod 定位、linux_moddump 导出可疑内核模块逆向
type: scenario
domain: ctf
path: ctf/forensics
technique: linux-memory-image-rootkit-module-lsmod-moddump
tags:
- ctf
- forensics
- memory
- volatility2
- linux
- rootkit
- kernel-module
- moddump
- profile
- reverse
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-14'
updated: '2026-12-14'
verification:
  verified_by: V1234
  verified_at: '2026-12-14T08:47:42+08:00'
  notes: 已对照原文全文核对：ubuntu1604 profile 放置与 vol.py --info 输出、linux_lsmod 模块列表、linux_moddump 导出、w1ndsko 模块加载后替换 1.txt 为 flag 的结论均与原文一致；原文对模块逆向只给结论未给反编译代码，卡内已注明；正文敏感字样已清理；无未验证点
url: /docs/ctf/forensics/ctf-forensics-linux-memory-rootkit-module-lsmod-moddump/
draft: false
kb_aliases:
- Linux rootkit 取证
- volatility linux_lsmod
- linux_moddump
- 内核模块 dump
- Ubuntu16.04 profile
- w1ndsko
---

## 一句话结论

拿到 Linux 内存镜像排查 rootkit 时，先为目标内核准备对应的 Volatility profile（Ubuntu 16.04 等发行版需把 profile 插件放进 `volatility/plugins/linux/`），用 `linux_lsmod` 枚举已加载内核模块、`linux_moddump` 把可疑模块按内存地址导出为 `.ko`，再逆向模块代码即可还原其隐藏/篡改行为（本例模块在加载时把同目录 `1.txt` 替换成 flag）。

## 原理

- **LKM rootkit 的信息留在内存里**：rootkit 常以内核模块（LKM）形式加载，模块名、地址、大小在模块链表中可见；模块的代码段与数据段驻留内存，可直接 dump 成 ELF `.ko` 再离线分析。
- **Linux 需要匹配内核的 profile**：Volatility2 自带的主要是 Windows profile；Linux 镜像必须先有与目标内核版本匹配的 profile。原文把题目提供的 `ubuntu1604.zip` 解压到 `volatility/plugins/linux/` 目录，`python vol.py --info` 的 Profiles 列表出现 `Linuxubuntu1604x64` 后，才能对该镜像使用 `linux_*` 插件。
- **linux_lsmod 列模块**：输出模块名、加载地址与大小（原文可见 `lime`、`w1ndsko`、`vmw_balloon` 等）。可疑点通常是名字随机/与发行版自带模块不符、来源不明（`w1ndsko` 即典型）。
- **linux_moddump 导出模块**：按模块在内存中的地址导出映像，得到可直接交给 IDA/Ghidra 的 `.ko`；分析 `init` 函数、字符串和文件操作调用可还原行为。原文模块内含密文字符串 `Oh8E0oM1XfDBSAFqtRr9cvzx`，并会把同目录的 `1.txt` 替换为 flag，说明模块承担解密/替换文件的功能。
- **验证方式**：把导出的 `.ko` 放回同类内核环境 `insmod` 观察文件变化，或直接在反编译中还原算法与目标路径。

## 触发条件

- 已取得 Linux 内存镜像，且能获得/构建与目标内核版本匹配的 Volatility profile。
- rootkit 以已加载内核模块形式存在（`linux_lsmod` 可见），或需要确认是否存在隐藏模块。
- 有离线逆向条件（IDA/Ghidra）分析导出的 `.ko`。

## 利用步骤

1. 确认镜像内核版本，准备对应 profile：把发行版/题目提供的 profile 插件放入 `volatility/plugins/linux/`，`vol.py --info` 验证出现 `Linuxubuntu1604x64` 一类条目。
2. 枚举模块：
   ```text
   python2 vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_lsmod
   ```
   记录可疑模块名与地址（如 `w1ndsko`）。
3. 导出模块：
   ```text
   python2 vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_moddump -D ./modules
   ```
4. 按模块名、大小、是否存在于发行版模块目录筛选可疑项，逐个 IDA 反编译。
5. 分析 `init/exit`、字符串常量、`filp_open`/`kernel_write` 等文件操作，还原模块行为（解密、替换文件、隐藏进程/文件等）。
6. 在同类环境加载导出的模块或复现其算法，取得其篡改后的内容（本例加载后 `1.txt` 变成 flag）。

## PoC

```text
# 1) 自定义 Ubuntu 16.04 profile 生效后可见
Linuxubuntu1604x64    - A Profile for Linux ubuntu1604 x64

# 2) 列出已加载模块（原文输出片段）
> python vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_lsmod
ffffffffc05a3040 lime 20480
ffffffffc05e6040 w1ndsko 20480
ffffffffc05ec1c0 vmw_balloon 20480

# 3) 导出全部模块后逆向可疑模块
> python vol.py -f ram.lime --profile=Linuxubuntu1604x64 linux_moddump -D ./modules
```

说明：原文对 `w1ndsko` 的逆向只展示了结论（模块把 `1.txt` 替换为 flag），未给出完整反编译代码；具体行为需按导出模块实际分析。

## 变体与关联

- 同属 Volatility Linux 内存取证的另一路线：`linux_find_file` 导出为空时改在镜像中搜源码/密钥，见 [[ctf-forensics-linux-memory-rc4-encrypted-file-source-key-recovery]]。
- Linux 内核模块隐藏文件的静态逆向见 [[code-analysis-reverse-linux-lkm-prefix-file-hiding]]；Windows 侧 rootkit 的 SSDT/回调隐藏见库内 windows rootkit 卡。
- Volatility3 对应插件为 `linux.lsmod`、`linux.check_modules` 等，无 profile 时可先跑 `banners` 自动匹配内核。

## 检测与防御

- 应急取证：优先采集内存镜像（重启即丢失）；对比 `lsmod`、`/proc/modules` 与 `/sys/module` 发现隐藏/不一致模块；对已加载模块做哈希基线。
- 加固：启用内核模块签名校验（Secure Boot、`module.sig_enforce=1`），限制 `insmod` 权限；监控异常模块加载与内核写文件行为。
- 出题：profile 与内核版本匹配是关键；模块名可作为线索，但结论应以模块代码为准。
