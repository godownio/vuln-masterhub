---
id: iot-hisilicon-dvr-proc-pid-smaps-stack-leak-aslr-bypass
title: 经目录遍历读 /proc/<pid>/smaps 定位 7 个连续 8188kB 映射中的 rwxp 线程栈：推断栈区基址绕过 ASLR，配合 GET 栈溢出 RCE
type: scenario
domain: iot
path: iot
technique: proc-pid-smaps-rwxp-thread-stack-aslr-bypass
tags:
- iot
- dvr
- hisilicon
- aslr-bypass
- info-leak
- proc
- smaps
- stack-overflow
- shellcode
- firmware
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1334
  verified_at: '2026-12-16T21:44:49+08:00'
  notes: 已对照原文全文核对：smaps 片段 4b699000-4be98000 rwxp、Size 8188kB Rss 4kB、guessregion 条件与返回 t+3 代码照录原文；基址 0x5a47a000+0x7fd3d8+0x14=0x5ac773ec 已本地复算与原文脚本输出一致；原文无受影响版本与 CVE 编号。
url: /docs/iot/iot-hisilicon-dvr-proc-pid-smaps-stack-leak-aslr-bypass/
draft: false
kb_aliases:
- smaps 泄漏栈地址
- /proc/pid/smaps ASLR 绕过
- HiSilicon DVR ASLR bypass
- guessregion
- proc smaps stack leak
- Hi3520d ASLR 绕过
---

## 一句话结论

在没有内存读原语时，用 uc-httpd 目录遍历读 `/proc/<pid>/smaps`：在约 150 个内存映射块中从高地址往前寻找 7 个连续的、Size 均为 8188 kB 且 Rss 依次满足 4/4/4/≥8/≥4/≥4/≥8 的区域，取其中第 4 个（`t+3`）即目标线程栈区基址；shellcode 地址 = 栈区基址 + 常量偏移 `0x7fd3d8`（+0x14 为 payload 起点），从而绕过 ASLR，把 GET 路径栈溢出的返回地址指回栈上 shellcode，完成未授权 root RCE。

## 原理

- **smaps 是地址泄漏源**：`/proc/<pid>/smaps` 对每个 VMA 列出地址范围（如 `4b699000-4be98000 rwxp ...`）、权限、Size、Rss 等。Sofia 为多线程进程，线程栈按默认 8 MB（≈8188 kB）分配，多个线程栈连续相邻、Size 相同且 Rss 极小并呈现固定分布。
- **启发式定位**：从 smaps 列表尾部（高地址）向前扫描 7 个连续块，条件为 Size 全为 8188 kB 且 Rss 为 `4,4,4,>=8,>=4,>=4,>=8`；满足时 `t+3` 即线程栈基址（原文代码 `guessregion` 返回 `t+3`）。由此得到的栈区在 smaps 中权限为 `rwxp`（可写可执行，印证无 NX），可直接当 shellcode 落点。
- **偏移恒定**：栈区基址与溢出时 shellcode 位置之差固定（原文默认 `0x7fd3d8`；payload 始于 `$sp+0x14`，脚本按基址 + 偏移 + 0x14 计算 shellcode 地址）。原文实测：栈区基址 `0x5a47a000` → shellcode 地址 `0x5ac773ec`。
- **为什么可打穿**：目录遍历无需认证即可读 `/proc/<pid>/cmdline` 找到 Sofia 的 PID，再读 smaps；两者本属不同漏洞，串起来就把“ASLR 开启导致栈地址未知”这一障碍消掉，配合同一固件 80/tcp 的 GET 路径栈溢出即完整 RCE。

## 触发条件

- 目标是 HiSilicon Sofia 固件 DVR（hi3520d），80/tcp 可达且存在目录遍历（任意文件读）。
- 目标为多线程应用，线程栈区满足 8188 kB × 7 连续 + 上述 Rss 模式（依赖内核 3.0.8 / glibc pthread 默认栈布局，原文实测成立；不同固件/版本可能需调整 `--offset`）。
- 同时存在可写的 GET 路径栈溢出利用点。

## 利用步骤

1. `GET ../../proc` 列出 PID；`GET ../../proc/<pid>/cmdline` 找到 `/var/Sofia` 的 PID（原文为 610）。
2. `GET ../../proc/<pid>/smaps` 下载整份 smaps（原文约 150 个映射块）。
3. 解析每块起始地址、权限、Size、Rss；用 `guessregion` 从尾部向前找 7 连 8188 kB + Rss 模式，取第 4 个得到栈区基址（原文 `0x5a47a000`）。
4. 计算 shellcode 地址 = 栈区基址 + `0x7fd3d8` + `0x14`（原文 `0x5ac773ec`）。
5. 该地址填入 GET 栈溢出的返回地址位置（路径偏移 299），带上 ARM shellcode 发送 → connectback root shell。
6. 原文脚本 `pwn_hisilicon_dvr.py` 自动完成上述流程（`--offset` 可调偏移、`-i` 手工选栈区、`-p` 重启应用保活、`-u` 上传 dropbear）。

## PoC

```
GET ../../proc/610/smaps HTTP/1.0

# smaps 片段（原文）
# 4b699000-4be98000 rwxp 00000000 00:00 0
# Size:               8188 kB
# Rss:                   4 kB
# ...
```

```python
def guessregion(smaps):
    # smaps[t][1][0] = Size(kB)，smaps[t][1][1] = Rss(kB)
    for t in range(len(smaps) - 7, 1, -1):
        if (smaps[t][1][0], smaps[t+1][1][0], smaps[t+2][1][0], smaps[t+3][1][0],
            smaps[t+4][1][0], smaps[t+5][1][0], smaps[t+6][1][0]) == (8188, 8188, 8188, 8188, 8188, 8188, 8188) and \
           smaps[t][1][1] == 4 and smaps[t+1][1][1] == 4 and smaps[t+2][1][1] == 4 and \
           smaps[t+3][1][1] >= 8 and smaps[t+4][1][1] >= 4 and smaps[t+5][1][1] >= 4 and smaps[t+6][1][1] >= 8:
            return (t + 3)
    return (-1)
```

```
# 原文利用脚本输出关键行
[+] searching for PID of '/var/Sofia': 610
[+] getting stack section base: 0x5a47a000
[*] shellcode address is 0x5ac773ec
```

## 变体与关联

- 前置：[[iot-hisilicon-dvr-uc-httpd-directory-traversal-arbitrary-read]]。
- 消费方：[[iot-hisilicon-dvr-uc-httpd-get-path-stack-overflow-arm-shellcode]]（用泄露出栈地址打栈溢出）。
- 泛化：任何能读到 `/proc/<pid>/smaps` 的任意文件读/LFI 都可这样推断栈、堆、可执行映射地址；`rwxp` 映射也可直接作为 shellcode 落点候选。不同固件版本偏移可能变化，用 `--offset` 调整。

## 检测与防御

- 检测：80/tcp 访问日志出现对 `/proc/<pid>/smaps`、`/proc/<pid>/cmdline`、`/proc` 的请求（通常伴随 `../`）。
- 防御：修复目录遍历（路径规范化 + 根目录限制）；在 `/proc` 挂载加 `hidepid=2` 限制非授权可见性；开启 NX/canary 并限制 80/tcp 暴露——ASLR 单独不能防信息泄漏式绕过。
