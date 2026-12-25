---
id: binary-pwn-kernel-freebsd-bpf-d-bd-hbuf-hlen-bufsize-arbitrary-read
title: FreeBSD bpf_d 对象任意内核读原语（某游戏主机 4.05 固件内核）：改写 bd_hbuf(0x18)/bd_hlen(0x2C)/bd_bufsize(0x30) 后 read(/dev/bpf) 读取任意内核地址
type: scenario
domain: binary
path: binary/pwn/kernel
technique: freebsd-bpf-d-hold-buffer-fields-arbitrary-kernel-read
tags:
- freebsd
- game-console
- bpf
- bpf_d
- arbitrary-read
- kernel
- hold-buffer
- info-leak
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1465
  verified_at: '2026-12-21T09:06:06+08:00'
  notes: 已对照原文核对：bpf_d 的 bd_hbuf 偏移 0x18、bd_hlen 0x2C、bd_bufsize 0x30，改三字段后对 bpf fd 调 read() 得任意内核读、整核转储取 0x2800000，均与原文一致；与同系列下篇完整利用卡（竞态栈越界写→kROP→sysent）不重叠，正文关联链接已改指向该卡（原链接指向的竞态机制卡已 reject）；原文未给受影响版本区间，仅目标环境为 4.05 固件内核（已写入标题），affected_versions 留空恰当；未在本机复现
url: /docs/binary/pwn/kernel/binary-pwn-kernel-freebsd-bpf-d-bd-hbuf-hlen-bufsize-arbitrary-read/
draft: false
kb_aliases:
- bpf_d 任意读
- bd_hbuf 任意地址读取
- bpf hold slot 读内核
- /dev/bpf read 任意内核地址
- 内核转储 arbitrary read
---

## 一句话结论

已能改写内核中 `bpf_d` 对象（例如经前置 UAF/任意写漏洞）时，把 `bd_hbuf`（偏移 0x18，hold slot 指针）设为待读的内核地址、把 `bd_hlen`（0x2C）与 `bd_bufsize`（0x30）设为所需长度（整核转储可取 0x2800000），再对 bpf 文件描述符调用 `read()`，内核就会把该地址的内容当作 hold buffer 返回给用户态——得到任意内核地址读取 / 内核内存转储原语。

## 原理

- **bpf_d 的 hold slot 字段（原文 4.05 内核）**：
  ```c
  struct bpf_d {
      // ...
      caddr_t         bd_hbuf;    /* hold slot */                    // Offset: 0x18
      // ...
      int             bd_hlen;    /* current length of hold buffer */ // Offset: 0x2C
      // ...
      int             bd_bufsize; /* absolute length of buffers */    // Offset: 0x30
      // ...
  }
  ```
- **语义**：这些槽保存的是要返回给 `read()` bpf 文件描述符的调用方的数据；`read()` 会把 `bd_hbuf` 指向的 `bd_hlen` 字节拷给用户。
- **原语构造**：把 `bd_hbuf` 设为任意内核地址、`bd_hlen` 与 `bd_bufsize` 设为所需大小（原文：转储整个内核设为 0x2800000），对 bpf fd 调 `read()` 即读出目标内核内存。
- **为什么选 bpf_d**：原文指出 4.05 内核利用选择 BPF 作为目标对象，是因为它既有指向代码执行起始位置的函数指针，又自带这个获取任意读取原语的方法；有了任意读，就不必再自己写内核转储代码。
- **前提**：该原语本身只提供「读」，需要先有对 `bpf_d` 字段的写入能力（前置漏洞，原文未展开 4.05 的写原语）。

## 触发条件

- 目标为 FreeBSD 系内核（原文示例为某游戏主机 4.05 固件的内核转储）且存在可用的 `/dev/bpf` 设备。
- 攻击者已具备对 `bpf_d` 对象字段的写/腐化能力（前置漏洞，如 UAF 覆盖）。
- 知道目标版本的 `bpf_d` 结构偏移（原文：0x18 / 0x2C / 0x30）。
- 进程能打开 `/dev/bpf` 并对其 `read()`（该游戏主机上设备权限 0666，任意进程可达）。

## 利用步骤

1. 打开 `/dev/bpf` 获得 fd，确保对应 `bpf_d` 已分配。
2. 用前置漏洞把 `bpf_d + 0x18`（`bd_hbuf`）改写为要读取的内核地址。
3. 把 `bpf_d + 0x2C`（`bd_hlen`）和 `bpf_d + 0x30`（`bd_bufsize`）改写为读取长度（整核转储用 0x2800000）。
4. `read(bpf_fd, user_buf, size)`，用户态即得到该内核地址起的 `size` 字节。
5. 用于内核转储、KASLR/内核基址泄漏、定位内核数据结构等后续利用。

## PoC

```c
/* 前置：已能写 bpf_d 对象（偏移来自原文 4.05 内核结构体） */
uint64_t *bd_hbuf    = (uint64_t *)((char *)bpf_d + 0x18);  /* hold slot */
int      *bd_hlen    = (int      *)((char *)bpf_d + 0x2C);
int      *bd_bufsize = (int      *)((char *)bpf_d + 0x30);

*bd_hbuf    = target_kernel_addr;   /* 要读的内核地址 */
*bd_hlen    = read_size;            /* 要读的长度，如 0x2800000（整核） */
*bd_bufsize = read_size;            /* 缓冲区绝对长度 */

read(bpf_fd, user_buf, read_size);  /* 返回 target_kernel_addr 处的内核内存 */
```

> 原文为上篇的 4.05 回顾，仅给出字段偏移与用法，未给出完整利用代码；以上为按原文描述的结构示意，未实测。

## 变体与关联

- 关联：[[binary-pwn-kernel-freebsd-bpf-filter-race-bpfwrite-stack-oob-pop-rsp-krop-sysent-kexec]]（同漏洞系列下篇的完整利用卡：bpf_setf/bpf_filter 竞争条件 → BPF_STX 栈越界写 → pop rsp kROP → 改 sysent 安装自定义系统调用；与本卡的 bpf_d 任意读原语不重叠）。
- 变体：同类「改写内核对象里的读指针/长度字段 → read/recv 返回任意内核内存」的思路可用于多种驱动的 hold/buffer 字段；bpf_d 另有函数指针可作控制流劫持目标（原文提及）。
- 边界：需先有对 bpf_d 的写原语；偏移随内核版本而变；`/dev/bpf` 不可用或权限受限时无法到达该路径。

## 检测与防御

- 检测：非特权进程打开 `/dev/bpf`；`bpf_d` 的 `bd_hbuf` 指向非 bpf 缓冲区、`bd_hlen`/`bd_bufsize` 被异常改大；短时间内对 bpf fd 的大尺寸 `read()`。
- 防御：`/dev/bpf` 保持 0600 仅 root 可访问（该游戏主机上 0666 的 `make_dev` 属错误配置）；修复能篡改 `bpf_d` 的前置漏洞；内核加固（KASLR、CFI）降低读原语的后续利用价值。
