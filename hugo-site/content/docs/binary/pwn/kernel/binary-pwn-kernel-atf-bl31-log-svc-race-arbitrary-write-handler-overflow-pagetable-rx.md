---
id: binary-pwn-kernel-atf-bl31-log-svc-race-arbitrary-write-handler-overflow-pagetable-rx
title: ATF BL31 自定义 LOG_SVC 的 pLog 结构在非安全世界可竞争篡改：一次任意地址写溢出 storage 覆写 handler 为 memcpy 得任意读写，改 AArch64 页表执行 shellcode（EL3）
type: scenario
domain: binary
path: binary/pwn/kernel
technique: atf-bl31-log-svc-race-arbitrary-write-handler-overflow
tags:
- atf
- bl31
- el3
- trustzone
- firmware
- race
- arbitrary-write
- page-table
- ctf
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:09:54+08:00'
  notes: 已对照原文 Pwn/trust_storage 及图01/02核对：FIP 魔数 0xAA640001/dd/fiptool、bl31_plat_arch_setup 常量恢复 0xE0A0000、rt_svc_desc STORAGE_SVC(9,9,1)/LOG_SVC(7,7,0)、pLog ptr 检查与 reset、竞争一次任意写、storage_size 0xE0D70B0 溢出、handler 结构改 memcpy 任意读写、页表 RX、多线程输出 flag 均与原文一致。
url: /docs/binary/pwn/kernel/binary-pwn-kernel-atf-bl31-log-svc-race-arbitrary-write-handler-overflow-pagetable-rx/
draft: false
kb_aliases:
- trust_storage
- ATF BL31 逆向
- EL3 runtime service 漏洞
- pLog 竞争任意写
- TrustZone firmware pwn
---

## 一句话结论

题目固件 flash.bin 内 FIP 包中藏着运行于 EL3 的 ATF BL31，其中注册了两个自定义 runtime SVC：STORAGE_SVC（bss 存取，校验 size/idx 与安全内存）与 LOG_SVC（向非安全世界的 pLog 结构写日志）；pLog 结构体位于非安全内存、REE 完全可控——写日志虽检查剩余空间，但“重置”函数会清空 ptr，竞争窗口内篡改 pLog->ptr 即获得一次任意地址写；把 LOG 内容写到 STORAGE_SVC 的容量变量（storage_size，0xE0D70B0）上造成 storage 越界写，而 log handler 结构体就位于 storage 下方，覆盖其函数指针为 memcpy 即转化为任意读写原语；最终定位 AArch64 页表并把 shellcode 所在页改为 RX 执行，完成 EL3 代码执行。

## 原理

- **固件解包**：flash.bin 搜 FIP 魔数 `TOC_HEADER_NAME 0xAA640001`，`dd` 切出 fip.bin，`fiptool info/unpack` 分离 BL2/BL31(soc-fw.bin)/BL32/BL33。
- **基址恢复**：对照 ATF 源码，`bl31_plat_arch_setup` 中常量（`0xE0A0000`、`0x3E000`）确定 BL31 基址 0xE0A0000；`runtime_svc_init` 用 `rt_svc_desc_t{start_oen,end_oen,call_type,name,init,handle}` 数组恢复 handler 表，找到自定义 STORAGE_SVC（OEN 9/9, type 1）与 LOG_SVC（OEN 7/7, type 0）。
- **STORAGE_SVC**：命令字 2/3 分别向 bss 存/取，检查 size、idx，并限制 ptr 不能指向安全世界内存（`is_secure()`）；错误走 LOG 保存。
- **LOG_SVC**：`pLog` 结构（ptr/data/容量 2048）由非安全世界传入；`sub_log` 检查 `pLog->ptr - (pLog+8) + strlen + 1 > 0x7FF` 后 `memcpy(pLog->ptr, s, len)` 并推进 ptr；`sub_reset` 把 ptr 拉回 data 并清零。命令 2 可设置 pLog（仅要求非安全内存），命令 3 把 log 拷出。
- **竞争任意写**：写日志前检查用旧 ptr；重置后 ptr 回到 data，但 REE 可在检查与 memcpy 之间竞争改写 pLog->ptr（结构在非安全内存），使 memcpy 落到任意地址——一次任意地址写。
- **任意读写**：将 log 写到 `storage_size`（0xE0D70B0）压低/放大制造越界；log handler 结构体就在 storage 下方，向 STORAGE_SVC 命令表/函数指针位置写 memcpy 地址，之后 STORAGE 存取即任意地址读写。
- **执行 shellcode**：AArch64 页表位置可用调试/unicorn 模拟确定；用任意读写先把 shellcode 拷到已知物理页，再把对应页表项改为 RX（清 XN、设 AP），跳转执行。EL3 无直接串口输出时，可开多线程：一个线程持续打印内存，另一个线程触发漏洞把 flag 写入该内存。

## 触发条件

- 目标为含自定义 runtime SVC 的 ATF BL31 固件，且 SVC 把结构体放在非安全内存、用后不复查（TOCTOU）。
- REE（EL1）可执行 smc 指令（自编译驱动 insmod 或专用接口）。
- STORAGE/LOG 命令可达（smc fid 按 FUNCID 编码：type<<31 | cc<<30 | oen<<24 | num）。
- 有任意写后能定位页表（固定固件或可泄地址）。

## 利用步骤

1. `dd if=flash.bin of=fip.bin skip=4 bs=0x10000`，`fiptool unpack fip.bin` 取 soc-fw.bin（BL31）。
2. 在 IDA/Ghidra 中按 ATF 源码对照恢复基址与 `rt_svc_desc` 数组，枚举 STORAGE/LOG 的 OEN 与命令字，计算 smc fid（如 `smc_fid(type,oen,num)`）。
3. 在 REE 侧分配非安全内存放置伪造 pLog（data 缓冲 + ptr），通过 LOG_SVC 命令 2 注册。
4. 竞争：一线程触发写日志使其通过空间检查，另一线程在 memcpy 前把 pLog->ptr 改为目标地址（storage_size），得到一次任意写。
5. 利用 storage 越界改写 storage 下方 handler 结构表项为 memcpy 地址，构造 STORAGE 存取参数实现任意读写。
6. 任意读写改页表项为 RX 并布局 shellcode；多线程输出内存中的 flag。

## PoC

```python
# smc fid 编码
FUNCID_TYPE_SHIFT=31; FUNCID_CC_SHIFT=30; FUNCID_OEN_SHIFT=24; FUNCID_NUM_SHIFT=0
def smc_fid(_type,_oen,_num):
    return (_type<<31)|(1<<30)|(_oen<<24)|(_num)
print(hex(smc_fid(0,7,2)))   # LOG_SVC 命令 2
```

```text
18  if ( qword_E0D70B0 > a4 )            // storage_size 检查
20      if (!is_secure(a3))               // 非安全内存
22          if (a1 == -922746831)         // STORAGE 命令字
27              v16 = &unk_E0D6C88 + 64*a2; memcpy(v16, v15, v14);
```

## 变体与关联

- 变体：任何“结构体在非安全内存 + 检查后使用”的 SMC handler 都有同类 TOCTOU；STORAGE 的 is_secure 检查可用搬移/别名绕过。
- EL3 pwn 的收尾（页表 RX、无输出时多线程打印）与其它裸机/内核题相通。
- 边界：原文为 CTF（confidence medium）；基址/偏移与固件构建绑定，实际目标需重新逆向。

## 检测与防御

- SVC：检查后使用前重新校验指针（拷贝到安全世界再操作）；非安全结构必须每步复查且加锁（防竞争）；storage/handler 表放只读段或页保护。
- 固件：开启 SPMC/FF-A 隔离、指针认证、只读页表；日志系统不要在 EL3 信任 REE 内存。
- 检测：REE 高频 smc 与竞争模式；BL31 内 handler 指针改写与页表 RWX 变更。
