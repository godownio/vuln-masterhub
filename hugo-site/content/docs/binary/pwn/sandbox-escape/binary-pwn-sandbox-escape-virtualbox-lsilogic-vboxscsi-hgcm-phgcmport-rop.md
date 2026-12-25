---
id: binary-pwn-sandbox-escape-virtualbox-lsilogic-vboxscsi-hgcm-phgcmport-rop
title: VirtualBox LsiLogic SCSI 模拟器 vboxscsi 字符串 I/O 漏检剩余长度：cbBufLeft 无符号下溢获得越界读写，HGCM 堆喷泄露 VBoxC.so 与堆地址后劫持 HGCMMsgCall 的 pHGCMPort 接口表经 ROP 逃逸到宿主执行命令
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-vboxscsi-string-io-oob-rw-hgcm-phgcmport-hijack-rop
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- scsi
- io-port
- oob-read
- oob-write
- integer-underflow
- hgcm
- heap-spray
- info-leak
- function-pointer-hijack
- stack-pivot
- rop
cve: []
severity: high
confidence: high
status: verified
created: '2026-11-17'
updated: '2026-11-17'
verification:
  verified_by: verifier-V936
  verified_at: '2026-11-17T23:52:22+08:00'
  notes: 已对照原文（RealWorld CTF 2020/21 BoxEscape Linux 复现）核对：LsiLogic ISA 端口注册、vboxscsi 状态机、vboxscsiReadString 只校验 cbBuf 不校验 cbBufLeft 导致无符号下溢、HGCM GuestProperties GetNotification(0x10/Client) 堆喷、HGCMMsgCall vtable/链表泄露、pHGCMPort->pfnCompleted/pfnIsCmdCancelled 劫持与 xchg rax,rbp;leave;ret 栈迁移 ROP 均一致；GIF 仅首帧（insmod veio.ko/vegst.ko 后 ./done）已核对。未复跑 PoC；gadget/偏移为 Debug 构建值，换版本需重测；写路径剩余量漏检为原文利用代码推断。
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-lsilogic-vboxscsi-hgcm-phgcmport-rop/
draft: false
kb_aliases:
- VirtualBox 虚拟机逃逸
- vboxscsi 越界读写
- LsiLogic SCSI 模拟器漏洞
- VBoxSCSI 字符串 I/O 漏洞
- HGCMMsgCall pHGCMPort 劫持
- VBoxC.so 基址泄露
- VM escape
- BoxEscape
---

## 一句话结论

VirtualBox 的 LsiLogic SCSI 控制器模拟器在 vboxscsi 字符串读/写处理中，只把单次传输字节数与参数缓冲区总大小 cbBuf 比较，不校验剩余量 cbBufLeft，guest 通过 I/O 端口（insb/outsb）构造超长传输即可对 pVBoxSCSI->pbBuf 越界读写，并因 cbBufLeft 无符号下溢获得可持续的越界窗口；再借 HGCM GuestProperties GetNotification 堆喷的 HGCMMsgCall 对象泄露 VBoxC.so 基址与堆地址，越界写劫持消息头中的 pHGCMPort 接口表指针，经 xchg rax,rbp; leave; ret 栈迁移执行 ROP（读 strcmp GOT 推算 system），在宿主 VirtualBox 进程上下文执行任意命令，实现虚拟机逃逸。

## 原理

- **设备模型在宿主用户态进程内**：LsiLogic SCSI 设备由 VirtualBox 的 VM 进程（VBoxHeadless/VirtualBox）模拟。控制器标记为 bootable 时，构造函数 lsilogicR3Construct 注册 LSILOGIC_BIOS_IO_PORT（SPI 类型）或 LSILOGIC_SAS_BIOS_IO_PORT（SAS 类型）共 4 个 ISA I/O 端口，读写处理函数为 lsilogicR3IsaIOPortWrite/Read/WriteStr/ReadStr，guest 可直接用 in/out、insb/insw/insl 驱动。
- **vboxscsi 命令状态机**：pVBoxSCSI->enmState 初始为 VBOXSCSISTATE_NO_COMMAND。guest 向端口偏移 0 写 SCSI 命令字节，主机解析传输方向 TXDIR、CDB 大小 cbCDB、参数缓冲区大小 SIZE_BUF（高/中/低三字节），逐字节读入 CDB 存入 abCDB，并按 SIZE_BUF 分配 pVBoxSCSI->pbBuf；随后 guest 经端口偏移 1 写命令参数，主机写入 pbBuf。iBuf 记录当前访问位置，cbBufLeft 记录剩余待访问字节数。
- **缺陷所在**：vboxscsiReadString 计算 cbTransfer = \*pcTransfers \* cb（传输计数 × 宽度 b/w/l），只判断 cbTransfer 是否超过整个缓冲区大小 cbBuf（超过时截断为 cbBuf 并向 guest 缓冲补 0xff），**没有判断 cbTransfer 是否超过剩余量 cbBufLeft**。于是 memcpy(pbDst, pbBuf + iBuf, cbTransfer) 可以从 iBuf 处读出超过剩余内容的字节，越过 pbBuf 末尾。随后 iBuf += cbTransfer、cbBufLeft -= cbTransfer：cbBufLeft 是无符号数，当 cbTransfer > cbBufLeft 时下溢为极大值，后续字符串 I/O 继续被当作“仍有剩余数据”处理，形成可连续进行的越界读写窗口（直到手工 reset 或状态被重置）。写方向的参数传输沿同一状态机记账，利用代码直接用越界写原语覆盖相邻对象，说明写路径同样缺少剩余量校验。
- **为什么能排出可利用的堆布局**：pbBuf 与 HGCM 消息对象都在 VM 进程的堆上分配。先用小 SIZE_BUF 分配 pbBuf，再从 top chunk 连续分配大量 HGCMMsgCall 及其 pszPatterns 字符串块，就能让受控数据紧跟在 pbBuf 之后，越界偏移即可覆盖相邻的 HGCM 消息对象。
- **HGCMMsgCall 结构提供的泄露与劫持面**：首个基类 HGCMReferencedObject 的 vtable 指针指向 VBoxC.so 内的 vtable for HGCMMsgCall+16，可反推模块基址；HGCM core 的 m_pfnCallback 是宿主代码指针，m_pNext/m_pPrev 是消息双链表的堆指针；HGCM header 的 pHGCMPort 指向 PDMIHGCMPORT 接口表（pfnCompleted、pfnIsCmdRestored、pfnIsCmdCancelled 等一组宿主函数指针），是天然的劫持目标。
- **堆地址恢复无需额外泄露**：越界扫描得到 curObj、nextObj 及其在越界数据中的偏移；若二者在链表中相邻，则链表指针差与越界偏移差相等（curObj->pPrev - nextObj->pNext 或 curObj->pNext - nextObj->pPrev 等于 nextObj->curPos - curObj->curPos），此时 curObj 的堆地址就是 nextObj 的对应链表指针值，可由此算出受控 pattern 字符串块的堆地址。
- **劫持调用路径**：宿主异步处理 HGCM 消息时通过消息头解引用 pHGCMPort：hgcmMsgCompletionCallback 在 guest 不再发送后续消息时调用 pMsgHdr->pHGCMPort->pfnCompleted(pMsgHdr->pHGCMPort, result, pMsgHdr->pCmd)；HGCMService::svcHlpIsCallCancelled 在 guest 用同一 ClientID 再发 GetNotification 取消旧请求时调用 pHgcmPort->pfnIsCmdCancelled(pHgcmPort, pCmd)。把消息头的 pHGCMPort 越界改成指向受控块后，调用目标（从伪造接口表读取的函数指针）与相关寄存器（取消路径上 rax/rdi 指向伪造块，rcx 为其中的函数指针）都落入攻击者控制。
- **栈迁移与代码执行**：伪造块按 PDMIHGCMPORT 布局放置 pivot gadget（xchg rax, rbp; fcos; leave; ret）。调用时 rax = 伪造块地址，xchg 后 rbp = 伪造块地址，leave; ret 将 rsp 迁入块内 ROP：mov rax, [rbp-8]; pop rbp; ret 读取块内预置的 strcmp@got.plt 值，pop rcx; ret 载入该 libc 中 system 相对 strcmp 的固定偏移，add rax, rcx 得 system 地址；最后 add rdx, 0x98; mov rdi, rdx; call rax，以块内偏移 0x98 处的命令串调用 system，命令在宿主 VM 进程上下文执行。

## 触发条件

- 宿主运行含该缺陷的 VirtualBox（文章在 Linux 上用 6.1.16 源码复现；Linux 与 Windows 思路类似，但结构体定位与返回地址劫持的实现不同）。
- VM 配置了可引导的 LsiLogic SCSI 控制器（SPI 或 SAS），BIOS I/O 端口才会注册；guest 已取得 root/内核权限，能直接访问 I/O 端口（文章通过自写驱动 veio.ko/vegst.ko 实现 in/out 与 insb/outsb）。
- HGCM GuestProperties 服务（VBoxGuestPropSvc）可用，用于堆喷 HGCMMsgCall/pszPatterns 并承载被篡改的消息对象；每 Client 最多挂起 GUEST_PROP_MAX_GUEST_CONCURRENT_WAITS（0x10）个 GetNotification（function 6）调用，最多 0x64 个 Client。
- 需要与目标构建匹配的偏移：文章使用 Debug 构建的 VBoxC.so gadget 偏移（如 vtable 相对基址 0x61FB28）和该 libc 中 system 相对 strcmp 的固定偏移，换版本/换发行包需重新测量。

## 利用步骤

1. 分配越界缓冲区：按 vboxscsi 命令协议向端口 0 写命令字节流，声明较小的 SIZE_BUF（文章 0x70 字节），主机在 VM 进程堆上分配 pbBuf。
2. 堆喷：guest 侧创建 0x50 个 HGCM Client 连接 VBoxGuestPropSvc，每个 Client 发 0x10 个 GetNotification；每条消息的 pszPatterns 为约 0x120 字节、前缀 "dataprop%02d=%02d"、其余 0x41 填充。宿主为每条调用 new 出 HGCMMsgCall 并保存字符串块，从 top chunk 连续分配，排在 pbBuf 之后。
3. 越界读扫描：用 insb 读取超过剩余量的数据，在 pbBuf 之后按 vtable 指针、m_pNext/m_pPrev、pHGCMPort 等特征识别 HGCMMsgCall，记录 curObj 的越界偏移和 vtable 值，减去已知 vtable 偏移得到 VBoxC.so 基址；同时定位一段 "dataprop" 字符串块及其越界偏移。
4. 计算堆地址：继续越界读下一个 HGCMMsgCall nextObj，比较链表指针差与越界偏移差；判定二者在链表中相邻后，用 nextObj 的 m_pPrev/m_pNext 得到 curObj 堆地址，再由块间偏移算出 pattern 字符串块地址。
5. 布置 ROP：越界写覆盖 pattern 块，写入伪造的 PDMIHGCMPORT/ROP 链——pivot gadget、[rbp-8] 处放 strcmp@got.plt 地址、pop rcx 的值等于 system-strcmp 偏移、add rax,rcx 后接 add rdx,0x98; mov rdi,rdx; call rax，并在块内偏移 0x98（vulnPattern[19]）处放命令串（如 /usr/bin/gnome-calculator）。
6. 劫持接口表：越界写把 nextObj->pHGCMPort 改为 pattern 块地址；随后按需触发——guest 不再发送后续消息让宿主走 pfnCompleted，或用同一 ClientID 再发 GetNotification 触发 pfnIsCmdCancelled，宿主即从伪造接口表取函数指针调用。
7. 命中与重试：栈迁移到 pattern 块执行 ROP，读取 strcmp GOT、相加得到 system 并调用命令串，在宿主 VM 进程执行命令（demo 中启动计算器）。相邻对象关系依赖堆布局，文章以 0x10 次尝试循环，每 3 次失败就更新 curObj/pattern 块重试。

## PoC

guest 侧最小利用骨架（原语与关键参数）：

```c
oobInit(0x70, 0x8);            /* 分配 0x70 字节 pbBuf 并写入 8 字节 CDB */
sprayHgcm();                   /* 0x50 clients × 0x10 GetNotification，字符串 0x120 字节 0x41 填充 */
seekObj(&curObj);              /* 越界读扫描 HGCMMsgCall，记录偏移/vtable/链表指针 */
uint64_t vboxc = curObj.vtableAddr - 0x61FB28;   /* Debug 构建 VBoxC.so 基址 */
uint64_t patternPos = seekPattern("dataprop");   /* 定位受控字符串块的越界偏移 */
oobWriteAdd(vulnPattern, 0x120);                 /* 越界写布置 ROP 与命令串 */
findAdjacent(&nextObj);        /* 链表相邻判定，恢复 curObj 与 pattern 块堆地址 */
oobWrite(pHGCMPortFieldOff, patternAddr);        /* 篡改 nextObj->pHGCMPort */
cancelBySameClient();          /* 触发 pfnIsCmdCancelled（或静默走 pfnCompleted） */
```

伪接口表/ROP 最小布局（文章 Debug 环境值，偏移需按目标重测）：

```c
vulnPattern[0]  = 0;                             /* pivot 后 leave 弹出的 rbp */
vulnPattern[1]  = vboxc + 0x11A1EB;              /* pop r12; pop rbp; ret */
vulnPattern[2]  = vboxc + 0x33D1AE;              /* xchg rax, rbp; fcos; leave; ret（栈迁移） */
vulnPattern[3]  = vboxc + 0x647078 + 0x8;        /* strcmp@got.plt + 8 */
vulnPattern[4]  = vboxc + 0x114385;              /* mov rax, [rbp-8]; pop rbp; ret */
vulnPattern[7]  = 0xFFFFFFFFFFECE8B0;            /* system - strcmp 的 libc 偏移 */
vulnPattern[10] = vboxc + 0x38695C;              /* add rdx, 0x98; mov rdi, rdx; call rax */
memcpy(vulnPattern + 19, "/usr/bin/gnome-calculator\n", ...);   /* rdx + 0x98 处命令串 */
```

文章附有完整利用代码、越界读泄露与劫持现场（pfnCompleted/pfnIsCmdCancelled 调用点寄存器与 call 指令）以及弹计算器 demo；但所有 gadget/结构偏移都取自 Debug 构建，未在本机复跑，Windows 宿主需重新实现对象定位与劫持。

## 变体与关联

- 同类根因：设备模拟器对 guest 可控的传输长度/偏移只做整体边界检查、漏检“剩余量”或状态机计数，是虚拟化逃逸的高发模式；本例的越界入口是 vboxscsi 字符串 I/O 的 insb/outsb 路径。
- 关联：[[binary-pwn-sandbox-escape-bhyve-e82545-udp-tso-checksum-oob-stack-rop]]（网卡模拟器 OOB 栈写 ROP 逃逸）、[[binary-pwn-sandbox-escape-qemu-pci-mmio-oob-function-pointer-escape]]（QEMU PCI MMIO OOB 改函数指针逃逸）、[[binary-pwn-sandbox-escape-kvm-block-device-mount-host-escape]]（KVM 块设备逃逸）。这些案例都体现“guest 可控长度/偏移 → 模拟器 OOB → 宿主函数指针劫持/ROP”的同一逃逸范式，但设备面与利用结构不同。
- 环境变体：其他 VirtualBox 设备若存在类似状态机计数缺失，可套用同一“OOB 读写 → HGCM 堆喷 → pHGCMPort 劫持”框架；Windows 宿主差异主要在结构体定位、堆布局与 EIP 劫持方式。

## 检测与防御

- 防御：升级到修复该缺陷的 VirtualBox 版本；不向不可信 guest 暴露可引导的 LsiLogic SCSI 控制器（尤其是无需 BIOS 引导时关闭 bootable），或改用其他存储控制器；VM 进程以专用低权限账户运行，启用宿主侧沙箱（seccomp/AppArmor 等）与最小权限；坚守 guest/host 信任边界，不把已失陷 guest 的 root 当作宿主安全。
- 检测：guest 侧异常 vboxscsi 流量（SIZE_BUF 很小但 insb/outsb 传输计数远超剩余量、连续超长字符串 I/O、反复触发取消状态）；VM 进程崩溃、堆损坏或异常子进程（例如弹出计算器）/非预期 exec；HostServices 出现大量 GuestProperties GetNotification 挂起调用（0x50 Client × 0x10 级别）且伴随异常取消操作。
- 注意：该利用直接攻击宿主 VM 进程，任何验证必须在隔离的实验环境进行。
