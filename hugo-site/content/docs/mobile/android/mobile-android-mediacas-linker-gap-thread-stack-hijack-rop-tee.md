---
id: mobile-android-mediacas-linker-gap-thread-stack-hijack-rop-tee
title: MediaCasService 越界读写升级为 ROP：≤2 页共享内存固定落在 linker_alloc 前 0x2000 最高间隙并从相邻 linker 指针泄漏地址；sendEvent→onEvent 同步回调阻塞服务线程、多监听器填充线程栈，读 pthread 元数据与栈上 libc 返回地址，覆盖栈执行 open("/dev/qseecom")+ioctl 访问 TEE
type: scenario
domain: mobile
path: mobile/android
technique: mediacas-linker-gap-leak-thread-stack-hijack-rop-tee-ioctl
tags:
- android
- hidl
- mediacas
- rop
- thread-hijack
- stack-overflow
- aslr-bypass
- linker-alloc
- tee
- qseecom
- hal
cve:
- CVE-2018-9411
severity: high
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:38:03+08:00'
  notes: 已对照原文及图片核对（linker 0x2000 间隙与 maps、linker_alloc 自引用指针、sendEvent/onEvent 时序、线程栈填充与 libc.so+0x1b343、QSEECOM ioctl 伪代码）；未实测
url: /docs/mobile/android/mobile-android-mediacas-linker-gap-thread-stack-hijack-rop-tee/
draft: false
kb_aliases:
- MediaCasService ROP
- linker_alloc 间隙 确定性共享内存映射
- HIDL sendEvent onEvent 阻塞服务线程
- 阻塞线程栈劫持 ROP
- QSEECOM ioctl 访问 TEE
- 共享内存相对越界 绕过 ASLR
- 多线程栈填充 命中栈
---

## 一句话结论

拿到 MediaCasService 相对共享内存、跨度约 4GB 的越界读/写（见关联根因卡）后，利用分五步把原语变成控制流：① 服务地址空间里 `linker_alloc_small_objects` 与 `linker_alloc` 之间恰有 2 页（0x2000）的最高地址空洞，`mmap` 顶向下分配使 ≤2 页的共享内存**固定**落进该间隙 → 映射地址确定；② 从相邻 `linker_alloc` 数据里读出自引用指针（如 `0xf15e6040 → 0xf15e6010`，减 0x10 得 `0xf15e6000`），减去共享内存大小即得共享内存基址；③ 客户端调 `cas->sendEvent` 触发服务同步回调 `listener->onEvent` 并故意不返回，把一个已知状态的服务线程**阻塞**住（多次创建监听器/事件制造约 5 个阻塞线程以分配并填充线程栈空隙，再用大共享内存映射在其之前）；④ 越界读被阻塞线程栈：从 pthread 元数据得线程栈地址、从栈上返回地址 `libc.so+0x1b343` 得 libc 基址；⑤ 覆盖该线程栈的返回路径为 libc ROP 链，完成 onEvent 让线程恢复即执行 ROP：`open("/dev/qseecom",0); ioctl(fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, stack_addr); sleep(0xffffffff);`（借助 MediaCasService 的 SELinux 权限访问 TEE 设备，结果写回已知可写地址后用漏洞读回；最后向未映射地址越界写使服务崩溃重启复位）。

## 原理

- **问题 1：确定共享内存位置（ASLR）**。漏洞只提供相对共享内存映射位置的读写；共享内存每次映射/取消映射，地址不保证稳定。查看目标服务（`/proc/<pid>/maps`）的链接器映射：
  ```text
  f15e0000-f15e2000 rw-p ... [anon:linker_alloc_vector]
  f15e3000-f15e4000 rw-p ... [anon:linker_alloc_small_objects]
  f15e6000-f15e7000 rw-p ... [anon:linker_alloc]
  f15e7000-f15e8000 r--p ... [anon:linker_alloc]
  f15e8000-f15e9000 rw-p ... [anon:linker_alloc_vector]
  ```
  `linker_alloc_small_objects` 末尾（0xf15e4000）与 `linker_alloc` 起始（0xf15e6000）之间有 0x2000（2 页）空洞；这些映射位于进程最高地址（库都在低地址），是最高空洞。`mmap` 不指定地址时自上而下选最高可用区间 → **任何 ≤2 页的映射都会固定落进这个间隙**，该服务平时不映射这么小的东西，间隙保持不变。
- **问题 2：泄漏地址**。把 0x1000 的共享内存映射进间隙后，它紧挨在 `linker_alloc` 之前；用漏洞读 `linker_alloc` 起始处的数据：
  ```text
  0xf15e6010: 0xf155aa60 0x00000001 ...
  0xf15e6040: 0xf15e6010 0x00000001 ...     <- 0xf15e6040 处存着 0xf15e6010
  0xf15e6070: 0xf15e6040 ...
  0xf15e60a0: 0xf15e6070 ...
  ```
  读到的自引用指针 `0xf15e6010` 减 0x10 得 `linker_alloc` 基址 `0xf15e6000`；再减去共享内存大小即得**共享内存基址**（共享内存映射紧贴在 linker_alloc 之前）。至此拥有了确定的共享内存地址。
- **问题 3：制造可预测的被阻塞服务线程并定位其栈**。MediaCasService API 允许客户端注册事件监听器：客户端可自己 `cas->sendEvent` 触发事件，服务调用 `listener->onEvent` 并**同步等待**其完成（等待期间该服务线程处于阻塞态）；客户端只要不完成 onEvent，就能把服务线程按在已知状态，改完它的栈后再完成 onEvent 让线程恢复（执行被改写的返回路径）。
  - 确定性共享内存地址很高，与可能在线程栈位置间距离大（ASLR），不能直接相对定位；
  - 办法：制造**多个**阻塞线程（本例 5 个），创建更多线程/线程栈去填充低处的线程栈大小空隙；mmap 顶向下，使至少一个阻塞线程的栈落低地址且其之前没有库映射；随后映射**大共享内存**在其之前（地址更低），原语的 ~4GB 偏移窗口即可从共享内存基址覆盖到该栈（示意图：Shared memory 之后依次是 Thread stacks / Filled gaps，均可被漏洞访问）；
  - 若中途有非预期映射（如 jemalloc 堆）插在中间导致栈不可达，直接用漏洞向未映射地址写入让服务崩溃；服务每次崩溃都会重启，重试（通常一次）即可。
- **问题 4：从栈上取信息**。越界读被阻塞线程栈：
  - **线程栈地址**：pthread 元数据位于栈本身之后同一内存区内（示意图 Stack address）；
  - **libc 基址**：栈上某返回地址指向 `libc.so+0x1b343`，减去 0x1b343 得 libc 基址（后续用 libc 的符号与小工具）。
  有了共享内存确切地址与线程栈地址，两者差值即越界偏移。
- **问题 5：ROP 与 TEE 设备目标**。已知线程被阻塞的确切状态，覆盖栈上对应区域为 libc ROP 链，完成 onEvent 恢复线程 → 执行 ROP。MediaCasService 的 SELinux 策略（`hal_cas.te`）严格受限但拥有普通应用没有的权限：**访问 TEE 设备**（不同厂商驱动、TrustZone OS、trustlet）。因无 `execmem`，不能把匿名内存映射成可执行，也不能控制可执行映射的文件类型，只能 ROP；目标是做一个需要 TEE 设备访问的简单操作——Qualcomm TEE 驱动 `/dev/qseecom` 的 ioctl 查询 QSEOS 版本：
  ```c
  int fd = open("/dev/qseecom", 0);
  ioctl(fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, stack_addr);
  sleep(0xffffffff);
  ```
  `stack_addr` 是栈区域的已知可写地址（栈从底部往上长，该地址不会被覆盖），结果写到这里后用漏洞读回；末尾 `sleep` 保证 ROP 执行完线程不立即崩溃以便读数。完成后进程不稳定，向未映射地址越界写使服务崩溃重启，恢复干净状态。（原文指出用强原语做多阶 ROP——执行函数、写结果、读取、在客户端做复杂逻辑后再跑下一段 ROP——理论上可执行更复杂操作。）

## 触发条件

- 已具备对 MediaCasService 的相对共享内存越界读/写原语（见 [[mobile-android-hidl-memory-size-truncation-descrambler-oob-rw]]）：设备为 Android 8.x Treble 环境、32 位 MediaCasService 未打 2018-07-01 补丁（CVE-2018-9411）、`srcBuffer.size > 0xFFFFFFFF` 可让偏移任意。
- 能调用 MediaCasService 的事件监听 API（`sendEvent` 触发事件送达客户端注册的 listener，回调同步阻塞服务线程）。
- 目标进程是 32 位、`linker_alloc_small_objects` 与 `linker_alloc` 之间存在 2 页最高地址间隙（原文目标环境的 linker 布局）；libc 基址可由栈上 `libc.so+0x1b343` 返回地址推算（按目标 libc 版本校正）。
- SELinux 禁止 execmem 但仍允许该服务访问 TEE 设备（`/dev/qseecom`）；无 execmem 时只能用 ROP 调 syscall/ioctl。
- 原文 exp 针对特定设备与版本：Pixel 2 + 2018 年 5 月安全更新（build fingerprint `google/walleye/walleye:8.1.0/OPM2.171019.029.B1/4720900:user/release-keys`）；不同设备/版本需重取偏移与 libc 符号。

## 利用步骤

1. 用越界读写原语完成共享内存映射：先映射一小块（≤2 页）ashmem，确认其落在 linker gap（地址应紧邻 `linker_alloc`）。
2. 越界读 `linker_alloc` 起始区域的自引用指针（示例偏移 0x40 处读到 0xf15e6010，减 0x10 → 0xf15e6000），减去共享内存大小得到共享内存基址。
3. 触发事件监听：客户端注册 listener 并 `cas->sendEvent`，让服务线程阻塞在 `listener->onEvent`；重复创建约 5 个监听/事件制造多个阻塞线程以填充线程栈空隙。
4. 映射大共享内存（仍用 `mSize > UINT32_MAX` 的原语构造），使其落在线程栈之前；若栈与共享内存之间出现 jemalloc 等非预期映射，向未映射地址越界写让服务崩溃重启后重试。
5. 越界读被阻塞线程栈：取 pthread 元数据得到栈地址，取返回地址（libc.so+0x1b343）算出 libc 基址；计算栈相对共享内存的偏移。
6. 越界写覆盖该线程栈上返回路径为 libc ROP 链：`open("/dev/qseecom", 0)` → `ioctl(fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, stack_addr)` → `sleep(0xffffffff)`（`stack_addr` 取栈区域已知可写且不会被后续写入覆盖的地址）。
7. 完成 `onEvent` 让阻塞线程恢复执行 ROP；用漏洞读回 `stack_addr` 处的 ioctl 结果（QSEOS 版本）——证明在受 SELinux 约束的高权限服务上下文里访问了 TEE 设备。
8. 收尾：向未映射地址越界写使服务崩溃重启，恢复进程干净状态。

## PoC

原文未附完整 exp 源码（给出目标伪代码与外部仓库）；ROP 链目标行为（截图为伪代码）：

```c
int fd = open("/dev/qseecom", 0);
ioctl(fd, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, stack_addr);
sleep(0xffffffff);
```

关键数据（原文示例）：

```text
/proc/<pid>/maps (MediaCasService):
  f15e3000-f15e4000 rw-p [anon:linker_alloc_small_objects]
  f15e4000---------  <- 0x2000 空洞（≤2 页共享内存固定映射于此; f15e4000-f15e6000）
  f15e6000-f15e7000 rw-p [anon:linker_alloc]
linker_alloc 数据：0xf15e6040 处 = 0xf15e6010 -> 0xf15e6010 - 0x10 = 0xf15e6000（linker_alloc 基址）
libc 返回地址示例：libc.so+0x1b343（减 0x1b343 得 libc 基址）
```

## 变体与关联

- 关联（前置原语/根因）：[[mobile-android-hidl-memory-size-truncation-descrambler-oob-rw]] —— CVE-2018-9411 的 64 位 mSize 截断 → DescramblerImpl 越界读写。
- 子手法拆解（可单独复用）：
  - 确定性映射 + 地址泄漏：利用 linker 固定 2 页最高间隙 + mmap 顶向下，再读相邻 linker_alloc 的自引用指针；
  - 同步回调阻塞线程：借 Binder/HIDL 事件回调 `sendEvent → listener->onEvent` 未返回把服务线程按在已知状态，多监听器填充线程栈（配合大共享内存映射在栈前）；
  - 栈信息泄漏与 hijack：pthread 元数据取栈地址 + 栈上返回地址取 libc 基址 + 覆盖返回路径 ROP；
  - 受限提权目标：MediaCasService 的 TEE 设备访问权限（`/dev/qseecom` ioctl），SELinux 无 execmem 时用 ROP 代替代码执行。
- 变体：目标换成其它 32 位 HAL 服务时，地址确定化手段（linker gap / 邻近对象泄漏）、阻塞点（同步回调/阻塞式 Binder 调用）、泄漏来源（pthread 元数据、libc 返回地址）都需按进程重新分析；多阶 ROP 可在客户端读回中间结果后继续执行下一段链。
- 边界：64 位服务或已打 2018-07 补丁的设备无越界原语；linker 布局变化（间隙被占/非最高空洞）、无同步回调阻塞点、libc 版本不同都会使具体偏移/链失效；SELinux 无 execmem，不能直接执行 shellcode/任意代码。

## 检测与防御

- 检测：应用调用 MediaCasService 的 `sendEvent` 且长期不完成 onEvent（服务线程长时间阻塞）；同一 app 反复注册/触发事件监听（≥5 个）并伴随服务崩溃重启；服务 `/proc/<pid>/maps` 中出现异常小的新 ashmem 映射落在 linker gap；`android_errorWriteLog` 里 CVE 探测相关日志（错误码 0x534e4554）。
- 防御：打 2018-07-01 及之后安全补丁（根因修复后原语不存在）；HAL 服务使用正确的截断后映射大小做边界校验；SELinux 收敛可直连的可达 HAL 与 TEE 设备访问权限（最小权限、区分客户端域）；限制应用对 `sendEvent`/监听器 API 的滥用与频率；对服务异常崩溃重启做审计告警；Android 9+ 优先 64 位化关键 HAL。
