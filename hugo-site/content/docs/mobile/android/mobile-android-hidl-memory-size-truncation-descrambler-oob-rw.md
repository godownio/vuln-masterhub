---
id: mobile-android-hidl-memory-size-truncation-descrambler-oob-rw
title: CVE-2018-9411：HIDL hidl_memory 的 64 位 mSize 在 32 位 HAL 服务中传给 mmap 被 size_t 截断——AshmemMapper 只映射低 32 位，DescramblerImpl 却用 (uint64_t)srcMem->getSize() 做范围校验，偏移任意可越界读写约 4GB 窗口
type: scenario
domain: mobile
path: mobile/android
technique: hidl-memory-uint64-size-truncation-32bit-hal-oob-rw
tags:
- android
- hidl
- project-treble
- binder
- shared-memory
- ashmem
- size-truncation
- oob-rw
- mediacas
- hal
cve:
- CVE-2018-9411
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1404
  verified_at: '2026-12-20T03:37:59+08:00'
  notes: 已对照原文及图片核对（hidl_memory 成员、AshmemMapper mmap 截断、安全对照、DescramblerImpl validateRangeForSize 源码、OOB 读写示意）；未实测
url: /docs/mobile/android/mobile-android-hidl-memory-size-truncation-descrambler-oob-rw/
draft: false
kb_aliases:
- CVE-2018-9411
- hidl_memory mSize 截断
- HIDL 共享内存越界读写
- MediaCasService 越界读写
- AshmemMapper mmap 截断
- DescramblerImpl validateRangeForSize
- 32 位进程 64 位 size 截断
- Project Treble HIDL 漏洞
---

## 一句话结论

Project Treble 的 HIDL 结构 `hidl_memory` 用 `uint64_t mSize` 表示共享内存大小；32 位 HAL 服务进程里 `AshmemMapper::mapMemory` 把它传给 `mmap(0, mem.size(), …)`，而 mmap 的 length 是 `size_t`（32 位）被截断、只映射低 32 位（如 `0x100001000` 只映射 `0x1000` 字节），返回的 `AshmemMemory::getSize()` 却仍返回 64 位原值；`DescramblerImpl::descramble` 用 `(uint64_t)srcMem->getSize()` 做 `validateRangeForSize` 范围校验，与真实映射大小脱节。把 `srcBuffer.size` 设为大于 `0xFFFFFFFF` 后，`srcOffset`/`dstOffset` 取任意值都通过校验，服务随后按这些偏移在共享内存上做源到目标的拷贝 → 相对共享内存映射基址、跨度约 4GB 的越界读/越界写；`android.hardware.cas` 的 MediaCasService（32 位、AOSP 默认接口、普通无特权应用可直连）是满足条件的目标。

## 原理

- **HIDL 背景**：Treble 把 AOSP 服务与厂商 HAL 服务拆开后，新 IPC 走独立 Binder 域 + HIDL；HIDL 有自带的 C++ 对象接口（hidl_string / hidl_handle / hidl_memory）。`hidl_memory`（`system/libhidl/base/include/hidl/HidlSupport.h`）成员：
  ```cpp
  private:
      hidl_handle mHandle __attribute__((aligned(8)));
      uint64_t mSize __attribute__((aligned(8)));
      hidl_string mName __attribute__((aligned(8)));
  };
  ```
  `mHandle` 含文件描述符（ashmem），`mSize` 为共享内存大小，`mName` 为类型名（只有 ashmem 生效）。HIDL 里简单类型"原样"传输，`mSize` 按 64 位整数传输（旧的 IMemory 库集用 32 位）。
- **截断点（AshmemMapper::mapMemory，`system/libhidl/transport/memory/1.0/default/AshmemMapper.cpp`）**：
  ```cpp
  Return<sp<IMemory>> AshmemMapper::mapMemory(const hidl_memory& mem) {
      if (mem.handle()->numFds == 0) { return nullptr; }
      int fd = mem.handle()->data[0];
      void* data = mmap(0, mem.size(), PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0);
      if (data == MAP_FAILED) { return nullptr; }
      return new AshmemMemory(mem, data);
  }
  ```
  `mmap` 的长度形参是 `size_t`：64 位进程没问题；32 位进程中 `mem.size()`（uint64_t）被截断为 32 位，**只用低 32 位**。例如 `mSize=0x100001000` 实际只映射 `0x1000` 字节；而 `AshmemMemory` 保存的仍是 64 位 `mem`，`getSize()` 返回原值 `0x100001000`。
- **安全写法对照**（原文给的"无风险"形态）：
  ```cpp
  sp<IMemory> mappedMemory = mapMemory(memory);
  if (mappedMemory != NULL) {
      size_t memorySize = mappedMemory->getSize();   // 赋给 size_t 即被截断为低 32 位
      doBoundsCheck(memorySize);                      // 按真实映射大小校验 → 安全
  }
  ```
- **漏洞点（`hardware/interfaces/cas/1.0/default/DescramblerImpl.cpp` 的 descramble）**：
  ```cpp
  sp<IMemory> srcMem = mapMemory(srcBuffer.heapBase);
  if (srcMem == NULL) { ... return Void(); }
  if (!validateRangeForSize(srcBuffer.offset, srcBuffer.size, (uint64_t)srcMem->getSize())) {
      ALOGE("Invalid src buffer range: offset %llu, size %llu, srcMem size %llu", ...);
      android_errorWriteLog(0x534e4554, "67962232");
      _hidl_cb(toStatus(BAD_VALUE), 0, NULL);
      return Void();
  }
  ```
  校验把 `srcBuffer.offset + srcBuffer.size` 与**未截断**的 64 位 `getSize()` 比较（`validateRangeForSize` 只检查 `first_param + second_param <= third_param` 并注意溢出）。这之后代码只使用 `srcBuffer` 自身字段，不再用 hidl_memory：`srcBuffer` 描述共享内存中的一段（srcOffset/dstOffset 为源/目标偏移，明文分支直接拷贝）。
- **为什么成立**：校验认为内存跨越 64 位声称的整个大小（如 4GB+），真实映射只有低 32 位那点（如 0x1000）。把 `srcBuffer.size` 设成 `> 0xFFFFFFFF` 后，`srcOffset`/`dstOffset` 取任意值都满足 `offset + size <= 0x100001000`（原文还指出"负偏移"也成立：即使 `0xFFFFFFFF`（-1）也小于 hidl_memory 大小）。于是：
  - **越界写**：srcOffset 指向共享内存内的可控数据、dstOffset 指向共享内存外的任意地址 → 服务把源数据写到越界目标（原文示意图）；
  - **越界读**：srcOffset 指向共享内存外的目标、dstOffset 指向共享内存内 → 服务把越界内容拷回共享内存供客户端读取（原文示意图）。
  得到相对共享内存映射基址、跨度约 4GB 的任意读/写。
- **目标筛选条件**（原文寻找利用目标的标准）：HAL 服务需 ① 编译为 32 位；② 接收共享内存作为输入；③ 边界检查用未截断的 size；另加可靠性偏好 ④ AOSP 有默认接口（供应商常原样沿用，影响多个厂商）；⑤ 普通无特权应用可直接访问（多数 HAL 只对系统服务开放，但少数如 CAS 可被普通 app 直连）。`android.hardware.cas`（MediaCasService，解扰接口 descramble）全部满足；它与 DRM 类的 MediaDrmServer 从 API 到内部都很像。

## 触发条件

- Android 8.0/8.1（Project Treble + HIDL）设备，存在未修复的 32 位 HAL 服务，接收 `hidl_memory` 共享内存并在按 64 位（未截断）`getSize()` 校验后使用客户端给的偏移读写。
- 修复情况（原文）：Google 于 2018-07-01 安全更新修补该漏洞（CVE-2018-9411），2018-09-01 更新含其它补丁；未打补丁的设备受影响。
- 目标服务可从普通应用直接调用（如 MediaCasService），客户端能把 ashmem fd 与 `mSize` 打包成 hidl_memory 发送。
- 服务为 32 位进程（64 位进程无截断，不触发）。

## 利用步骤

1. 按条件筛选 32 位 HAL 服务（32 位 / 接收共享内存 / 未截断 size 校验 / AOSP 默认接口 / 普通 app 可达）→ 选 `android.hardware.cas` 的 MediaCasService 解扰接口。
2. 准备 ashmem，构造 `hidl_memory`：`mName="ashmem"`、`mHandle` 带 ashmem fd、`mSize` 取 `0x100001000` 这类大于 `UINT32_MAX` 的值（低 32 位即实际映射大小，如 `0x1000`）。
3. 构造 `srcBuffer`：`heapBase` 指向该 hidl_memory，`srcBuffer.size` 取 `> 0xFFFFFFFF`（绕过 `validateRangeForSize` 的尺寸上限），`srcOffset`/`dstOffset` 设为想要的偏移。
4. 调用 descramble：`mapMemory` 只映射低 32 位，`validateRangeForSize` 对照 64 位 `getSize()` 通过 → 服务按 `srcOffset`/`dstOffset` 从源拷贝到目标。
5. 验证原语：dstOffset 越界即越界写、srcOffset 越界即越界读（结果落在共享内存内可读回）。

## PoC

原文未附源码级 PoC（完整 exp 在外部仓库，针对 Pixel 2 2018 年 5 月安全更新）；关键参数示意：

```text
hidl_memory mem = { mName: "ashmem", mHandle: { fd }, mSize: 0x100001000 }
  -> AshmemMapper::mapMemory: mmap(0, 0x100001000 /*size_t 截断=0x1000*/, ...) 仅映射 0x1000 字节
  -> srcMem->getSize() 仍返回 0x100001000

srcBuffer = { heapBase: mem, offset: <任意>, size: 0x100000000 /* > UINT32_MAX */ }
  -> validateRangeForSize(offset, 0x100000000, 0x100001000) 通过
  -> srcOffset 在共享内存内、dstOffset 越界 = 越界写
  -> srcOffset 越界、dstOffset 在共享内存内 = 越界读
```

## 变体与关联

- 关联（利用链续卡）：[[mobile-android-mediacas-linker-gap-thread-stack-hijack-rop-tee]] —— 用本卡的越界读写完成确定性地址泄漏、阻塞线程栈劫持与 ROP（`/dev/qseecom` ioctl 访问 TEE）。
- 通用模式：C/C++ 中 64 位长度字段在 32 位进程传给 `size_t`/`unsigned long` 形参（`mmap`、`read`、`recv` 等）被截断，而校验/记账仍用 64 位原值 → "校验的大小 ≠ 实际映射/分配的大小"型越界。审计要点：`mmap(0, x.size(), ...)` 后的对象是否保存 64 位 size；`size_t n = getSize()` 的截断赋值是安全对照。
- 影响面：`hidl_memory` 是 HIDL 通用结构，凡 32 位 HAL 直接按 64 位 `mSize` 做边界检查的都可能受影响——这也是它同时影响多个高权限服务的原因。
- 边界：64 位 HAL 服务不受影响；已打 2018-07 补丁（按实际映射/截断后大小校验或拒绝超大 size）后不成立；服务端若额外校验 `srcBuffer.size <= getSize()` 的 32 位形式或重新映射后取截断值，原始偏移不再有效。

## 检测与防御

- 检测：审计 32 位 HAL/本地服务里 `hidl_memory.size` 的流向：`mmap` 长度截断、范围校验使用 `(uint64_t)getSize()` 而非截断到 `size_t` 的值；对入口构造 `mSize > UINT32_MAX` 的 ashmem 做 fuzz（观察是否仍通过校验）。
- 防御：打 2018-07-01 及之后安全补丁；代码中统一以截断到 `size_t` 的实际映射长度做边界检查（或 `if (mem.size() > SIZE_MAX) return BAD_VALUE;`）；HAL 服务优先 64 位化；SELinux 收敛可直接访问 HAL 的客户端域；不要在边界检查后继续使用 64 位声称大小推导的偏移。
