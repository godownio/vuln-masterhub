---
id: binary-pwn-kernel-android-root-addrlimit-cred-caps-selinux-enforcing-bypass
title: Android 内核 root 绕过缓解：thread_info.addr_limit=0xffffffffffffffff + cred uid/gid=0 与 capabilities=0xffffffffffffffff + selinux_enforcing=0；Android 未启用 KASLR（arm64 内核基址固定 0xffffffc000000000），UAF 仍需喷射/ret2dir
type: scenario
domain: binary
path: binary/pwn/kernel
technique: android-kernel-root-addrlimit-cred-caps-selinux-enforcing-bypass
tags:
- android
- kernel
- root
- selinux
- addr-limit
- cred
- capabilities
- kaslr
- privilege-escalation
- bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1533
  verified_at: '2026-12-22T14:07:18+08:00'
  notes: 已对照原文核对：addr_limit=0xffffffffffffffff、cred uid/gid=0 与 capabilities=0xffffffffffffffff、selinux_enforcing=0 的 root 收尾与原文一致；Android 未启用 KASLR/arm64 基址固定 0xffffffc000000000、UAF 需喷射或 ret2dir 亦为原文表述；dedup_review 成立（与 CVE-2019-2215 具体链仅同 sink，触发/环境不同）；已删除正文中的厂商名；原文图片为外链未下载
url: /docs/binary/pwn/kernel/binary-pwn-kernel-android-root-addrlimit-cred-caps-selinux-enforcing-bypass/
draft: false
kb_aliases:
- addr_limit 0xffffffffffffffff
- selinux_enforcing 置 0
- capabilities 0xffffffffffffffff
- Android 未启用 KASLR
- arm64 内核基址 0xffffffc000000000
- root 工具绕过缓解
- ret2dir 与堆喷射
- uid/gid 改 0
---

## 一句话结论

Android 内核 root 工具在拿到内核写能力后，通过把 `thread_info` 的 `addr_limit` 改为 `0xffffffffffffffff` 放开内核地址访问范围、把 cred 的 `uid/gid` 改为 0 且 `capabilities` 改为 `0xffffffffffffffff`、把内核全局变量 `selinux_enforcing` 置 0 关闭 SELinux，绕过 User Permission、SELinux 等缓解拿到 root；原文（2016 年）指出 Android 未启用 KASLR，arm64 内核固定从 `0xffffffc000000000` 开始，可直接读写内核，但内核堆地址仍不可预知，CVE-2015-3636（pingpong）这类 UAF 仍需堆喷射或 ret2dir。

## 原理

- **addr_limit**：`addr_limit` 用于限制一个线程的虚拟地址访问范围（0 至 addr_limit）；改成 `0xffffffffffffffff` 表示全部 64 位地址都可访问。
- **Android 未启用 KASLR**：原文称 Android 至今没有启用 KASLR，arm64 内核一般都固定在 `0xffffffc000000000` 开始的虚拟地址上，没有随机化，「也就是说可以随意读写内核了」。
- **内核堆仍随机**：虽然 Android 没有 KASLR，但内核堆的地址依旧不可预知（相当于一种随机化）；利用 CVE-2015-3636（pingpong）这类 UAF 类型漏洞必须用到喷射或 ret2dir 这类内存掩盖（heap spray/掩蔽）技术。
- **cred 与 capabilities**：一般将 `uid`、`gid` 修改为 0（0 是 root 的 uid），即此线程拥有 root 权限；`capabilities` 修改为 `0xffffffffffffffff` 掩盖所有比特位，表示拥有所有 capability；至此 user permissions 缓解被绕过，也可以把自己伪造成其他任意用户。
- **selinux_enforcing**：把内核中的全局变量 `selinux_enforcing` 设为 0 后，SELinux 相当于被关闭，绕过 SELinux 缓解。
- **为什么成立**：这些缓解最终都依赖内核里可写的状态——`addr_limit` 是 access_ok 判断地址是否合法的上限，`cred` 的 uid/gid 与 capability 是权限判定的依据，`selinux_enforcing` 是 SELinux 强制模式的开关；一旦有内核写原语（如 UAF 利用），直接改这些字段即可让后续权限检查全部放行。

## 触发条件

- 已取得内核任意写（或 root 工具已在内核态执行），例如 UAF 等内核漏洞利用的收尾阶段。
- 目标为 Android，原文语境为 arm64、未启用 KASLR（内核基址固定 `0xffffffc000000000`）。
- 存在 `thread_info->addr_limit`（早期内核结构）、`cred` 中的 uid/gid/capabilities 字段与 `selinux_enforcing` 全局变量（SELinux 强制模式）。
- 原文未给出具体偏移与利用代码。

## 利用步骤

1. 将 `thread_info` 中的 `addr_limit` 改为 `0xffffffffffffffff`，放开全部 64 位地址访问（配合固定的内核基址可任意读写内核）。
2. 将当前线程 cred 的 `uid`、`gid` 修改为 0；将 `capabilities` 修改为 `0xffffffffffffffff`。
3. 将内核全局变量 `selinux_enforcing` 设为 0，关闭 SELinux。
4. 至此 User Permission 与 SELinux 等缓解被绕过，获得 root，并可伪装成其他任意用户。

## PoC

无 PoC：原文为科普/综述文章，未提供利用代码或偏移。原文给出的写入值：

```text
thread_info->addr_limit = 0xffffffffffffffff   # 放开全部 64 位地址
cred->uid = cred->gid = 0                      # root 的 uid
cred->capabilities = 0xffffffffffffffff        # 拥有所有 capability
selinux_enforcing = 0                          # 关闭 SELinux
# 原文：Android 未启用 KASLR，arm64 内核基址固定 0xffffffc000000000
# 原文：内核堆地址仍不可预知，CVE-2015-3636(pingpong) 等 UAF 需喷射或 ret2dir
```

## 变体与关联

- 同类原语（addr_limit → pipe kmemcpy → cred）详细链：[[binary-pwn-kernel-thread-info-addr-limit-stack-mask-pipe-arb-rw-cred-lpe]]
- 具体漏洞利用中的同一收尾步骤：[[binary-pwn-kernel-cve-2019-2215-binder-thread-uaf-iovec-addrlimit-cred-lpe]]（CVE-2019-2215 改写 addr_limit 后改 cred/SELinux/seccomp）、[[binary-pwn-kernel-cve-2014-3153-futex-requeue-rt-waiter-plist-addrlimit-cred-lpe]]
- 原文科普部分给出的其它缓解绕过方向：DEP/PXN 用 ROP/JOP/stack pivot，或改写 JIT 编译器所用内存，Android 用户态用 mprotect/mmap 把内存改为可执行；ASLR/KASLR 用堆喷射与信息泄露；User Permission 可借各 App 权限组合或 App 间交互漏洞（如 Android FileProvider）；TrustZone 可先攻有权限的 service 进程（drmservice、gatekeeper）并 Fuzz 接口。
- 边界：原文为 2016 年状态；后续 Android 内核若启用 KASLR、SMEP/SMAP、SELinux 加固（如 selinux_enforcing 只读、cred 保护）或内核结构变化（thread_info 不再内嵌 addr_limit）时，这些步骤需相应调整（原文未涉及）。

## 检测与防御

- 防御：内核启用 KASLR、SMEP/SMAP；保持 SELinux enforcing 并对内核关键全局变量（selinux_enforcing、cred 等）做保护；及时打内核补丁；system 分区只读挂载与 Verified Boot 限制修改（原文提到的厂商缓释）。
- 检测：SELinux 被改为 permissive/disabled；进程 uid 异常变为 0；内核内存被改写（内核完整性/root 检测）。
- 原文提醒：及时升级系统修复 bug，App 自动更新与系统升级也属于缓解手段。
