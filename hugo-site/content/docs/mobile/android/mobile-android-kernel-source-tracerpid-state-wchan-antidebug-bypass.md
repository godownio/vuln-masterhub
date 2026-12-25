---
id: mobile-android-kernel-source-tracerpid-state-wchan-antidebug-bypass
title: Android 内核源码级反调试绕过：改 fs/proc/array.c 的 task_state_array（T/t→S）与 TracerPid=0、fs/proc/base.c 的 proc_pid_wchan（symname 含 trace 返回 sys_epoll_wait），重编内核重打 boot.img 刷入
type: scenario
domain: mobile
path: mobile/android
technique: android-kernel-source-tracerpid-state-wchan-antidebug-bypass
tags:
- android
- kernel
- anti-debug
- tracerpid
- wchan
- proc
- boot-image
- hammerhead
- reverse
- source-patch
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-16'
updated: '2026-12-16'
verification:
  verified_by: V1329
  verified_at: '2026-12-16T18:56:13+08:00'
  notes: 已对照原文全文核对（全文含24张 imgur 外链图均未能下载/读取，截图细节未验证）：环境（Ubuntu 18.10 建议 16.04、Android 6.0.1、Nexus5、short commit id cf10b7e、分支 android-msm-hammerhead-3.4-marshmallow-mr3、arm-eabi-4.6）、三处内核修改（array.c task_state_array 索引4/8 改 S (sleeping)、proc_pid_status 的 ppid,0、base.c proc_pid_wchan 对含 trace 的 symname 返回 sys_epoll_wait）、编译命令（ARCH=arm SUBARCH=arm、make hammerhead_defconfig、CROSS_COMPILE=arm-eabi- -j4、timeconst.pl 的 if (!defined(@val))→if (!@val)）、unmkbootimg/mkbootimg 参数与 cmdline、fastboot 刷入流程均与原文一致。原文环境为测试环境未声明受影响版本，未设 affected_versions；无 sources/source_url/作者/URL/文章ID，无赛事名；5 个 wikilink 目标均存在；dedup top 为自身，其余 Frida/APatch/cpuinfo 等卡为不同场景非重复。
url: /docs/mobile/android/mobile-android-kernel-source-tracerpid-state-wchan-antidebug-bypass/
draft: false
kb_aliases:
- 修改内核源码绕过 TracerPid
- 绕过 TracePid 反调试二
- task_state_array T t 改为 S
- proc_pid_wchan 隐藏 trace
- TracerPid 恒为 0
- wchan ptrace_stop 改 sys_epoll_wait
- Android 内核反调试修改
- 解包重打 boot.img 刷内核
- hammerhead msm 3.4 内核
---

## 一句话结论

Android 反调试会用 `/proc/<pid>/status` 的 `TracerPid`/`State` 和 `/proc/<pid>/wchan` 判断进程是否被调试。在能解锁并刷入自编译 boot 的设备（原文 Nexus 5、Android 6.0.1、内核分支 `android-msm-hammerhead-3.4-marshmallow-mr3`）上修改内核源码三处：`fs/proc/array.c` 的 `task_state_array` 把 `T (stopped)`/`t (tracing stop)` 都改成 `S (sleeping)`、`proc_pid_status` 的 `seq_printf` 把 `tpid` 参数换成 `0`、`fs/proc/base.c` 的 `proc_pid_wchan` 在 `symname` 含 `"trace"` 时返回 `sys_epoll_wait`；交叉编译内核、修掉 `kernel/timeconst.pl` 的编译错误、用 `unmkbootimg` 解包原 `boot.img` 后以原 cmdline/偏移用 `mkbootimg` 重新打包并 `fastboot flash boot` 刷入，即可让这三类基于 proc 的反调试信号始终表现为“未调试”。

## 原理

- **反调试信号来源**：`/proc/<pid>/status` 由 `fs/proc/array.c` 的 `proc_pid_status` 输出：`State` 字段由 `get_task_state()` 从 `task_state_array` 取值（调试停止时为 `t (tracing stop)`，普通 stop 为 `T (stopped)`）；`TracerPid` 字段来自 `tpid`（存在 tracer 关系时非 0）。`/proc/<pid>/wchan`（以及 `/proc/<pid>/task/<tid>/wchan`）由 `fs/proc/base.c` 的 `proc_pid_wchan` 输出等待的内核符号：被 ptrace 停住时为 `ptrace_stop`（符号含 trace），非调试等待状态多为 `ep_poll` 等。三处都可泄露进程正被调试。
- **补丁 1：任务状态数组**（`msm/fs/proc/array.c` 的 `task_state_array`）：

  ```c
  "S (sleeping)",       /* 1 */
  "D (disk sleep)",     /* 2 */
  "S (sleeping)",       /* 4  ← 原 "T (stopped)" */
  "S (sleeping)",       /* 8  ← 原 "t (tracing stop)" */
  ```

  原索引 4/8 的 `T (stopped)`/`t (tracing stop)` 都改成 `S (sleeping)`，`get_task_state()` 对 stopped/trace stopped 任务不再输出 `T`/`t`（`State` 字段看不到调试态）。
- **补丁 2：TracerPid 输出**（`fs/proc/array.c` 的 `proc_pid_status`）：把 `seq_printf` 实参里的 `ppid, tpid,` 改为 `ppid, 0,`，`TracerPid` 恒为 0，不管是否有 ptrace 关系都不显示调试器 pid。
- **补丁 3：wchan 伪造**（`msm/fs/proc/base.c` 的 `proc_pid_wchan`，约 267 行）：在 `lookup_symbol_name(wchan, symname) >= 0` 分支追加判断：

  ```c
  else
  {   // 更改的内容
      if (strstr(symname, "trace"))
          return sprintf(buffer, "%s", "sys_epoll_wait");
      return sprintf(buffer, "%s", symname);
  }
  ```

  实际 wchan 符号名含 `trace`（如 `ptrace_stop`）时伪装成正常等待符号 `sys_epoll_wait`，其它符号照原样输出。
- **为什么需要重编译内核**：三处都在内核态 `fs/proc` 代码里，不能只在 App/SO 层 hook；需要改设备内核源码后重新编译并替换 boot 镜像中的 kernel。原文做法：由手机内核版本得到 git short commit id（`cf10b7e`），在 `msm` 仓库（`git clone https://android.googlesource.com/kernel/msm.git` 或清华镜像）`git branch -r --contains <short id>` 找远程分支，`git checkout -b android-msm-hammerhead-3.4-marshmallow-mr3 origin/android-msm-hammerhead-3.4-marshmallow-mr3`；再 clone 旧版交叉编译器 `arm-eabi-4.6`（新内核/新编译器/Clang 与 3.4 旧内核不匹配，会出现大量编译错误）并加入 `PATH`。
- **编译配置与错误修复**：`export ARCH=arm SUBARCH=arm`；`cd msm`；`make hammerhead_defconfig`；`make ARCH=arm CROSS_COMPILE=arm-eabi- -j4`。旧内核配新 Perl 会在 `kernel/timeconst.pl` 报 `@val` 定义判断错误：把 `if (!defined(@val))` 改为 `if (!@val)` 后可继续编译；编译产物在 `arch/arm/boot/`。
- **boot.img 解包/重打包**：用 `bootimg-tools`（`git clone https://github.com/pbatard/bootimg-tools.git && make`）中的 `./unmkbootimg -i boot.img` 解包原 boot，会输出可直接重建的 `mkbootimg` 命令行（含 base/pagesize/offsets/cmdline）；替换 `--kernel` 为新编译内核后按该命令行重建（原文 hammerhead 参数见 PoC），再 `adb reboot bootloader`、`fastboot flash boot bootnew.img`、`fastboot reboot` 刷入。刷前备份原 boot.img 防变砖。
- **边界**：需要解锁 bootloader 且能刷 boot 分区（或 root）；需要与设备完全匹配的内核源码/分支和 cmdline；新设备若有 AVB/verified boot、A/B 分区、签名校验需额外处理；若 App 还检测其它反调试信号（`/proc/self/maps`、ptrace 自附加、断点 timing、`/proc/self/task/*` 等），仅改这三处可能不足以完全绕过；修改内核后还可能被内核版本/编译指纹/boot 完整性检测发现。

## 触发条件

- 目标 Android App/加固壳依赖 `/proc/self/status` 的 `TracerPid`、`State`（`T`/`t`）或 `/proc/*/wchan`（`ptrace_stop`）检测调试器，或需在定制 ROM/安全研究设备上关闭这些信号。
- 设备 bootloader 已解锁，可 `fastboot flash boot`；持有目标设备对应的内核源码（本例 Nexus 5 / Android 6.0.1 / msm hammerhead 3.4）与可用交叉编译器（arm-eabi-4.6）；Linux 构建环境（原文 Ubuntu 18.10，建议 16.04）。
- 能提取原 boot.img 并取得其 mkbootimg 参数（base/pagesize/offsets/cmdline）。
- 设备未强制 verified boot 或已关闭校验。

## 利用步骤

1. 确认设备内核版本/分支：`uname -a` 或设置查看内核得到 git short commit id（原文 `cf10b7e`）；备份原 boot.img。
2. 准备源码与工具链：
   - `git clone https://android.googlesource.com/kernel/msm.git`（或 `https://aosp.tuna.tsinghua.edu.cn/kernel/msm.git`）；`git branch -r --contains cf10b7e`；`git checkout -b android-msm-hammerhead-3.4-marshmallow-mr3 origin/android-msm-hammerhead-3.4-marshmallow-mr3`。
   - `git clone https://android.googlesource.com/platform/prebuilts/gcc/linux-x86/arm/arm-eabi-4.6`（或清华镜像）；`export PATH=~/AndroidKernel/arm-eabi-4.6/bin:$PATH`。
3. 修改三处内核源码（见 PoC）：`fs/proc/array.c` 的 `task_state_array` 与 `proc_pid_status`、`fs/proc/base.c` 的 `proc_pid_wchan`。
4. 编译：`export ARCH=arm SUBARCH=arm`；`cd msm`；`make hammerhead_defconfig`；`make ARCH=arm CROSS_COMPILE=arm-eabi- -j4`。如遇 `kernel/timeconst.pl` 报错，将 `if (!defined(@val))` 改为 `if (!@val)` 再编译。
5. 重打包 boot：`git clone https://github.com/pbatard/bootimg-tools.git && make`；`./unmkbootimg -i boot.img` 得到解包结果与 mkbootimg 命令；把 `arch/arm/boot/` 下的新内核放入目录并按输出命令替换 `--kernel` 执行，生成 bootnew.img。
6. 刷入：`adb reboot bootloader` → `fastboot flash boot bootnew.img` → `fastboot reboot`。
7. 验证：启动后调试目标 App，查看 `/proc/<pid>/status` 中 `TracerPid` 为 0、`State` 非 `T`/`t`；`/proc/<pid>/wchan` 不显示 `ptrace_stop`（被伪装为 `sys_epoll_wait` 等）。

## PoC

```c
// 1) fs/proc/array.c: task_state_array（T/t → S）
static const char * const task_state_array[] = {
        "R (running)",          /*   0 */
        "S (sleeping)",         /*   1 */
        "D (disk sleep)",       /*   2 */
        "S (sleeping)",         /*   4  was "T (stopped)" */
        "S (sleeping)",         /*   8  was "t (tracing stop)" */
        "Z (zombie)",           /*  16 */
        "X (dead)",             /*  32 */
        "x (dead)",             /*  64 */
        "K (wakekill)",         /* 128 */
        "W (waking)",           /* 256 */
};

// 2) fs/proc/array.c: proc_pid_status 的 seq_printf 参数把 tpid 换成 0
seq_printf(m,
           "State:\t%s\n"
           "Tgid:\t%d\n"
           "Pid:\t%d\n"
           "PPid:\t%d\n"
           "TracerPid:\t%d\n"
           "Uid:\t%d\t%d\t%d\t%d\n"
           "Gid:\t%d\t%d\t%d\t%d\n",
           get_task_state(p),
           task_tgid_nr_ns(p, ns),
           pid_nr_ns(pid, ns),
           ppid, 0,                 // was: ppid, tpid,
           cred->uid, cred->euid, cred->suid, cred->fsuid,
           cred->gid, cred->egid, cred->sgid, cred->fsgid);

// 3) fs/proc/base.c: proc_pid_wchan（含 trace 的 wchan 符号改报 sys_epoll_wait）
static int proc_pid_wchan(struct task_struct *task, char *buffer)
{
    unsigned long wchan;
    char symname[KSYM_NAME_LEN];

    wchan = get_wchan(task);

    if (lookup_symbol_name(wchan, symname) < 0)
        if (!ptrace_may_access(task, PTRACE_MODE_READ))
            return 0;
        else
            return sprintf(buffer, "%lu", wchan);
    else
    {
        if (strstr(symname, "trace"))
            return sprintf(buffer, "%s", "sys_epoll_wait");
        return sprintf(buffer, "%s", symname);
    }
}
```

```bash
# 编译
export ARCH=arm
export SUBARCH=arm
cd msm
make hammerhead_defconfig
make ARCH=arm CROSS_COMPILE=arm-eabi- -j4
# 若报 kernel/timeconst.pl 错误：把 if (!defined(@val)) 改为 if (!@val) 后重试
# 产物在 arch/arm/boot/

# 解包/重打包 boot.img
git clone https://github.com/pbatard/bootimg-tools.git && make
./unmkbootimg -i boot.img
# 按输出命令替换 --kernel 为新内核，例如（原文 hammerhead 输出）：
mkbootimg --base 0 --pagesize 2048 --kernel_offset 0x00008000 --ramdisk_offset 0x02900000 \
  --second_offset 0x00f00000 --tags_offset 0x02700000 \
  --cmdline 'console=ttyHSL0,115200,n8 androidboot.hardware=hammerhead user_debug=31 maxcpus=2 msm_watchdog_v2.enable=1' \
  --kernel kernel --ramdisk ramdisk.cpio.gz -o bootnew.img

# 刷入
adb reboot bootloader
fastboot flash boot bootnew.img
fastboot reboot
```

## 变体与关联

- **同题材其它路线**：原文上一篇文章是直接修改内核/二进制 patch 绕过 TracerPid（无需重编源码）；App/SO 层反调试绕过见 [[mobile-android-frida-antidebug-dlsym-fake-pthread-create-offset-patch]]（Hook dlsym 伪造 pthread_create 或按 so 基址+偏移替换检测子函数）、[[mobile-android-frida-ptrace-slot-antidebug-spawn-resume]]（ptrace 占坑反 Frida，亦会检测 TracerPid）、[[mobile-android-cocos2dx-ptrace-inline-hook-modify-arg-cheat]]、[[ctf-reverse-ptrace-traceme-patch-stack-selfdecrypt-dump]]（PTRACE_TRACEME 反调试 patch 分支）。
- **变体**：可只改其中一处以定位 App 具体检测项；`task_state_array` 中 T/t 可改为任意正常状态；wchan 伪造目标可改为常见 `ep_poll` 等；`/proc/self/stat` 的 state 字段同源，同样会被 task_state_array 影响；有 root 时也可用内核模块/kprobe 改 proc 输出。
- **同族工作**：boot.img 解包/重打/刷内核的操作见 [[mobile-android-pixel-apatch-root-boot-img-slot]] 等。
- **边界**：需解锁 bootloader/刷机权限与匹配内核源码；verify boot、A/B slot、签名校验、SELinux、内核指纹一致性需考虑；若 App 还有其它反调试/完整性检测，仅改这三处不一定完全绕过。

## 检测与防御

- **检测（防守方）**：
  - App 端不要只依赖单一 proc 字段，交叉检测 `TracerPid`/`State`/`wchan` 与其它信号（`/proc/self/maps`、`/proc/self/task/*/comm`、`ptrace(PTRACE_TRACEME)` 返回值、断点/timing 等）；校验内核版本/`/proc/version`/build fingerprint、boot 完整性（dm-verity、AVB）、bootloader 锁状态；使用 Key Attestation 等平台证明。
  - 异常识别：`/proc/self/wchan` 返回值与实际阻塞状态不符（被 ptrace 停住时仍返回 `sys_epoll_wait`）；`TracerPid` 为 0 但断点/调试寄存器/自 ptrace 异常；非官方内核（`uname -r`、编译者/构建指纹异常）。
  - 设备/系统层：verified boot 失败、bootloader 解锁状态、kernel/boot 哈希与厂商签名不一致。
- **防御/加固**：厂商启用 AVB/verified boot 与 bootloader 锁定；App 检测 root/内核篡改与自定义 boot；关键反调试逻辑放 native/加壳/多路径校验，避免只看 `/proc` 单字段；检测到内核接口异常时可与服务器风控联动。
