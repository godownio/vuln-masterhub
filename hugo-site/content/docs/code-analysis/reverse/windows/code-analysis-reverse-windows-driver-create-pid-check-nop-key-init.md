---
id: code-analysis-reverse-windows-driver-create-pid-check-nop-key-init
title: NOP 掉驱动设备打开例程的进程 ID 校验（jnz 75 3C → 90 90）：用户态 CreateFile 打开设备即可无条件完成密钥初始化
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: driver-create-pid-check-nop-createfile-key-init
tags:
- reverse
- windows
- driver
- patch
- nop
- kernel
- createfile
- key-init
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1536
  verified_at: '2026-12-22T14:48:41+08:00'
  notes: 已对照原文核对；字节补丁 75 3C 改 90 90 与原文一致；图片未下载，仅依据正文核对
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-driver-create-pid-check-nop-key-init/
draft: false
kb_aliases:
- 驱动进程 ID 校验 NOP 绕过
- jnz 75 3C 改 90 90
- 设备打开例程 密钥初始化
- CreateFile 打开驱动设备 触发
- IRP_MJ_CREATE 进程校验
- 驱动密钥初始化 绕过
- 条件跳转 NOP 补丁
---

## 一句话结论

某驱动把"初始化密钥"放在设备打开（IRP_MJ_CREATE）例程里，但先用当前进程 PID 与固定值比较、不相等就 `jnz` 跳过赋值；把该 `jnz short` 的机器码 `75 3C` 原地改成 `90 90`（两条 NOP）后，从用户态用 `CreateFile("\\.\<设备名>", ...)` 打开驱动设备，就会无条件走到赋值分支，完成密钥初始化，供卸载例程里的解密函数使用。

## 原理

- **初始化时机**：提示"密钥会在驱动设备被打开的时候初始化"——驱动把密钥变量（原文称参数 P）的赋值放在设备创建例程（IRP_MJ_CREATE 分发函数，原文 `0x1102A`）里，而卸载例程（`0x110A4`）末尾调用的解密函数（`0x11482`）会用到 P。
- **PID 门限**：该例程先取当前进程 ID 与固定值比较，不相等则 `jnz short loc_11080` 跳过后续赋值。原文认为很难让调用进程的 PID 等于该固定值，于是直接改二进制：把 2 字节条件跳转 `75 3C` 原地换成 `90 90`，比较结果不再影响执行流，顺序执行就会落到赋值处。
- **用户态触发**：`CreateFile("\\.\<符号链接名>", GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)` 会对该设备对象发出 IRP_MJ_CREATE，进入上面的分发例程。
- **定位跳转**：`75 xx` 是 `jnz rel8`（opcode `75` + 1 字节相对偏移，原文 `75 3C`），共 2 字节；在十六进制编辑器里结合周围字节特征搜索定位，避免误改同码。
- **为什么成立**：NOP 不改变标志位也不改变控制流，只是把"条件跳过"变成"继续执行"；补丁不改变文件大小与布局。改完还要重算 PE 校验和，否则驱动不能启动（见关联卡）。

## 触发条件

- 驱动在设备打开路径上用进程 ID/进程身份做门限，校验失败就跳过密钥或状态初始化。
- 能修改驱动文件并重新加载（测试签名/关闭签名强制/调试环境，或改后重签名）。
- 知道设备符号链接名，能从用户态调用 `CreateFile`。
- 驱动没有其它独立的调用方校验（如额外令牌检查），或可一并 patch。

## 利用步骤

1. IDA 找到 IRP_MJ_CREATE 例程（原文 `0x1102A`），确认 `cmp`/`jnz short` 校验与后面的赋值块。
2. 记录 `jnz short` 的机器码（原文 `75 3C`）。
3. 010 Editor 按上下文特征定位该 `75 3C`，改成 `90 90`。
4. 用 LordPE 的 checksum `?` 自动修正并保存（否则驱动不能启动）。
5. 加载驱动；运行用户态程序，`CreateFile` 打开设备（原文设备名已匿名化为 `\\.\<设备名>`）。
6. 停止驱动（卸载）即可触发使用 P 的解密例程。

## PoC

```c
#include <windows.h>
#include <stdio.h>

int main(void) {
    char Dname[] = "\\\\.\\<DeviceName>";   /* 原文设备名已匿名化 */
    HANDLE h = CreateFileA(Dname,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("open failed: %lu\n", GetLastError());
    } else {
        printf("open ok\n");
        CloseHandle(h);
    }
    return 0;
}
```

```text
字节补丁： 75 3C  ->  90 90
```

## 变体与关联

- 变体：把 `jnz` 改成无条件 `jmp`（`EB xx`）也能始终走赋值分支；或把 `cmp`+`jnz` 整段 NOP。
- 变体：门限也可能是进程名、令牌或调用序号；静态 patch 思路相同。
- 关联：[[code-analysis-reverse-windows-driver-pe-unload-assignment-reloc-checksum-patch]]（同篇的 PE 补丁与校验和）、[[code-analysis-reverse-windows-windbg-pe-entry-rva-breakpoint-runtime-decrypt-dump]]（用 WinDbg 在卸载例程断点取解密结果）。
- 边界：有签名/完整性校验时补丁会失效；`75 xx` 需结合上下文定位；驱动若还有其它校验，单独 NOP 一处可能不够。

## 检测与防御

- 防御：驱动签名与文件完整性校验；敏感状态初始化不要只靠一个可被 NOP 的条件跳转（可加多因子校验与代码自检）。
- 检测：驱动文件哈希/签名异常、`75 xx` 被替换为 `90 90` 的字节级改动；加载未签名驱动告警。
- 分析侧：在 WinDbg 中给 IRP_MJ_CREATE 例程下断，对比 `CreateFile` 前后密钥变量是否被赋值。
