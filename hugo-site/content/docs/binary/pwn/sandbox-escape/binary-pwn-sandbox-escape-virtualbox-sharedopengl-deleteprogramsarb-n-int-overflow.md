---
id: binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow
title: VirtualBox 3D 加速 crServerDispatchDeleteProgramsARB 整数溢出（CVE-2018-2687）：guest 可控 n 使 n*sizeof(GLUint) 溢出，crAlloc 小分配后按 n 循环写 pLocalProgs 堆溢出
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- opengl
- sharedopengl
- server-dispatch
- integer-overflow
- heap-overflow
- 3d-acceleration
cve:
- CVE-2018-2687
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:19:00+08:00'
  notes: 已对照原文及图08/09核对：crServerDispatchDeleteProgramsARB n可控，crAlloc(n*sizeof(GLUint))溢出，for i<n pLocalProgs[i]=crServerTranslateProgramID(programs[i])堆越界写，补丁n>=UINT32_MAX/sizeof(GLUint)，CVE-2018-2687、1月补丁、Ubuntu访客PoC外链(未复述)与原文一致；dedup的likely_duplicate(对unpack-programparameters4fv)已核为同模式但函数/CVE/sink不同，判独立保留；原文未给受影响版本，未填；未实测
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow/
draft: false
kb_aliases:
- CVE-2018-2687
- crServerDispatchDeleteProgramsARB
- glDeleteProgramsARB 堆溢出
- VirtualBox OpenGL 服务端分发 整数溢出
- pLocalProgs 堆溢出
---

## 一句话结论

VirtualBox 3D 加速启用后，guest 的 `glDeleteProgramsARB(n, programs)` 进入宿主服务端分发函数 `crServerDispatchDeleteProgramsARB`：`n` 由 guest 可控，`pLocalProgs = (GLuint *) crAlloc(n * sizeof(GLUint))` 发生 32 位整数溢出而只分配到很小的缓冲；随后 `for (i = 0; i < n; i++) pLocalProgs[i] = crServerTranslateProgramID(programs[i]);` 按 n 次写入 `pLocalProgs` → 堆越界写（CVE-2018-2687；补丁在函数开头加 `if (n >= UINT32_MAX / sizeof(GLUint))` 检查；出处另附在 Ubuntu 访客虚拟机下使用的 PoC 文件）。

## 原理

- **攻击面**：3D 加速启用后 guest 的 OpenGL 命令经 Chromium 服务进入宿主；ARB 程序对象命令 `glDeleteProgramsARB` 在宿主服务端由 `crServerDispatchDeleteProgramsARB(GLsizei n, const GLuint *programs)` 处理（`SERVER_DISPATCH_APIENTRY`）。
- **漏洞点 [1]（整数溢出）**：`GLuint *pLocalProgs = (GLuint *) crAlloc(n * sizeof(GLUint));` 分配数组大小按 guest 给的 `n` 计算且未做上界检查；n 取特定值使 `n * sizeof(GLUint)` 整数溢出回绕成小值，只拿到小缓冲。`if (!pLocalProgs) { crError("crServerDispatchDeleteProgramsARB: out of memory"); return; }` 只检查空指针，不检查大小。
- **漏洞点 [2]（堆越界写）**：`for (i = 0; i < n; i++) { pLocalProgs[i] = crServerTranslateProgramID(programs[i]); }` 按 n 次把 `crServerTranslateProgramID(programs[i])` 写入 `pLocalProgs`，写入次数远超实际分配 → 越界覆盖相邻宿主堆；循环后还依次调用 `crStateDeleteProgramsARB(n, pLocalProgs)`、`cr_server.head_spu->dispatch_table.DeleteProgramsARB(n, pLocalProgs)` 再 `crFree(pLocalProgs)`。
- **修复对照**：补丁 [1] 在函数开头加 `if (n >= UINT32_MAX / sizeof(GLUint)) { crError("crServerDispatchDeleteProgramsARB: parameter 'n' is out of range"); return; }`，避免 `n * sizeof(GLUint)` 溢出。
- **模式复现性**：出处指出这种“用户可控数量 × sizeof 的 crAlloc 整数溢出 + 循环拷贝”模式在（3D 加速）代码里出现很多次（同篇 CVE-2018-2830 即另一例）；与 Vasily Vasiliev 发现的 CVE-2018-2830 一样属于第一批 3D 加速漏洞。

## 触发条件

- VirtualBox 开启 3D 加速；目标版本存在未校验 n 上界的 `crServerDispatchDeleteProgramsARB`（Oracle 2018 年 1 月补丁前）。
- guest 调用 `glDeleteProgramsARB(n, programs)` 且 n 取使 `n * sizeof(GLUint)` 溢出的值（programs 指针可指向 guest 提供的数组）。
- guest 能运行构造/发送畸形 OpenGL 命令的代码；出处 PoC 在 Ubuntu 访客虚拟机下使用。

## 利用步骤

1. 宿主机启用 3D Acceleration，guest 内构造 `glDeleteProgramsARB(n, programs)` 调用或直接组对应 Chromium 消息。
2. `n` 取使 `n * sizeof(GLUint)` 回绕为小值的数，crAlloc 返回小缓冲后循环 `pLocalProgs[i] = crServerTranslateProgramID(programs[i])` 写穿该缓冲；溢出内容由 programs[i] 经 ProgramID 转换后的值决定。
3. 宿主继续以 (n, pLocalProgs) 调用 crStateDeleteProgramsARB 与 SPU dispatch_table.DeleteProgramsARB，可进一步把被破坏的堆数据带进后续状态处理。
4. 后续：出处给出可触发该漏洞的 PoC（链接）但本卡不复述；完整逃逸需结合宿主堆布局（可参考同路径 SharedOpenGL 逃逸卡）。

## PoC

```c
/* 宿主侧漏洞代码（节选） */
void SERVER_DISPATCH_APIENTRY crServerDispatchDeleteProgramsARB(GLsizei n, const GLuint *programs)
{
    /* 补丁 [1] 在此加：if (n >= UINT32_MAX / sizeof(GLUint)) { crError("...out of range"); return; } */
    GLuint *pLocalProgs = (GLuint *) crAlloc(n * sizeof(GLUint));   /* [1] 整数溢出→小块 */
    GLint i;
    if (!pLocalProgs) { crError("crServerDispatchDeleteProgramsARB: out of memory"); return; }
[2] for (i = 0; i < n; i++) {                                       /* 按 n 次写入 → 堆越界写 */
        pLocalProgs[i] = crServerTranslateProgramID(programs[i]);
    }
    crStateDeleteProgramsARB(n, pLocalProgs);
    cr_server.head_spu->dispatch_table.DeleteProgramsARB(n, pLocalProgs);
    crFree(pLocalProgs);
}
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow]]（同一出处中同样“crAlloc(num * ...) 整数溢出 + 循环写”的另一 sink，CVE-2018-2830）、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-trackmatrix-address-oob-write]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-shadersource-heap-overflow-crconnection-system]]（SharedOpenGL 完整逃逸链）。
- 变体：同类 crAlloc(n * sizeof(...)) 溢出模式在出处中被指出“在代码里出现了很多次”，可沿同一模式排查其他 Dispatch/Unpack 函数。
- 边界：n 为 GLsizei（有符号 32 位，取正值才能进入 `i < n` 循环）；循环后还会调用 crStateDeleteProgramsARB / 分发到 SPU，宿主可能提前崩溃；出处未展开利用细节，置信度 medium。

## 检测与防御

- 修复：升级到含 Oracle 2018 年 1 月补丁的 VirtualBox（函数开头增加 n 上界检查）。
- 加固：不可信 guest 不启用 3D Acceleration；关闭 SharedOpenGL 整体消除该攻击面。
- 检测：guest 侧 glDeleteProgramsARB 的 n 异常巨大、宿主 VBoxOGL 进程崩溃/堆破坏日志，以及 crAlloc 分配大小远小于循环次数的调用轨迹。
