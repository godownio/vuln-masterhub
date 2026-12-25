---
id: binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow
title: VirtualBox 3D 加速 crUnpackExtendProgramParameters4fvNV 整数溢出（CVE-2018-2830）：guest 可控 num 令 num*4*sizeof(GLfloat) 溢出，crAlloc 只分到小块后 4*num 次循环写 params 堆溢出
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-sharedopengl-programparameters4fv-num-int-overflow
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- opengl
- sharedopengl
- unpacker
- integer-overflow
- heap-overflow
- 3d-acceleration
cve:
- CVE-2018-2830
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:18:46+08:00'
  notes: 已对照原文及图02/03核对：crUnpackExtendProgramParameters4fvNV(num=READ_DATA(16)可控，crAlloc(num*4*sizeof(GLfloat))溢出，for i<4*num 写params堆溢出)，补丁num>=UINT32_MAX/(4*sizeof(GLfloat))，CVE-2018-2830、4月补丁与原文一致；修正了触发条件中误挂的PoC环境括注(原文PoC仅属CVE-2018-2687)；原文未给完整利用链与受影响版本，未填；未实测
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow/
draft: false
kb_aliases:
- CVE-2018-2830
- VirtualBox 3D 加速整数溢出
- crUnpackExtendProgramParameters4fvNV
- glProgramParameters4fvNV 堆溢出
- VirtualBox OpenGL 解包器溢出
- 3D 加速 攻击面 堆溢出
---

## 一句话结论

VirtualBox 3D 加速启用后，guest 的 OpenGL 命令经 Chromium/OpenGL 服务通道进入宿主侧解包函数 `crUnpackExtendProgramParameters4fvNV`：`num = READ_DATA(16, GLuint)` 完全由 guest 消息控制，`crAlloc(num * 4 * sizeof(GLfloat))` 发生 32 位整数溢出而只分到极小缓冲；随后 `for (i = 0; i < 4 * num; i++) params[i] = READ_DATA(20 + i * 4, GLfloat)` 按溢出后的巨大次数写 `params`，造成宿主机堆越界写（CVE-2018-2830；Oracle 2018 年 4 月补丁新增 `num >= UINT32_MAX / (4 * sizeof(GLfloat))` 上界检查修复）。

## 原理

- **攻击面前提**：VirtualBox 3D 加速功能用 Chromium 库实现 OpenGL 渲染；只有手动勾选 VM 设置 Display → Screen → Acceleration → Enable 3D Acceleration 后，guest 里的 OpenGL 应用才能把渲染命令发给宿主运行的 Chromium 服务。启用该项时不会有任何警告或对话框，Oracle 文档也警告启用会扩大攻击面。
- **入口函数**：OpenGL 扩展命令（NV 系列 `glProgramParameters4fvNV`）在宿主侧 packed 消息由 `crUnpackExtendProgramParameters4fvNV(void)` 解析，无参数，直接 `READ_DATA(offset, type)` 从 guest 发来的消息缓冲中按下标取字段：`target = READ_DATA(8, GLenum)`、`index = READ_DATA(12, GLuint)`、`num = READ_DATA(16, GLuint)`。
- **漏洞点 [1]（整数溢出）**：`GLfloat *params = (GLfloat *) crAlloc(num * 4 * sizeof(GLfloat));` 按 guest 给的 num 计算分配大小且未做上界检查；num 取特定值使 `num * 4 * sizeof(GLfloat)` 整数溢出回绕成很小的值，crAlloc 只返回一个小缓冲（远小于 4*num 个 float 所需空间）。
- **漏洞点 [2]（堆越界写）**：`if (params) { for (i = 0; i < 4 * num; i++) params[i] = READ_DATA(20 + i * 4, GLfloat); ... }` 循环上限直接用 `4 * num`，写入次数远大于实际分配大小；每次写入值取自 `READ_DATA(20 + i*4, GLfloat)`（guest 消息缓冲），越界覆盖 params 之后的宿主堆。
- **修复对照**：补丁在 crAlloc 之前加 `if (num >= UINT32_MAX / (4 * sizeof(GLfloat))) { crError("crUnpackExtendProgramParameters4fvNV: parameter 'num' is out of range"); return; }`，保证 `num * 4 * sizeof(GLfloat)` 不会溢出。
- **背景**：属于 2017 年 7 月起 ZDI 接收的第一批 VirtualBox 3D 加速漏洞（Vasily Vasiliev 发现）；另有研究者独立发现同一漏洞（Marche147）；同一攻击模式的相似漏洞 ZDI-18-686 在同系列 7 月补丁中修复。

## 触发条件

- VirtualBox 启用 3D 加速（默认关闭，启用时无警告），guest 能通过 OpenGL 通道向宿主 Chromium 服务发扩展命令。
- 目标版本存在 `crUnpackExtendProgramParameters4fvNV` 的未校验 num 乘法的实现（Oracle 2018 年 4 月补丁前）。
- guest 内可运行构造 OpenGL 扩展消息的代码，能控制消息里的 num 字段（即 glProgramParameters4fvNV 调用的参数个数）。

## 利用步骤

1. 在宿主机 VM 设置 → Display → Screen → Acceleration 勾选 Enable 3D Acceleration；启动 guest 并确认 Guest Additions 的 OpenGL 通道可用。
2. 构造发往宿主 Chromium 服务的 OpenGL 扩展消息：选择 NV 系 ProgramParameters4fvNV 扩展号，让消息偏移 16 处的 `num` 取使 `num * 4 * sizeof(GLfloat)` 溢出为小值的数（target/index 取合法枚举，过掉后续 switch 检查）。
3. 触发解包：crAlloc 只分到极小缓冲，随后 `4*num` 次 `params[i] = READ_DATA(...)` 写穿该缓冲，覆盖相邻宿主堆数据。
4. 后续：出处只给出漏洞代码与补丁，未给完整逃逸链；实际利用需在测得宿主堆布局后借越界写改动宿主对象/指针完成提权或逃逸（思路可参考同路径 SharedOpenGL 逃逸卡）。

## PoC

分析型示意图（仅示意消息字段与漏洞代码，非可执行利用；出处未提供本 CVE 的 PoC 文件）：

```c
/* 宿主侧解包逻辑（漏洞代码）与补丁要点 */
void crUnpackExtendProgramParameters4fvNV(void) {
    GLenum target = READ_DATA(8, GLenum);
    GLuint index  = READ_DATA(12, GLuint);
    GLuint num    = READ_DATA(16, GLuint);          /* guest 可控 num */
    /* [1] 补丁在此加：if (num >= UINT32_MAX/(4*sizeof(GLfloat))) { crError(...); return; } */
    GLfloat *params = (GLfloat *) crAlloc(num * 4 * sizeof(GLfloat));  /* 整数溢出→小块 */
    if (params) {
        GLuint i;
        for (i = 0; i < 4 * num; i++)               /* [2] 4*num 次写入，越界写堆 */
            params[i] = READ_DATA(20 + i * 4, GLfloat);
        cr_unpackDispatch.ProgramParameters4fvNV(target, index, num, params);
        crFree(params);
    }
}
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-shadersource-heap-overflow-crconnection-system]]（同一 3D 加速 SharedOpenGL 攻击面另一解包器 `crUnpackExtendShaderSource` 的堆溢出 + CRConnection/RCE 逃逸链）、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-svcgetbuffer-uninitialized-heap-leak-cve-2019-2446]]（同攻击面的宿主堆信息泄露）。
- 同类：[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow]]（同一出处里同样 `crAlloc(n * sizeof(GLUint))` 整数溢出的另一 sink，CVE-2018-2687）。
- 变体：同一漏洞模式的相似漏洞 ZDI-18-686（2018 年 7 月补丁修复）。
- 边界：需 3D 加速开启；出处止于漏洞与补丁分析，未给完整利用链，故置信度 medium。

## 检测与防御

- 修复：升级到包含 Oracle 2018 年 4 月补丁的 VirtualBox（加入 num 上界检查）。
- 加固：生产环境或承载不可信 guest 的宿主机不启用 3D Acceleration（关闭该项即不暴露此攻击面）；按 Oracle 文档建议保持关闭。
- 检测：guest 侧异常大 num 的 glProgramParameters4fvNV 调用或畸形扩展消息、宿主 VBoxOGL 相关进程异常崩溃或堆破坏日志。
