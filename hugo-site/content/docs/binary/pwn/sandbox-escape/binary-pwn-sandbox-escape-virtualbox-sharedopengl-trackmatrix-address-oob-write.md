---
id: binary-pwn-sandbox-escape-virtualbox-sharedopengl-trackmatrix-address-oob-write
title: VirtualBox 3D 加速 crStateTrackMatrixNV 越界写（CVE-2018-2835）：address 只做 4 字节对齐检查无上界，以 address/4 为下标把 matrix/transform 写到 TrackMatrix 数组之外
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-sharedopengl-trackmatrix-address-oob-write
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- opengl
- sharedopengl
- state-tracker
- out-of-bounds-write
- 3d-acceleration
cve:
- CVE-2018-2835
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:18:54+08:00'
  notes: 已对照原文及图04/05核对：crStateTrackMatrixNV 仅检address&0x3对齐无上界，TrackMatrix[address/4]/TrackMatrixTransform[address/4]=matrix/transform 越界写，DIRTY位图，补丁加address>=g->limits.maxVertexProgramEnvParams，CVE-2018-2835、4月补丁与原文一致；原文未给完整利用链与受影响版本，未填；未实测
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-sharedopengl-trackmatrix-address-oob-write/
draft: false
kb_aliases:
- CVE-2018-2835
- crStateTrackMatrixNV
- glTrackMatrixNV 越界写
- TrackMatrix address 下标越界
- VirtualBox OpenGL 状态跟踪 越界写
---

## 一句话结论

VirtualBox 3D 加速下 guest 的 `glTrackMatrixNV(target=GL_VERTEX_PROGRAM_NV, address, matrix, transform)` 进入宿主状态跟踪函数 `crStateTrackMatrixNV`：`address` 由 guest 可控且**只检查 `address & 0x3`（4 字节对齐）**、没有上界检查，于是 `p->TrackMatrix[address / 4] = matrix; p->TrackMatrixTransform[address / 4] = transform;`（以及 `DIRTY(pb->trackMatrix[address/4], ...)`）以 address/4 为下标越界写到宿主 `CRProgramState` 的数组之外——写入位置（下标）可控、写入值受 switch 校验限定为合法枚举（CVE-2018-2835；补丁在 [1] 处补上 `address >= g->limits.maxVertexProgramEnvParams`）。

## 原理

- **攻击面**：3D 加速启用后 guest 的 OpenGL 调用经 Chromium 服务进入宿主状态跟踪代码；NV_vertex_program 的 `glTrackMatrixNV` 对应 `crStateTrackMatrixNV(GLenum target, GLuint address, GLenum matrix, GLenum transform)`。
- **校验只有对齐没有上界**：`if (target == GL_VERTEX_PROGRAM_NV) { if (address & 0x3) { /* addr must be multiple of four */ crStateError(...); return; } ... }`——address 只要能过 `& 0x3`（4 的倍数）就继续；matrix 经 switch 只接受 GL_NONE/GL_MODELVIEW/GL_PROJECTION/GL_TEXTURE/GL_COLOR/GL_MODELVIEW_PROJECTION_NV，transform 经 switch 只接受 GL_IDENTITY_NV/GL_INVERSE_NV/GL_TRANSPOSE_NV/GL_INVERSE_TRANSPOSE_NV，非法枚举会 crStateError 返回。
- **越界写 [1]**：`p->TrackMatrix[address / 4] = matrix; p->TrackMatrixTransform[address / 4] = transform; DIRTY(pb->trackMatrix[address/4], g->neg_bitid); DIRTY(pb->dirty, g->neg_bitid);`——address 是 32 位无符号值，address/4 最大约 0x3FFFFFFF，远超 `TrackMatrix[]`/`TrackMatrixTransform[]` 数组长度；于是以 4 字节步进在 `p`（CRProgramState）数组之外写入选定的枚举值（matrix、transform 各一处 4 字节写），并经 DIRTY 宏对 `pb->trackMatrix[address/4]` 位图置位。
- **为什么比同篇的整数溢出更严重**：写入位置由 address/4 直接决定（可指向目标对象附近），写入值由 guest 选择——出处评价“可以控制写入的地址和写入的值”（值受枚举白名单约束）。
- **修复对照**：补丁 [1] 改为 `if (address & 0x3 || address >= g->limits.maxVertexProgramEnvParams) { crStateError(..., "glTrackMatrixNV(address)"); return; }`，用 `g->limits.maxVertexProgramEnvParams` 给 address 加上界。

## 触发条件

- VirtualBox 开启 3D 加速，guest 能发出 OpenGL 命令；目标版本存在未校验 address 上界的 `crStateTrackMatrixNV`（Oracle 2018 年 4 月补丁前）。
- guest 控制的 `glTrackMatrixNV` 的 address 参数取 4 的倍数且超过程序环境参数上限（≥ maxVertexProgramEnvParams）；matrix/transform 取合法枚举以通过 switch。

## 利用步骤

1. 宿主机启用 3D Acceleration，guest 内构造 `glTrackMatrixNV(GL_VERTEX_PROGRAM_NV, address, matrix, transform)` 调用（或直接组对应 Chromium 消息）。
2. 取 address 为 4 的倍数（过 `address & 0x3`）并取足够大的值（address/4 越过 `TrackMatrix` 数组）以命中所选宿主对象；matrix/transform 取能通过 switch 的枚举。
3. 宿主执行到 [1] 时向 `p->TrackMatrix[address/4]`、`p->TrackMatrixTransform[address/4]` 写入所选枚举值（2 处 4 字节写），并通过 DIRTY 宏在 `pb->trackMatrix[address/4]` / `pb->dirty` 位图上置位，造成状态跟踪对象越界写。
4. 后续：出处只给出漏洞代码、补丁与严重性评价，未给完整利用/逃逸 PoC；需结合宿主状态对象（CRProgramState）布局与已有信息泄露完成利用。

## PoC

```c
/* 宿主侧漏洞代码（节选） */
void STATE_APIENTRY crStateTrackMatrixNV(GLenum target, GLuint address,
                                         GLenum matrix, GLenum transform)
{
    ...
    if (target == GL_VERTEX_PROGRAM_NV) {
        if (address & 0x3) { /* addr must be multiple of four */
            crStateError(__LINE__, __FILE__, GL_INVALID_VALUE, "glTrackMatrixNV(address)");
            return;
        }
        switch (matrix) { case GL_NONE: ... case GL_MODELVIEW_PROJECTION_NV: ... }
        switch (transform) { case GL_IDENTITY_NV: ... case GL_INVERSE_TRANSPOSE_NV: break;
            default: crStateError(...); return; }
[1]     p->TrackMatrix[address / 4] = matrix;          /* address/4 无上界 → 越界写 */
        p->TrackMatrixTransform[address / 4] = transform;
        DIRTY(pb->trackMatrix[address/4], g->neg_bitid);
        DIRTY(pb->dirty, g->neg_bitid);
    }
}
/* 补丁：if (address & 0x3 || address >= g->limits.maxVertexProgramEnvParams) { crStateError(...); return; } */
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow]]（同一出处/同一 3D 加速攻击面的其余 3 个 CVE）、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-shadersource-heap-overflow-crconnection-system]]（SharedOpenGL 完整逃逸链）。
- 变体：同类“用户可控索引无上界写数组”的模式在其他 crState* 状态跟踪函数中也可能出现（补丁统一按 limits 校验）。
- 边界：只能写 4 字节枚举值（matrix/transform 均受 switch 白名单限制），单次写入选值有限；实际危害取决于 address/4 能覆盖的宿主对象与信息泄露条件；出处无完整利用，置信度 medium。

## 检测与防御

- 修复：升级到含 Oracle 2018 年 4 月补丁的 VirtualBox（address 增加 `>= g->limits.maxVertexProgramEnvParams` 上界检查）。
- 加固：不可信 guest 不启用 3D Acceleration；关闭 SharedOpenGL 即可整体消除此类攻击面。
- 检测：guest 侧 glTrackMatrixNV 的 address 异常（远超 maxVertexProgramEnvParams 的 4 倍数）、宿主 OpenGL 状态进程堆破坏或崩溃日志。
