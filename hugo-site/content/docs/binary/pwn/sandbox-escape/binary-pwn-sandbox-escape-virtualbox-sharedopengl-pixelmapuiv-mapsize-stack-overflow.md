---
id: binary-pwn-sandbox-escape-virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow
title: VirtualBox 3D 加速 crStatePixelMapuiv 栈缓冲区溢出（CVE-2018-2686）：mapsize 未做上界检查，按 mapsize 循环把 values[] 写入栈上 GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE] 造成溢出
type: scenario
domain: binary
path: binary/pwn/sandbox-escape
technique: virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow
tags:
- virtualbox
- hypervisor
- vm-escape
- sandbox-escape
- opengl
- sharedopengl
- state-tracker
- stack-overflow
- 3d-acceleration
cve:
- CVE-2018-2686
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:18:57+08:00'
  notes: 已对照原文及图06/07核对：crStatePixelMapuiv 栈数组 GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE]，mapsize未与数组长比较循环写入(fvalues[i]=values[i]或/4294967295.0F两分支)，PBO绑定走另一分支，补丁开头加mapsize<0||mapsize>CR_MAX_PIXEL_MAP_TABLE，CVE-2018-2686、1月补丁与原文一致；原文未给利用细节与受影响版本，未填；未实测
url: /docs/binary/pwn/sandbox-escape/binary-pwn-sandbox-escape-virtualbox-sharedopengl-pixelmapuiv-mapsize-stack-overflow/
draft: false
kb_aliases:
- CVE-2018-2686
- crStatePixelMapuiv
- glPixelMapuiv 栈溢出
- VirtualBox OpenGL fvalues 栈缓冲溢出
- mapsize 未校验 栈溢出
---

## 一句话结论

VirtualBox 3D 加速启用后，guest 的 `glPixelMapuiv(map, mapsize, values)` 进入宿主状态跟踪函数 `crStatePixelMapuiv`：函数内声明栈数组 `GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE];`，随后按 guest 可控的 `mapsize` 循环 `for (i = 0; i < mapsize; i++) fvalues[i] = (GLfloat) values[i];`（或除以 4294967295.0F 的 else 分支）逐项写入，`mapsize` 未与数组长度比较 → **经典栈缓冲区溢出**（CVE-2018-2686；补丁在函数开头加 `if (mapsize < 0 || mapsize > CR_MAX_PIXEL_MAP_TABLE)` 检查）。

## 原理

- **攻击面**：3D 加速启用后 guest 的 OpenGL 命令经 Chromium 服务进入宿主状态跟踪代码；像素图命令 `glPixelMapuiv` 对应 `crStatePixelMapuiv(GLenum map, GLint mapsize, const GLuint *values)`。
- **栈数组与未校验的循环上界**：在 `if (!crStateIsBufferBound(GL_PIXEL_UNPACK_BUFFER_ARB))` 分支里，`GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE];` 是固定长度的栈上数组；`mapsize` 与 `values` 均由 guest 消息控制，只有 `map == GL_PIXEL_MAP_I_TO_I || map == GL_PIXEL_MAP_S_TO_S` 时走 `(GLfloat) values[i]`，否则走 `values[i] / 4294967295.0F` 的 else 分支——两条分支都直接 `for (i = 0; i < mapsize; i++) fvalues[i] = ...`，没有任何 `mapsize > CR_MAX_PIXEL_MAP_TABLE` 的检查。
- **溢出后果**：mapsize 取大于 CR_MAX_PIXEL_MAP_TABLE 的值时，循环依次写穿栈上 fvalues 数组及其后的栈变量/保存寄存器/返回地址；写到返回值后即得栈溢出控制流劫持。若 GL_PIXEL_UNPACK_BUFFER_ARB 已绑定，则走 `crStatePixelMapfv(map, mapsize, (const GLfloat*) values)` 分支，不经过 fvalues，不触发此溢出。
- **修复对照**：补丁在函数最开头（[1]）加 `if (mapsize < 0 || mapsize > CR_MAX_PIXEL_MAP_TABLE) { crError("crStatePixelMapuiv: parameter 'mapsize' is out of range"); return; }`，保证循环不会写穿 fvalues。
- **年代感**：出处调侃这类管理程序代码里的栈缓冲区溢出是“欢迎回到 90 年代”（现代 hypervisor 代码里罕见）的经典漏洞类型。

## 触发条件

- VirtualBox 开启 3D 加速，guest 能发出 OpenGL 命令；目标版本 `crStatePixelMapuiv` 无 mapsize 上界检查（Oracle 2018 年 1 月补丁前）。
- guest 调用 `glPixelMapuiv` 时 `mapsize` 大于 `CR_MAX_PIXEL_MAP_TABLE`；且当前未绑定 `GL_PIXEL_UNPACK_BUFFER_ARB`（否则不进 fvalues 分支）。
- guest 可控制 values 数组内容（溢出填充值）与调用时机（栈布局/栈保护状态取决于宿主构建）。

## 利用步骤

1. 宿主机启用 3D Acceleration，guest 内准备 `glPixelMapuiv` 调用，`mapsize` 取略大于 `CR_MAX_PIXEL_MAP_TABLE`（按宿主栈帧布局算到返回地址需要的个数）。
2. map 取任意合法枚举（走 `I_TO_I`/`S_TO_S` 或 else 分支均可），values 填好覆盖数据（注意 else 分支会把每项除以 4294967295.0F 转 float，通常选前一条分支避免浮点变换）。
3. 触发宿主 `crStatePixelMapuiv`：循环把 values 逐项写入栈上 fvalues 之后的内存，覆盖保存的返回地址/栈上指针。
4. 后续：出处未提供该 CVE 的利用 PoC 或宿主栈布局/绕过细节，仅给出漏洞代码与补丁；实际利用需结合目标版本的宿主二进制（栈保护、ASLR）分析。

## PoC

```c
/* 宿主侧漏洞代码（节选） */
void STATE_APIENTRY crStatePixelMapuiv(GLenum map, GLint mapsize, const GLuint *values)
{
    /* 补丁 [1]：if (mapsize < 0 || mapsize > CR_MAX_PIXEL_MAP_TABLE) { crError("...out of range"); return; } */
    GLfloat fvalues[CR_MAX_PIXEL_MAP_TABLE];     /* 栈上固定长度数组 */
    GLint i;
    if (!crStateIsBufferBound(GL_PIXEL_UNPACK_BUFFER_ARB)) {
        if (map == GL_PIXEL_MAP_I_TO_I || map == GL_PIXEL_MAP_S_TO_S) {
[1]         for (i = 0; i < mapsize; i++) {    /* mapsize 未与 CR_MAX_PIXEL_MAP_TABLE 比较 */
                fvalues[i] = (GLfloat) values[i];
            }
        } else {
            for (i = 0; i < mapsize; i++) {
                fvalues[i] = values[i] / 4294967295.0F;
            }
        }
        crStatePixelMapfv(map, mapsize, fvalues);
    } else {
        crStatePixelMapfv(map, mapsize, (const GLfloat*) values);
    }
}
/* 伪代码示意：guest 侧 glPixelMapuiv(map, mapsize > CR_MAX_PIXEL_MAP_TABLE, values) 触发 */
```

## 变体与关联

- 关联：[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-unpack-programparameters4fv-num-int-overflow]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-trackmatrix-address-oob-write]]、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-deleteprogramsarb-n-int-overflow]]（同一出处/同一 3D 加速攻击面的其余 3 个 CVE）、[[binary-pwn-sandbox-escape-virtualbox-sharedopengl-shadersource-heap-overflow-crconnection-system]]（SharedOpenGL 堆溢出逃逸链）。
- 变体：同类“固定栈数组 + 用户可控计数循环”的模式在 glPixelMap* 的其它类型重载（fv/iv 等转换函数）中也可能存在；绑定 PBO 时走另一分支不经过 fvalues。
- 边界：需未绑定 GL_PIXEL_UNPACK_BUFFER_ARB；mapsize 为 GLint 有符号（取值需为正）；出处无利用细节，置信度 medium。

## 检测与防御

- 修复：升级到含 Oracle 2018 年 1 月补丁的 VirtualBox（函数开头增加 mapsize 的范围检查）。
- 加固：不可信 guest 不启用 3D Acceleration；关闭 SharedOpenGL 整体消除该攻击面。
- 检测：guest 侧 glPixelMapuiv 调用中 mapsize 异常大（> CR_MAX_PIXEL_MAP_TABLE）、宿主 VBoxOGL 进程栈破坏/崩溃日志。
