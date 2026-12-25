---
id: ctf-reverse-cuda-cuobjdump-ptx-sass-kernel-mapping-decrypt
title: CUDA 二进制逆向：cuobjdump -sass -ptx 还原核函数，按 grid/block/thread 映射逐段还原混淆算法并用 GPU 重写解密核函数
type: scenario
domain: ctf
path: ctf/reverse
technique: cuda-ptx-sass-kernel-reverse
tags:
- reverse
- cuda
- ptx
- sass
- gpu
- ctf
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-11'
updated: '2026-12-11'
verification:
  verified_by: V1067
  verified_at: '2026-12-11T16:10:53+08:00'
  notes: 已对照原文 Re/easy-cuda-rev 核对：cuobjdump -sass -ptx、grid/block/thread 映射、256 字节分组 6 段加密、RT 查表段需读 PTX、原文 decrypt_kernel 的 ^i/TEA 变体/奇偶交换/tid==0 反向差分链/查表与末段 ^((key+i*73)%256) 均一致；已将 原理 中“加密方向”表述改为原文 decrypt_kernel 展示顺序。
url: /docs/ctf/reverse/ctf-reverse-cuda-cuobjdump-ptx-sass-kernel-mapping-decrypt/
draft: false
kb_aliases:
- easy-cuda-rev
- CUDA 逆向
- PTX 汇编分析
- cuobjdump 反汇编
- GPU 解密核函数
---

## 一句话结论

CUDA 逆向题的流程：用 CUDA 工具链的 `cuobjdump easy_cuda -sass -ptx` 同时反汇编 SASS 与 PTX；理解核函数的并行模型（grid/block/thread、`blockIdx.x*blockDim.x+threadIdx.x` 全局索引、`__syncthreads()` 同步点）后按 256 字节分组还原 6 段混淆：逐字节 `^i`、多轮 TEA 变体（每 8 字节一组，固定 sum 初值后逐轮减常量）、奇偶两轮交换、以 `tid==0` 串行的反向差分链 `data[cj]^data[cj1]^key`、查表多轮（RT 表 + 半字节交换）、末段半字节交换与 `^(key+i*73)`；最后一段只能从 PTX 精读还原。解密时由于循环量巨大（数百万轮），直接以 CUDA 重写一个逆核函数在 GPU 上跑完。

## 原理

- **工具**：`cuobjdump`（CUDA 开发包 binutils）对 fatbin 输出 `-sass`（机器指令）与 `-ptx`（虚拟汇编），是 CUDA 逆向的主力；对照官方指令手册与自编样例对比可快速上手 PTX。
- **并行映射**：核函数以 `blockDim.x=256` 启动，`tid=threadIdx.x`、全局 `i=blockIdx.x*blockDim.x+tid`；条件 `tid%8==0` 等决定参与特定步骤的线程；`__syncthreads()` 分隔各段，逆向时必须按同步点分段、按线程条件重建数据流。
- **算法段（按原文 decrypt_kernel 展示的处理顺序）**：① 每字节 `data[i]^=i`；② 每 8 字节 TEA 变体（`sum` 先累加 TEA_ROUNDS 次 0x9e3779b9，再反向逐轮减），注意 `v0/v1` 更新次序；③ `tid` 奇数线程先做 `(j,j+1)` 交换；④ 偶数线程再做一轮交换（与③合并成整体置换）；⑤ 仅 `tid==0` 串行：从尾部向前 `data[cj]=data[cj]^data[cj1]^key`（差分链，必须按逆序串行还原）；⑥ 每字节 XOR_LOOPS 轮查表：`ch^=(j&0xFF)`、半字节交换、`RT[ch]` 置换表——此段无法靠输入输出观察，必须读 PTX；末段再做半字节交换与 `^((key+i*73)%256)`。
- **求解**：逆向所有段得到解密次序；用 CUDA 编写 `decrypt_kernel` 逆序执行（TEA 解密等价于 `sum` 从顶部回退），host 端 `cudaMalloc/cudaMemcpy` 载入输出数据，多 block 并行覆盖数百万元素，`cudaMemcpyDeviceToHost` 取回明文。

## 触发条件

- 目标为 CUDA fatbin/可执行（含 cubin），可用 cuobjdump 反汇编。
- 题目/程序把算法放在核函数中、对固定长度分组做多段混淆，且输出中间结果或密文可供对照。
- 本地具备 CUDA 环境（或用 CPU 模拟小规模验证）。

## 利用步骤

1. `cuobjdump easy_cuda -sass -ptx` 导出 SASS 与 PTX，定位 kernel 入口与参数（data 指针、key）。
2. 按 `__syncthreads()` 把核函数切段，逐段写出各线程条件（`tid%8`、奇偶、`tid==0`）与数据依赖。
3. 识别 TEA 常量（0x9e3779b9、0x3c6ef372 等）与 RT 查表、半字节交换等算子，写出每段的逆运算。
4. 用 CUDA 实现整体逆核函数（blockDim=256 对齐原布局），载入密文运行并验证中间结果。
5. 输出明文（flag）并交叉验证。

## PoC

```c
__global__ void decrypt_kernel(unsigned char* data, unsigned char key) {
    int tid = threadIdx.x;
    int i = blockIdx.x * blockDim.x + tid;
    data[i] = data[i] ^ i;                       // 逆段①
    if (tid < blockDim.x && tid % 8 == 0) {      // 逆 TEA 变体（每 8 字节）
        unsigned int v0 = *(unsigned int*)(data + i);
        unsigned int v1 = *(unsigned int*)(data + i + 4);
        unsigned int sum = 0;
        for (unsigned j = 0; j < TEA_ROUNDS; j++) sum += 0x9e3779b9;
        for (unsigned j = 0; j < TEA_ROUNDS; j++) {
            v1 -= ((v0 << 4) + 0x3c6ef372) ^ (v0 + sum) ^ ((v0 >> 5) + 0x14292967);
            v0 -= ((v1 << 4) + 0xa341316c) ^ (v1 + sum) ^ ((v1 >> 5) + 0xc8013ea4);
            sum -= 0x9e3779b9;
        }
        *(unsigned int*)(data + i) = v0;
        *(unsigned int*)(data + i + 4) = v1;
    }
    __syncthreads();
    /* 逆③④交换、逆⑤差分链（tid==0 串行）、逆⑥查表与末段 XOR，见原题 exp */
}
// host: cudaMalloc/cudaMemcpy(H2D) -> decrypt_kernel<<<(len+255)/256,256>>> -> D2H
```

## 变体与关联

- 变体：PTX 直接作为发布形态（无 SASS）时分析路径相同；`nvdisasm` 可对 cubin 单列。
- 关联：GPU 侧同一份代码的“输入输出观察法”对含隐藏查表/串行段的步骤无效，必须读汇编——与 CPU 逆向里“黑盒+汇编互补”一致。
- 边界：原文为 CTF（confidence medium）；RT 表与 key 需从二进制提取。

## 检测与防御

- 防护：核函数内白盒化/查表加密、剥离符号、PTX 混淆；对关键验证放串行段。
- 分析侧经验：先对齐同步点与线程条件，再用自编样例反推编译器习惯（PTX 与 SASS 对照）。
