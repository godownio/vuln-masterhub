---
id: ctf-reverse-tls-callback-pre-main-key-data-transform
title: 主函数解密不通时排查静态 TLS 回调：回调在 main 前修改密钥并预变换数据，需把回调与主函数的变换按运行顺序一起重放
type: scenario
domain: ctf
path: ctf/reverse
technique: tls-callback-pre-main-key-data-transform
tags:
- ctf
- reverse
- tls-callback
- tea
- xtea
- key-modification
- pre-main
severity: low
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:42:25+08:00'
  notes: 已对照原文与15张截图核对；图12函数表含4个TlsCallback、图13对dword_41A000四个字异或0xABCD、图14用该key对dword_41A020六组做TEA、图15两把key常量与卡PoC一致；未在样本上复跑属未验证点；与运行时dump差分AES卡及TLS SMC卡均非同链
url: /docs/ctf/reverse/ctf-reverse-tls-callback-pre-main-key-data-transform/
draft: false
kb_aliases:
- TLS 回调预加密数据
- TlsCallback 改密钥
- 主函数解密失败排查 TLS
- TLS 阶段变换叠加
- 双轮 TEA/XTEA
---

## 一句话结论

当按主函数里的密码算法（如 XTEA）解密密文却始终得不到可读明文时，先检查 PE 的静态 TLS 回调：它们在 OEP/main 之前执行，可能在内存里修改密钥、并对主函数将要使用的数据做预变换；只有把「TLS 回调中的密钥修改 + 数据变换」与「主函数中的变换」按运行时的完整顺序一起重放（而不是只复刻主函数），才能还原出明文。

## 原理

- **TLS 回调在入口点之前执行**：PE 数据目录第 9 项（IMAGE_DIRECTORY_ENTRY_TLS）登记的静态回调会由加载器在创建进程/线程时、OEP 之前调用。逆向时只看 main 会漏掉这一段逻辑。
- **本例的两级预变换**：`TlsCallback_0_0` 对第一个密钥数组做逐字异或（`dword_41A000[i] ^= 0xABCD`，i<4）；`TlsCallback_1_0` 随后用这个「已被修改的密钥」对主函数数据区 `dword_41A020` 的 6 组 32 位对逐组做标准 TEA 加密（`sub_41110E(&data[2*i], key)`）。
- **主函数只做第二轮**：main 里看到的是 XTEA 解密（第二个密钥在 `dword_41A010`）。因此运行时数据实际经历的是「TEA 加密（TLS 阶段，密钥已被异或修改）→ XTEA 解密（main 阶段）」，静态镜像里的数据并不是主函数单独能解开的形态；只按 main 的 XTEA 逆运算处理自然得到乱码。
- **正确还原方式**：按运行时顺序重放两条变换——先把静态密钥按 TLS 回调的方式异或修改，再对静态数据执行与回调相同的 TEA 加密，最后执行主函数的 XTEA 解密，输出即为明文。这也是识别「解密解不通」的通用思路：把 OEP 前的所有代码（TLS 回调、CRT 初始化、构造函数）纳入数据流。
- 该手法与反调试无关：TLS 回调在这里不是检测调试器，而是纯粹的数据变换/密钥派生，静态分析可以完整复刻。

## 触发条件

- 目标为带静态 TLS 目录的 PE，函数视图/数据目录中能看到 `TlsCallback_*` 等函数。
- 主函数包含常见分组密码（TEA/XTEA/AES 等）且有「标准解密却得不到可读明文」的现象。
- 密钥或数据数组同时被 TLS 回调与主函数引用（同一地址在两处出现）。
- 回调中对密钥/数据做的是确定性变换（异或、加常量、预加密），静态可复刻。

## 利用步骤

1. 用 IDA/Ghidra 打开，检查数据目录第 9 项（TLS）与 Functions 列表中的 `TlsCallback_*`；确认回调数量与地址。
2. 逐个反编译回调：记录它改写了哪些全局地址（密钥数组、数据数组）、做了什么运算（如 `key[i] ^= 0xABCD`、对数据调用 TEA 加密函数）。
3. 反编译主函数：记录其密码算法、轮数、密钥数组与数据数组地址，确认哪些数据已被 TLS 阶段处理过。
4. 按「TLS 回调 → main」的运行顺序写脚本重放全部变换（本例：密钥异或修改 → 对数据组做 TEA 加密 → 对结果做 XTEA 解密），打印结果。
5. 若输出仍不可读，检查回调是否还修改了轮数/常量、是否存在第二个 TLS 回调链或 CRT 初始化函数参与；必要时动态在回调入口下断点，dump TLS 执行后的内存与静态镜像对比。

## PoC

按原文常量重放（结构示意）：

```c
// 1) 复刻 TlsCallback_0_0：修改第一把密钥
for (int i = 0; i < 4; i++) key_tea[i] ^= 0xABCD;

// 2) 复刻 TlsCallback_1_0：用修改后的密钥对数据做标准 TEA 加密（32 轮）
for (int i = 0; i < 12; i += 2) en_tea(&cipher[i], key_tea);

// 3) 复刻 main：用第二把密钥做 XTEA 解密（64 轮）
for (int i = 0; i < 12; i += 2) de_xtea(64, &cipher[i], key_xtea);

printf("%s", (char *)cipher);   // 得到可读明文
```

其中 `key_tea = {0x1245,0x3298,0x4756,0x1463}`、`key_xtea = {0x4512,0x9832,0x5647,0x6314}` 分别来自两个密钥数组，`cipher` 为静态镜像中的 12 个 32 位数据。原文即用该顺序把不可读密文还原为 flag。

## 变体与关联

- 变体：回调只修改密钥、不做数据变换时，等价于「密钥在运行时才定型」，静态里拿到的原始密钥数组必须补上回调的修改。
- 变体：多个 TLS 回调有依赖顺序（先改密钥再加密），需按函数地址/注册顺序确认执行序。
- 变体：同类 OEP 前逻辑还包括 CRT 初始化数组（`.CRT$XCU`）、全局构造函数、入口点壳；思路一致——先把 OEP 前的确定性变换全部纳入数据流。
- 关联：[[code-analysis-reverse-windows-pe-tls-callback-pre-oep]]（TLS 回调机制与数据目录细节）、[[ctf-reverse-tls-smc-rotating-base64-bit-permutation]]（TLS 回调做 SMC 自解码的另一类用法）、[[ctf-reverse-tls-callback-exception-vm-sm3-maze]]（校验逻辑整体藏进 TLS 回调）、[[ctf-reverse-cpp-vtable-modified-tea-mask-xor]]（魔改 TEA 的常量/掩码还原）、[[ctf-reverse-pe-runtime-data-patch-aes-key-diff]]（同为 main 前隐藏初始化改密钥：那条路线用运行时内存 dump 差分恢复补丁，本卡用静态重放 TLS 变换）。
- 边界：回调被运行期解密/动态注册、或回调依赖调试器环境分支时，纯静态复刻不成立，需要动态 dump；数据完整性校验也会妨碍 patch。

## 检测与防御

- 分析侧：开头就检查 TLS 数据目录与 `TlsCallback_*`，在回调入口下断点比较执行前后内存；不要只在 main/OEP 下断点。
- 保护侧：不要把密钥派生/数据预变换放在 TLS 回调里冒充安全——TLS 回调可被静态完整阅读和复刻，只增加分析成本；需要抗逆向时应使用运行期密钥协商与完整性校验，而非固定变换。
