---
id: code-analysis-reverse-linux-load-elf-blackbox-round-transform
title: load-elf 黑盒执行目标 so 内部轮函数：patch 阻断字节为 ret，按单位位差分判定 XOR/循环移位/位交换并还原逐字节加密
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: load-elf-blackbox-round-transform-recover
tags:
- linux
- elf
- reverse
- load-elf
- blackbox
- crypto
- shared-object
- ctf
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: V1047
  verified_at: '2026-12-10T17:14:54+08:00'
  notes: 已对照原文与全部33张图片核对：rawfile/bin（图32）、load-elf目录结构（图33）、x64_main.c中load_with_mmap基址0xC0000000与patch *(base+0x2a07)=0xc3、__round汇编trampoline、bf_round按XOR/ROT/SWP单bit差分、38字节数组、元组[(3,1),(0,100),(4,10),(7,0),(5,101),(8,1),(1,3),(6,50),(2,2)]与正文一致；exp.py运行输出忽略napi_*等缺失符号告警后打印b'flag{3da8767cfb9424b9bbcc09008e36642d}'与图34一致。无source泄漏，CTF题无受影响版本未填正确
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-load-elf-blackbox-round-transform/
draft: false
kb_aliases:
- load-elf 调用 so 内部函数
- 黑盒对拍轮函数
- 单字节变换 XOR/ROL/SWP 识别
- 无符号导出 so 函数调用
- HarmonyOS libentry.so 加密还原
---

## 一句话结论

当目标 `.so` 对输入逐字节做参数化位变换（异或/循环移位/位交换）而静态还原成本高时，可在与 so 同架构的 Linux 分析机上用 load-elf 把 so 按固定基址 mmap、完成重定位后直接用汇编 trampoline 调用其内部轮函数；把会阻断独立调用的字节 patch 成 `ret`（0xC3），再对 38 字节状态分别置 0 和各单 bit，比较输出差分即可判定每轮是 XOR、循环移位还是位交换并求出参数，逐轮应用逆变换还原 flag。

## 原理

- **为什么可以直接加载**：ELF 共享对象是位置无关代码，映射到任意基址并处理 `R_X86_64_RELATIVE/GLOB_DAT/JUMP_SLOT/COPY/64` 等重定位后即可在本机原生执行；load-elf 用程序头把 PT_LOAD 段 `mmap` 到 0xC0000000 起的空闲地址，用 `dlsym(RTLD_DEFAULT)` 解析外部符号，缺失的依赖（如 napi_*、libc 版本不符）只告警不中断——只要目标轮函数是纯计算，就能被独立调用。
- **为什么要 patch**：轮函数外层常带前置检查/初始化调用（本例 so 加载后 `*(base + 0x2a07) = 0xc3` 把某函数改成 `ret`），跳过这些副作用后，内部 switch-case 的纯位运算函数可以安全地被反复调用。
- **调用约定**：x86_64 下参数走 rdi/rsi/rdx。文章用一个内联汇编 trampoline `__round(array, key, func)`：保存 rdi，设置 r12=rsi，`call rdx`，以 `rdi=array, rsi=key` 调内部函数——等价于 `func(array, key)`。
- **差分识别单字节变换**：设 f 为某轮函数，输入 38 字节数组、只改 index 字节。
  1. 输入全 0 得 `val1 = f(0)`（异或常量）；
  2. 对 bit i 置 1，若 `f(1<<i) ^ val1 == (1<<i)`，说明该轮是纯 XOR，参数为 val1；
  3. 若 `f(1<<i) ^ val1 == 1<<((i+n)%8)`，说明是循环移位 n（rol/ror），可由首个非零结果求出 n；
  4. 若输出位发生成对换位（单个不同 bit），即为位交换 swapkeep，掩码可由位置反推。
  逐轮调用并与输入对拍即可在不读汇编的情况下还原整个变换族。
- **为什么可行**：把 so 当"预言机"（oracle）用，只要求它能被加载执行；算法再复杂也退化为"给定输入返回输出"的黑盒，单 bit 基向量的线性/置换测试足以刻画每个 case 的操作。

## 触发条件

- 目标函数的实现位于 ELF so 中，且 so 架构与宿主一致（x86_64 分析机执行 x86_64 so；跨架构需 qemu-user/Unicorn）。
- 轮函数对外部依赖不敏感（纯计算）；依赖符号缺失可用告警忽略或 stub 补。
- 能定位轮函数在 so 内的偏移（IDA 反编译/字符串/调用点），并能找到一个可安全 patch 为 `ret` 的阻断开销点。
- 已从外层解释器/字节码还原出各轮的调用顺序与参数（如从 bin 解释循环得到的 (op,key) 元组）。

## 利用步骤

1. 获取并编译 load-elf：`git clone https://github.com/IchildYu/load-elf`；`gcc ./x64_main.c -o lib -g -ldl -masm=intel -shared -fPIC`，并以 ctypes 加载该 lib。
2. `setup()`：`load_elf("./libentry.so")` 映射 so，`*(base + 0x2a07) = 0xc3` 把前置函数置为 `ret`（偏移按目标调整）。
3. 定义 trampoline 与 `one_round(array, key, offset)`，以 `base + offset` 调用内部轮函数（offset 来自 IDA 中各 case 函数地址）。
4. 实现 `bf_round(key, offset, index)`：依次测 XOR/ROL/SWP，返回 `(type, val0, val1)`；`swapbit/swapkeep/ror1/rol1` 为位运算工具。
5. 从待解数据（如 resources/rawfile/bin 解释得到的元组 `[(3,1),(0,100),(4,10),(7,0),(5,101),(8,1),(1,3),(6,50),(2,2)]`）逐轮调用、逆变换作用到 flag 字节序列，输出明文。
6. 校验：本例最终打印 `b'flag{3da8767cfb9424b9bbcc09008e36642d}'`（与 ArkTS 侧 `flag{`/`}` 格式检查一致）。

## PoC

```c
// load-elf 用法要点（x64）
static char* base;
void setup() {
    base = load_elf("./libentry.so");   // 先尝试 dlopen，失败则 mmap 到 0xC0000000 起
    *(base + 0x2a07) = 0xc3;            // patch 阻断函数为 ret（偏移按目标调整）
}

__asm__(
    "__round:\n"
    "sub rsp, 0x10\n"
    "mov [rsp+0x8], rdi\n"   // array
    "mov r12, rsi\n"         // key
    "call rdx\n"             // 内部轮函数 func(array, key)
    "add rsp, 0x10\n"
    "ret\n"
);

void one_round(unsigned char* array, int key, int offset) {
    if (base == NULL) setup();
    __round(array, key, base + offset);
}

int bf_round(int key, int offset, int index) {
    unsigned char array[38]; array[index] = 0;
    __round(array, key, base + offset);
    unsigned char val1 = array[index];           // f(0)
    // 单 bit 差分：全 1<<i 输入，输出 ^ val1 是否为同一 bit / 循环移位 / 成对换位
    // => 返回 MAKE_RET_VAL(XOR/ROT/SWP, val0, val1)
}
```

```text
# exp.py 输出（load-elf 加载 libentry.so，忽略 napi_* 符号缺失告警）
b'flag{3da8767cfb9424b9bbcc09008e36642d}'
```

## 变体与关联

- 跨架构变体：arm64/arm 的 so 不能直接在 x86_64 执行，可改用 Unicorn 模拟（见 [[mobile-harmony-hap-arkts-native-sbox-affine-unicorn]] 的 S-box/仿射黑盒）或 qemu-user + ctypes/共享内存。
- 加载方式变体：若 so 导出目标符号可直接 `dlopen`+`dlsym`；若依赖复杂，用 load-elf 的手工 mmap 模式；也可以 gdb 在目标进程内直接 call 函数。
- 判定变体：若变换带加法/乘法等非线性，可扩大量测（多组基向量 + 输出差）或退回静态分析；对逐字节独立变换，单 bit 基向量通常足够。
- 关联：本库 [[mobile-harmony-arkts-napi-obfuscated-constants-sm4-vm-flag]]（native VM 分派）、[[ctf-reverse-custom-vm-masked-opcode-inverse-witness-recovery]]（自定义 VM 反推）。

## 检测与防御

- 这是纯离线逆向技术，对目标无运行时侵入；防御上只能提高逆向成本（控制流平坦化、轮函数内嵌校验/自修改、把关键轮函数与真实依赖绑定使其无法脱离上下文执行）。
- 对 CTF/授权分析：优先确认 so 架构与依赖，patch 点选择不影响轮函数语义的位置；保留原始字节以便恢复。
