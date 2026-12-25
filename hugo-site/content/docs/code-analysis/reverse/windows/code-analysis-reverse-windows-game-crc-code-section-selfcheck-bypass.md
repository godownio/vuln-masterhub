---
id: code-analysis-reverse-windows-game-crc-code-section-selfcheck-bypass
title: 游戏代码段 CRC32 自校验的定位与绕过：CE「找出是什么访问了这个地址」抓 CRC 读指令→栈回溯到 Calc_Crc32 调用与比较→jmp/NOP/改 cmp ecx,ecx 或 5 字节 jmp hook 替换检测 Call
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: game-crc32-code-section-selfcheck-locate-bypass
tags:
- reverse
- windows
- game
- anti-cheat
- crc32
- self-check
- cheat-engine
- ollydbg
- x64dbg
- hook
- nop
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1286
  verified_at: '2026-12-15T05:17:34+08:00'
  notes: 已对照原文与58张图核对：CRC32 表生成/Calc_Crc32 初值 0xFFFFFFFF 与 ~crc、Calc_Crc32(0,0x400000,0x1F000)（SizeOfImage 由图13 PEID 确认）、CE 找访问(F5)得 0040103F movsx ecx,byte ptr [eax]、OllyDbg 栈窗口返回到 Calc_Crc32 比较处、jmp/NOP/cmp ecx,ecx 三种绕过、游戏除草特征码 55 8B EC 8B 45 08 83 EC 08 8B 48 10 8B 01 减 0x22 NOP、4 条访问同一检测 Call(bcryptPrimitives.ProcessPrng 区间)、5 字节 E9 hook 750E4AD0 → jmp 1D940000 均与原文一致；已把行内误写的 edx=0x1F000 更正为按截图 edx=0x000F1000（原文未标固定值）。未本机复跑。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-game-crc-code-section-selfcheck-bypass/
draft: false
kb_aliases:
- 游戏 CRC 检测 绕过
- 代码段 CRC 自校验
- Cheat Engine 找访问 校验
- cmp ecx,ecx 绕过
- 5 字节 jmp hook 检测
- CRC 校验 栈回溯 调用者
- 除草 特征码 NOP
---

## 一句话结论

游戏/程序用 CRC32 循环对主模块代码段（如 `0x400000` 起、长度取 PE 头 `SizeOfImage`）做自校验，一旦代码被改（如把某处 NOP 实现除草/穿墙）就比对失败弹窗或掉线封号；反查方法是：在 Cheat Engine 对要改的代码地址用「找出是什么访问了这个地址」(F5) 抓到读代码的指令（如 `movsx ecx, byte ptr [eax]`），到 OllyDbg/x64dbg 在该点下断看寄存器（`eax` 从 `0x400000` 递增）确认 CRC 循环，再从栈窗口「返回到」回溯到 `Calc_Crc32` 调用者与比较处，用 jmp 跳过、NOP（要彻底且栈平衡）、把比较改成 `cmp ecx, ecx`，或用 5 字节 `E9 rel32` jmp hook 到自分配内存替换检测 Call 来绕过。

## 原理

- **CRC32 自校验**：程序读自己代码段逐字节算 CRC32（表生成多项式 `0xEDB88320` 或 `0x04C11DB7`，`crc` 初值 `0xFFFFFFFF`，末尾 `~crc`），把循环算出的实时值与启动时的初始值比较，不等就认为代码被改。典型代码：
  - `crc = (crc >> 8) ^ crc32_table[(crc ^ Data[i]) & 0xff];`
  - `unsigned int uMainMoudleSumA = Calc_Crc32(0, (char*)0x400000, 0x1F000);`（范围取 PE 工具看 `SizeOfImage`，填错会越界崩溃）
- **为什么能从访问抓出来**：CRC 必须读取代码段字节，而正常程序几乎只读数据段、很少读代码段——对代码地址下「找出是什么访问了这个地址」（CE F5），命中的读指令（`movsx ecx,byte ptr [eax]` 等）就是 CRC 循环；`eax` 在循环里递增遍历 `0x400000, 0x400001, ...`。
- **为什么能从栈回溯定调用者**：CRC 循环内按 Ctrl+F9 常回不到上层（循环），改从栈窗口双击「返回到 …」可直接跳回调用者（如 `Calc_Crc32` 的调用点），旁边就是初始校验值比较、条件跳转与 MessageBox/Sleep（封号/掉线逻辑）。
- **绕过为什么有效**：只改「判定结果」或「检测调用」本身而不改被校验的代码，CRC 值根本不变（改 cmp 为 `cmp ecx,ecx` 恒相等 → 永不报警）；或用 hook 替换检测函数让它不再读原代码段 —— 之后无论怎么 NOP/改跳转都不再有 CRC 访问。
- **游戏实战的变形**：FPS 游戏的 4 条访问来自同一 code section、同一 Call（检测 Call），调试器显示其落在 `bcryptPrimitives.ProcessPrng` 区间（厂商把检测代码放在/借用系统模块区域并改造成变形 CRC）；函数头 `eax` 疑似校验值、`edx` 疑似校验大小（循环次数）。

## 触发条件

- 目标程序/游戏对代码段做 CRC（或类似哈希）自校验，修改代码（NOP 除草、改 je→jmp 穿墙等）就会触发检测。
- 能附加调试器（OllyDbg/x64dbg）与 Cheat Engine；程序未加壳/反调试未拦住（或已绕过）。
- 有可对照的实际修改点（如除草特征码 NOP 地址）作为「找访问」的探针地址。

## 利用步骤

1. 用 CE 搜索要改的位置（除草示例：字节数组 `55 8B EC 8B 45 08 83 EC 08 8B 48 10 8B 01`，命中地址减 `0x22` 即目标），先确认改后触发检测。
2. 对该代码地址右键「找出是什么访问了这个地址」(F5)，得到读取指令与地址（例 `0040103F movsx ecx,byte ptr [eax]`）。
3. 到 OllyDbg/x64dbg 在该地址下断，观察 `eax` 递增（0x400000→0x400001…）→ 确认 CRC 循环；记下循环范围和比较。
4. 栈窗口「返回到」回溯到 `Calc_Crc32` 调用者，找到比较 `cmp ecx, edx` / 条件跳转 / 报警分支。
5. 绕过（按情况选）：
   - jmp 跳过整个检测（简单程序）；
   - NOP 掉检测调用/比较——必须 NOP 彻底并保证栈平衡；
   - 把比较改成 `cmp ecx, ecx` 让条件恒相等；
   - 5 字节 `E9 rel32` jmp hook（如 `750E4AD0 → jmp 1D940000` 到自分配内存的替换代码）替换检测 Call。
6. 回到 CE「找出是什么访问了这个地址」，不再出现新访问 → 检测被过掉；再开除草/改代码验证稳定。

## PoC

原文自写 CRC 检测程序核心（32 位 Release，`/MT` 静态编译、无优化）：

```c
void Crc_Make_Table() {
    have_crc_table = 1;
    for (int i = 0; i < 256; i++) {
        crc = i;
        for (int j = 0; j < 8; j++) {
            if (crc & 1) crc = (crc >> 1) ^ 0xEDB88320;
            else crc >>= 1;
        }
        crc32_table[i] = crc;
    }
}
unsigned int Calc_Crc32(unsigned int crc, char *Data, int len) {
    crc = 0xFFFFFFFF;
    if (!have_crc_table) Crc_Make_Table();
    for (int i = 0; i < len; i++)
        crc = (crc >> 8) ^ crc32_table[(crc ^ Data[i]) & 0xff];
    return ~crc;
}
// 初始化校验值 + 循环实时校验
unsigned int uMainMoudleSumA = Calc_Crc32(0, (char*)0x400000, 0x1F000);
while (1) {
    unsigned int TmpCrcSum = Calc_Crc32(0, (char*)0x400000, 0x1F000);
    if (TmpCrcSum != uMainMoudleSumA) MessageBoxA(NULL, "CRC代码校验检测到您修改了代码！", "Caption", MB_OK);
    Sleep(2000);
}
```

游戏侧（实战）：CE 搜 `55 8B EC 8B 45 08 83 EC 08 8B 48 10 8B 01` → 地址减 `0x22` → NOP 除草；检测 Call 头部 `eax` 疑似校验值、`edx` 疑似校验大小（循环次数，原文未标具体值，截图中 edx=0x000F1000，edx 会变化两次：计次与 edi 数据）；hook 后 CE 无新访问。

## 变体与关联

- **关联**：[[code-analysis-reverse-anti-debug-exception-timing-checksum-bypass]]（0xCC/CRC 校验类反调试的识别与绕过）、[[code-analysis-reverse-windows-cheat-engine-unknown-float-coordinate-scan]]（CE 定位游戏坐标）、[[mobile-android-apk-so-dex-crc-selfcheck-repack-bypass]]（APK 重打包 CRC 自校验边界）。
- **变体**：校验范围可整段或分块/多线程；比较可用异或差累计（如 `acc |= crc1 ^ crc2`）；检测也可与 packer 壳自校验结合。
- **边界**：校验结果加密/分片、比较用不可去的运算（不能简单改 cmp）、或校验与逻辑混杂时需更强分析（符号执行/差分）；检测 Call 被改造（变形 CRC、借系统模块）时需按新逻辑重写 hook。

## 检测与防御

- **反作弊方**：多层嵌套校验 + 代码混淆/变形（如原文所述）；校验值加密、分片、跨线程；检测 CE/调试器进程与窗口；对代码段设写保护/硬件断点检测；把检测 Call 藏进系统模块或与业务逻辑混杂。
- **检测**：监控异常 `E9` jmp（跳到自分配内存）、进程内存中的新可执行分配（VirtualAlloc 后 patch 跳转）、CE/调试器 attach 日志。
- 声明：仅限授权的安全研究与技术交流。
