---
id: binary-pwn-rop-coop-cfi-bypass-fake-vtable-mainloop-gadget
title: COOP 伪造面向对象编程绕过 CFI：伪造 vptr/vtable + 主循环 gadget (ML-ARG-G) 串联 vfgadget，不覆盖返回地址/不做 ROP/不迁栈
type: scenario
domain: binary
path: binary/pwn/rop
technique: coop-counterfeit-object-oriented-cfi-bypass
tags:
- pwn
- rop
- coop
- cfi
- cfg
- shadow-stack
- vtable
- vfgadget
- main-loop-gadget
- code-reuse
- cpp
- exploit-mitigation-bypass
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1392
  verified_at: '2026-12-19T18:50:20+08:00'
  notes: 已对照原文核对：CVE-2015-5122（Flash <= 18.0.0.203）UAF 得读写原语、Schuster 六条 CFI 约束、COOP 伪造 vtable、ML-G/ML-ARG-G（CLibrariesFolderBase::v_AreAllLibraries）、[vtable+0x18]→ML-ARG-G 与 [vtable+0x4c]→CreateControlWindow、对象 +0x5c 读 RWX 页指针并 & 0xFFFFF000 页对齐、5 个备选 vfgadget 仅列为后续方向，均与原文一致；截图 02 确认 v_AreAllLibraries 为 __thiscall、call [eax+4Ch]、retn 0Ch 并转发 2 参数。dedup 复跑仅命中自身（trigram 1.0），related 为不同链。原文仅给出目标环境版本（Flash <= 18.0.0.203 为漏洞影响版本，卡内仅在正文提及，未设 affected_versions）。
url: /docs/binary/pwn/rop/binary-pwn-rop-coop-cfi-bypass-fake-vtable-mainloop-gadget/
draft: false
kb_aliases:
- COOP
- Counterfeit Object-Oriented Programming
- 伪造面向对象编程
- CFI 绕过
- 控制流完整性绕过
- vfgadget
- ML-G
- ML-ARG-G
- 主循环 gadget
- fake vtable CFI
---

## 一句话结论

当 C++ 程序启用了 CFI（Microsoft CFG、后端 Shadow Stack 等）而攻击者已有任意读写原语（如 Flash UAF 覆盖 vector length 得到的读写能力）时，可用 COOP（伪造面向对象编程）绕过：不用 ROP、不覆盖返回地址、不迁栈，只用任意写伪造对象 vptr 指向假 vtable，让既有虚调用点调用二进制里的合法虚函数（vfgadget）；再用主循环 gadget（ML-G，带参转发版 ML-ARG-G，例如 shell32.dll 的 `CLibrariesFolderBase::v_AreAllLibraries`）遍历伪对象列表、按同一 vtable 偏移逐个调用，就能把多个 vfgadget（如 `ATL::CComControl::CreateControlWindow`）串成链——因为 CFI 只认“目标是合法函数/调用栈正常”，并不校验虚调用点与对象 C++ 类型是否匹配。

## 原理

- **CFI 的语义盲区**：现代 CFI 实现验证间接调用/跳转的目标是否是合法函数（如 CFG）或返回地址是否与调用点匹配（如 Shadow Stack），但**不检查 C++ 语义**——不验证某个虚调用点调用的虚函数是否属于调用者对象的类。攻击者把对象的 vptr 换成自己伪造的 vtable 后，调用点按 vtable 偏移取出的仍是一个合法函数地址，于是 CFG 认为合法；调用来自正常调用点、没改返回地址/栈指针，Shadow Stack 也无从发现。
- **vfgadget**：可被虚调用的合法函数（从 vtable 交叉引用确认），有可利用的副作用（改内存、分配、文件/库操作等）并满足参数与长度约束。COOP 用到的“代码指针”始终是二进制里既有的合法虚函数，不注入新指针/不构造 ROP 链。
- **主循环 gadget（ML-G / ML-ARG-G）**：包含一个循环，遍历对象列表并对每个对象调用其虚函数（固定 vtable 偏移），按返回值（成功码 0 时停止）决定是否继续迭代；伪造成员对象列表里每个对象各自带伪 vtable 指向不同 vfgadget，便可顺序执行多个 vfgadget。ML-ARG-G 是其会把参数转发给被调虚函数的版本。
- **六条 CFI 约束（Schuster 等）**：① 不间接调用/跳转到未知地址；② 不破坏调用栈约定；③ 不过度使用间接分支；④ 不迁移（哪怕暂时迁移）栈指针；⑤ 不注入新代码指针、只复用已有代码指针；⑥ 不间接调用/跳转到“关键函数”（原文另加：细粒度策略下的关键函数如 VirtualAlloc 类）。COOP + 合法 vfgadget 的组合逐条满足这些约束。
- **原文完整链**：基于 CVE-2015-5122（Adobe Flash Player <= 18.0.0.203 的 UAF）在 Metasploit 中的利用，UAF 覆盖 vector 对象 length 成员得读写原语（ExploitByteArray 的 `read(addr)`/`write(addr,data)`）；Exploiter 类里定义的“magic”方法经覆盖虚函数指针调用。伪造 `magic_object`：vptr → `magic_vtable`，`[magic_vtable+0x18]` 放 ML-ARG-G（`CLibrariesFolderBase::v_AreAllLibraries`），`[magic_vtable+0x4c]` 放 `ATL::CComControl::CreateControlWindow`；调用 `Magic.call.apply(null,args)` 即触发“Magic 调用点 → vtable+0x18 的 ML-ARG-G → 遍历列表调 vtable+0x4c 的 CreateControlWindow”的 COOP 流。
- **靠合法副作用拿执行权**：上述 CreateControlWindow 内部会经 ATL thunk 调 `VirtualAlloc(..., PAGE_EXECUTE_READWRITE)` 分配 RWX 页并把 thunk 指针存到对象 +0x5c；读该指针 `& 0xFFFFF000` 页对齐，写 shellcode 进该页后再把魔术 vtable 槽位指向 shellcode 并重调 Magic，即完成代码执行——全程没改返回地址、没迁栈、没 ROP。
- **环境标注**：原文 vfgadget 位于 Windows 7 SP1 的 shell32.dll 6.1.7601.23403；ATL thunk 行为随 ATL 版本可能变化。文中另在 Flash DLL 18.0.0.203 找到 5 个 vfgadget（建子目录、写 digest.s、MoveFileEx 改名 atl.dll、SetCurrentDirectory、LoadLibrary atl.dll），原文仅将其列为后续研究方向，未给出完整 PoC 或端到端演示。
- **为什么成立**：CFI 实现没有语言语义/上下文状态，攻击者用“合法调用点 + 合法虚函数 + 伪造对象数据”替代了传统 ROP 的“覆写返回地址/栈迁移”，绕过了 CFG 目标校验与 Shadow Stack 返回地址校验。

## 触发条件

- 目标为启用 CFI（CFG、Shadow Stack/后端 CFI 等）的 C++ 应用；原例为 Flash Player <= 18.0.0.203 的 UAF（CVE-2015-5122）+ Windows 7 SP1 shell32.dll。
- 攻击者已有任意读写原语或能控制对象 vptr/伪造对象内存（大型 C++ 应用里常见 UAF/堆溢出原语）。
- 二进制（或已加载模块）中存在可用的 vfgadget 与主循环 gadget（大型 C++ 程序如 shell32.dll 中容易找到）。
- CFI 实现不校验虚调用点与对象类型的语义匹配；攻击者能在可写内存布置伪 vtable 与对象列表。
- 不需要控制栈指针或返回地址。

## 利用步骤

1. 从 UAF/堆破坏获得读写原语（原例：覆盖 vector 的 length，封装 `ExploitByteArray.read/write`）。
2. 判定 CFI 类型：CFG（间接调用目标须为合法函数入口）与 Shadow Stack（返回地址须与调用点匹配）都不检查 C++ 虚函数语义，确定走 COOP。
3. 找 vfgadget：用 IDA 脚本在目标模块筛“从 vtable 交叉引用的虚函数 + 含寄存器间接调用 + 参数个数符合（retn X 检测）+ 向被调者转发所需参数（push/pop 相减）+ 体积 <0x30 字节”等约束，选出有目标副作用的 vfgadget。
4. 找 ML-G/ML-ARG-G：带循环、按固定 vtable 偏移对对象列表每项调用虚函数、按返回码 0 停止的虚函数（原文选中 `CLibrariesFolderBase::v_AreAllLibraries`：调 vtable+0x4c、3 参数匹配并可向被调者传 2 参数）。
5. 布置伪对象：`magic_object` 的 vptr 指向 `magic_vtable`；`[magic_vtable+0x18] = ml_arg_g`，`[magic_vtable+0x4c] = createWindow_g`；写好 `magic+0x1c`、`magic+0x20` 等参数。
6. 调 `Magic.call.apply(null, args)` 触发 COOP 流；读 `magic_object+0x5c` 得到 CreateControlWindow 分配的 RWX thunk 地址，`& 0xFFFFF000` 页对齐。
7. 把 shellcode 写入该 RWX 页，将魔术 vtable 槽位指向 shellcode 地址后再次调用 Magic 触发执行；最后恢复 `original_this`。

## PoC

```actionscript
// 原例（Flash CVE-2015-5122 读写原语 eba 上）的最小 COOP 组合
// 1) 保存 this，布置伪 vtable：+0x18 → ML-ARG-G，+0x4c → CreateControlWindow
original_this = eba.read(magic_object);
var magic_vtable:uint = magic_object + 0x40;
eba.write(magic_object, magic_vtable);
eba.write(magic_vtable + 0x18, ml_arg_g);        // CLibrariesFolderBase::v_AreAllLibraries
eba.write(magic_vtable + 0x4c, createWindow_g);  // ATL::CComControl::CreateControlWindow

// 2) 调用 Magic 方法触发 COOP 流（入口是原调用点的 vtable+0x18）
eba.write(magic + 0x1c, 0x0);
eba.write(magic + 0x20, magic_object + 0x100);
var args:Array = new Array(0x41);
Magic.call.apply(null, args);
eba.write(magic_object, original_this);

// 3) CreateControlWindow 已把 RWX 页指针写在对象 +0x5c，页对齐后写 shellcode
var allocated_address:uint = eba.read(magic_object + 0x5c) & 0xFFFFF000;
// 把 shellcode 写入 allocated_address，再把 vtable 槽指向它并再次调用 Magic 即执行
```

```text
伪对象布局（概念）：
magic_object[0x00]      = magic_vtable            ; vptr 被任意写替换
magic_vtable[0x18]      = ml_arg_g                ; 调用点入口 → 主循环 gadget
magic_vtable[0x4c]      = createWindow_g          ; 主循环内每项调用 → vfgadget
magic_object[0x5c]      = <RWX thunk 页指针>      ; CreateControlWindow 写入，读回改放 shellcode
```

## 变体与关联

- 链中第二个 vfgadget 的细节（ATL CreateControlWindow 经 `_stdcallthunk` 的 `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 取 RWX 页、thunk 指针落 +0x5c）见 [[binary-pwn-rop-coop-vfgadget-atl-createcontrolwindow-rwx-thunk]]。
- 传统 JOP 链需 dispatcher/分发表（如 `jmp [rbp-0x39]`）串联 gadget，见 [[binary-pwn-rop-jop-dispatcher-jumptable-xchg-syscall-execve]]、[[binary-pwn-rop-noret-jop-chain-bss-pivot-read-execve]]；COOP 则依附 C++ 应用自带的虚调用点与 vtable 语义，不需要 dispatcher。
- 原文提到的另一条候选路线：Flash DLL 18.0.0.203 里的 5 个 vfgadget 依次 ① 在可控路径建 2 个子目录 ② 写文件 `digest.s` ③ `MoveFileEx` 可控源/目标把 `digest.s` 改名为 `atl.dll` ④ `SetCurrentDirectory` 可控路径 ⑤ `LoadLibrary("atl.dll")` 加载攻击者 DLL——原文仅将其列为后续研究方向，未给出完整 PoC 或端到端演示。
- 缓解：CFI 需引入语言语义/类型检查（验证虚调用点与相关对象的虚函数/类型匹配）才能拦 COOP。

## 检测与防御

- **细粒度 CFI**：带 C++ 类型信息的 CFI——校验 vptr 指向的 vtable 属于合法类型、虚调用点与对象动态类型匹配；保护 vptr（不可写/加密/完整性检查）。
- **堆与对象保护**：修补 UAF 等内存破坏原语（根治）；堆完整性检查、vtable 指针校验、对象 spray 检测。
- **执行面**：强制开启 DEP（禁止 RWX）；监控 `VirtualAlloc` 传入 `PAGE_EXECUTE_READWRITE (0x40)` 的调用方（尤其来自 ATL thunk 初始化）；对异常来源的 RWX 页写入/执行告警。
- **检测**：CFG 被绕过的间接调用若来自堆上的伪 vtable 指针（vptr 指向非模块只读 vtable 段）；同一对象虚表入口指向非常规函数组合（如 +0x18 主循环 gadget、+0x4c 窗口创建函数）；线程栈上出现由 ATL thunk 覆盖 WndProc 参数的模式。
- **版本**：新 ATL 已调整 thunk 实现（MS KB948468 提示旧 ATL 组件冲突），升级旧 ATL 组件可让文中该 vfgadget 失效；但 COOP 思路本身要对 CFI 语义化防护。
