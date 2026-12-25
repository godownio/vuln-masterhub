---
id: mobile-android-so-section-encrypt-hardening-init-array-constructor-mprotect-decrypt
title: Android SO 自定义节取反加密加固：__attribute__((section(".mytext"))) 放核心代码，长度/页数藏 e_entry(>>16)、节偏移藏 e_shoff 让 IDA 报错回退，constructor 在 .init_array 用 /proc/self/maps 取基址 + mprotect 逐字节取反解密
type: scenario
domain: mobile
path: mobile/android
technique: android-so-section-not-encrypt-elf-header-meta-init-array-constructor-decrypt
tags:
- android
- so
- elf
- hardening
- section-encryption
- init-array
- constructor
- mprotect
- anti-reverse
- bitwise-not
- mobile
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1313
  verified_at: '2026-12-15T22:33:03+08:00'
  notes: 已对照原文全文与5张截图核对：.mytext 自定义节 getString、加密工具按节名字符串表定位 sh_offset/sh_size 并逐字节取反、e_entry=(length<<16)+nsize 与 e_shoff=base、IDA 报 Illegal program entry point(1D20001) 且节头不可识别只能看段表、constructor 在 .init_array 用 /proc/pid/maps 取基址+ mprotect RWX 逐字节取反再恢复 RX、logcat size 1310/Decrypt completed! 与模拟器界面均与原文一致；按位取反弱混淆与动态调试绕过边界已写明；未实际编译复现。
url: /docs/mobile/android/mobile-android-so-section-encrypt-hardening-init-array-constructor-mprotect-decrypt/
draft: false
kb_aliases:
- Android so section 加密
- .mytext 自定义节加密
- so 加固 section 加密
- e_entry 藏节长度
- e_shoff 藏节偏移
- attribute constructor 解密 so
- init_array 动态解密
- mprotect 解密 section
---

## 一句话结论

给 Android 32 位 SO 做 section 级静态防反编译加固：把核心代码放到自定义节（`jstring getString(JNIEnv*) __attribute__((section(".mytext")));`），加密工具按 ELF 节头字符串表找该节头的 `sh_offset`/`sh_size`，对节数据逐字节按位取反（`~content[i]`）当加密；再把 `length<<16 | nsize(页数)` 写进 ELF 头的 `e_entry`、把节偏移写进 `e_shoff`（so 的 e_entry 无实际意义，可当数据用），IDA 打开因入口/节头表非法报错且节头识别不出、只能靠段表；运行时 native 层用 `__attribute__((constructor))` 声明的解密函数在 `.init_array` 阶段先执行：读 `/proc/<pid>/maps` 取 so 基址 base，`my_text_addr = base + e_shoff`、`nblock = e_entry >> 16`，`mprotect` 把覆盖该节的整页改为 RWX，逐字节取反解密后再 `mprotect` 恢复 RX，随后原函数正常调用（logcat 验证解密成功、App 界面正常）。

## 原理

- **自定义节**：把要保护的核心函数放自定义节——文中声明 `jstring getString(JNIEnv*) __attribute__((section (".mytext")));`，`getString` 的实现 `return env->NewStringUTF("Text from JNI");` 位于 `.mytext` 节，其余 JNI 入口 `isTraceMe` 照常。
- **加密工具流程**：打开 ELF 读 `Elf32_Ehdr`；按 `ehdr.e_shoff + sizeof(Elf32_Shdr)*ehdr.e_shstrndx` 定位节头字符串表（SHT_STRTAB）节头，读其 `sh_offset` 处 `sh_size` 字节作节名表；遍历 `ehdr.e_shnum` 个节头，`strcmp(section_name_table + shdr.sh_name, argv[2]) == 0` 命中目标节，记 `base = shdr.sh_offset`、`length = shdr.sh_size`；`lseek(base)` 读入节数据并逐字节取反（`content[i] = ~content[i]`）写回。
- **元数据挪进 ELF 头**（第二版工具）：取反之外再算 `nsize = length/4096 + (length%4096 == 0 ? 0 : 1)`（占用内存页数），写 `ehdr.e_entry = (length << 16) + nsize; ehdr.e_shoff = base;`——动态库加载时跳转入口由动态连接器决定，`e_entry` 对 so 无意义，可拿来存「长度+页数」（解密时 `e_entry >> 16` 即长度）；`e_shoff` 被改成节偏移后，IDA 按节头表解析失败：报 `Illegal program entry point (1D20001)` 等警告、节头完全识别不出来只能从段表（program header / segments）看，函数符号也受影响（原文截图），既增强防反汇编，又省去运行时要再查节名表。
- **运行时解密（constructor / .init_array）**：解密函数 `void decryte_section() __attribute__((constructor));` 在 `.init_array` 初始化函数表阶段执行（早于 main / JNI 调用）：
  - `getLibAddr()`：`getpid()` 拼 `/proc/%d/maps`，`fgets` 找含 `libnative-lib.so` 的行，`strtok(buffer, "-")` 取段起始地址 `strtoul(..., 16)` 得内存基址 base；
  - `ehdr = (Elf32_Ehdr*)base; my_text_addr = base + ehdr->e_shoff;`（e_shoff 即目标节内存偏移）；`nblock = ehdr->e_entry >> 16;`（节长度）；`nsize = ceil(nblock/4096)`；
  - 该节原本映射为 RX 不能直接写：`mprotect((void*)(my_text_addr / PAGE_SIZE * PAGE_SIZE), nsize*PAGE_SIZE, PROT_READ|PROT_EXEC|PROT_WRITE)` 改可写（失败打印 "Memory privilege change failed before/after encrypt" 日志）；
  - 循环 `char* addr = (char*)(my_text_addr + i); *addr = ~(*addr);` 逐字节取反还原；再 `mprotect(..., PROT_READ|PROT_EXEC)` 恢复 RX；
  - 解密完成后该节里的 `getString` 等函数正常调用（logcat 见 `/proc/952/maps successful!`、`The memory address of libnative-lib.so is 0x...`、`size of encrypted section is 1310`、`Decrypt completed!`，截图 05）。
- **为什么成立**：节头/ELF 字段是静态工具（IDA）解析所依赖的元数据，挪用它并破坏节表可提高静态分析门槛；运行时解密代码自身在未加密的另一节，加载早期即可修复内存，所以程序仍能正常执行。
- **强度边界**：按位取反只是弱混淆；该加固仅防静态反汇编，不防动态调试——原文小结明确说在解密时的 `.init_array` 节处下断点 dump 解密后的 so 反编译即可绕过。

## 触发条件

- 加固实施场景：目标为 Android 原生 SO（文中为 32 位 ELF 的 libnative-lib.so），核心代码可放入自定义节，具备编译工具链与 NDK。
- 分析场景：样本 so 被打开时报 `Illegal program entry point` / 节头解析失败，只能靠段表定位，且怀疑存在 `.init_array` 阶段的自解密。
- 32 位 ELF 的 `e_entry` 对动态库无意义这一前提成立（改写 e_entry 不影响加载）。

## 利用步骤

【加固实施】
1. 定义自定义节并把核心函数放进去：`jstring getString(JNIEnv*) __attribute__((section (".mytext")));`。
2. 编译后用加密工具处理 so：读节头字符串表按节名定位目标节头 → `base=sh_offset, length=sh_size` → 读节内容逐字节取反并写回（`./encrypt <so> .mytext`）。
3. 加入元数据隐藏：`nsize = length/4096 (+1)`；`ehdr.e_entry = (length << 16) + nsize; ehdr.e_shoff = base;` 写回 ELF 头。
4. Native 侧写 `decryte_section()` 并加 `__attribute__((constructor))`：`getLibAddr()` 从 `/proc/self/maps` 取 so 基址；`my_text_addr = base + e_shoff; nblock = e_entry >> 16; nsize = ceil(nblock/4096)`；mprotect 所在页为 RWX；逐字节取反；mprotect 恢复 RX。
5. 重打包安装，logcat 确认 `Decrypt completed!`、功能正常（界面文本由该节函数返回）。

【分析/绕过】
1. IDA 打开遇到 `Illegal program entry point` 或节头无法识别时，改看段表（program header）定位 `.init_array`。
2. 动态调试在 `.init_array` 的解密函数（constructor）处下断，或对 `mprotect` 下断；解密完成后 dump 内存中的 so 镜像反编译。

## PoC

```c
// 加固端加密工具关键字段
nsize = length/4096 + (length%4096 == 0 ? 0 : 1);
ehdr.e_entry = (length << 16) + nsize;                 // 长度 << 16 | 页数
ehdr.e_shoff = base;                                   // 目标节偏移
for (i = 0; i < length; i++) content[i] = ~content[i]; // 按位取反

// Native 解密：__attribute__((constructor)) 在 .init_array 阶段执行
void decryte_section() __attribute__((constructor));
base = getLibAddr();             // 读 /proc/<pid>/maps 找 libnative-lib.so 起始地址
ehdr = (Elf32_Ehdr *)base;
my_text_addr = base + ehdr->e_shoff;
nblock = ehdr->e_entry >> 16;
nsize = (nblock / PAGE_SIZE) + (nblock % PAGE_SIZE == 0 ? 0 : 1);
mprotect((void *)(my_text_addr / PAGE_SIZE * PAGE_SIZE), nsize * PAGE_SIZE,
         PROT_READ | PROT_EXEC | PROT_WRITE);
for (i = 0; i < nblock; i++) { char *addr = (char *)(my_text_addr + i); *addr = ~(*addr); }
mprotect((void *)(my_text_addr / PAGE_SIZE * PAGE_SIZE), nsize * PAGE_SIZE,
         PROT_READ | PROT_EXEC);
```

```c
// 自定义节声明与核心函数
jstring getString(JNIEnv*) __attribute__((section (".mytext")));
jstring getString(JNIEnv* env){ return env->NewStringUTF("Text from JNI"); }
```

## 变体与关联

- **变体**：加密算法可换 XOR/AES 等（原文用最弱的按位取反）；元数据还可藏进其它 ELF 字段或附加数据；同类思路可用于 PE/DEX。
- **关联**：[[mobile-android-elf-anti-ida-section-header-repair]]（分析方修复被破坏的节头或让 IDA 回退 program header，正对应本文 e_shoff 被改后的现象）、[[mobile-android-so-shell-memory-dump-decrypted-segment-repatch]]（内存 dump 解密段回填原 so 的分析手法）、[[mobile-android-so-shell-init-array-jni-onload-decrypt]]（init_array 自解密的静态分析）、[[mobile-android-linker-call-constructors-init-array-injection-bypass]]（.init_array 构造函数阶段时序）、[[code-analysis-reverse-unpacking-upx-elf-ida-trace-mprotect-oep-snapshot]]（mprotect 断点抓 OEP 的通用思路）。
- **边界**：按位取反是极弱加密；仅提高静态分析成本，不能阻止动态调试/内存 dump；改写 e_entry/e_shoff 可能触发个别加载器或校验工具的告警，需目标环境验证。

## 检测与防御

- **分析/检测侧**：用 readelf/十六进制检查 ELF 头是否异常（e_shoff 不指向节头表而是数据节、e_entry 高位异常）；节头解析失败但仍能加载 → 多为节头破坏/元数据挪用加固；在 `.init_array` 或 mprotect 断点后 dump 内存镜像还原明文。
- **加固侧**：单靠取反与藏字段强度低，应叠加更强加密（带运行时密钥派生）、完整性校验、反调试，并明确客户端保护挡不住内存 dump。
