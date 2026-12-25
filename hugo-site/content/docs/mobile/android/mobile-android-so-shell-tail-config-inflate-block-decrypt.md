---
id: mobile-android-so-shell-tail-config-inflate-block-decrypt
title: Android SO 壳尾部附加段解密分析：0x58 字节配置 + 24 字节段表驱动 raw deflate(inflateInit2 -15) 分块解密、固定地址 mmap 恢复与 cacheflush
type: scenario
domain: mobile
path: mobile/android
technique: android-so-shell-tail-config-segment-table-inflate-decrypt
tags:
- android
- native
- so
- elf
- unpacking
- zlib
- inflate
- mprotect
- cacheflush
- reverse
- arm32
- pseudo-code
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:21+08:00'
  notes: 已对照原文全文与唯一图片核对：0x6D88 处 0x58 配置、min_vaddr/size mmap(0x22) 重试与 load_bias、var_ee×24 段表 pread、mmap(RW,0x32)、inflateInit2(-15)/decrypt(Tx:12345Tx:12345,…,0x10)/分块 0x1000 pread→inflate→cacheflush 均与原文伪代码一致；纯静态分析无 PoC 已在卡内注明；与同篇 init_array 卡为不同阶段不同机制，可并列；未实测
url: /docs/mobile/android/mobile-android-so-shell-tail-config-inflate-block-decrypt/
draft: false
kb_aliases:
- so 壳尾部附加数据解密
- inflateInit2 -15 壳段解压
- 24 字节段表 so 壳
- Tx:12345Tx:12345 解密
- libshella 尾部配置
- so shell appended config inflate
---

## 一句话结论

libshella_3.0.0.0.so 把真正的代码/数据段以“zlib raw deflate 压缩 + 每 0x1000 块 16 字节 key 解密”的形式追加在 so 文件尾部（尾部偏移 0x6D88 起 0x58 字节配置）；初始化函数读配置后：按 min_vaddr/size 匿名 `mmap`（MAP_FIXED 布局）算 load_bias，读 var_ee 个 24 字节段表项，对每段 `mmap` 成 RW，循环 `pread` 0x1000 字节 → 用硬编码 16 字节 key `Tx:12345Tx:12345` 解密 → `inflateInit2(windowBits=-15)` raw deflate 解压到目标内存 → 每 0x400 字节 `cacheflush`，最后对 JNI_OnLoad 等符号重定位。

## 原理

- **入口特征**：`open(soPath, 0x80000)` 打开自身 so 文件，`pread(fd, buf, 0x58, 0x6D88)` 读尾部配置；函数内大量 `printf_log(6, "txtag", ...)` 日志（"version:%d"、"min_vaddr:%x size:%x"、"load_bias:%p base:%p"、"read count:%x"）是可搜索的字符串锚点。
- **预留地址空间**：配置开头 8 字节（var_F8/fvar_F4）是 min_vaddr 与 size，用于 `mmap(min_vaddr, size, 0, 0x22 /*MAP_PRIVATE|MAP_ANONYMOUS*/, -1, 0)` 预留同布局地址；失败或返回地址落在异常区间（`> 0x457FFFFF` 或 `<= 0x40000000 - size`，sdk <= 0xA 时打印）则循环重试。成功后 `load_bias = mmap返回值 - min_vaddr`。
- **段表（24 字节/项）**：配置中 `var_ee`（uint16）为段数，段表在配置区 `var_22DC + (int16)var_F0` 偏移处，`malloc(var_ee * 24)` 后 pread 读入。每项字段（原文推导）：
  - `+0` vaddr 相对值（加 load_bias 得绝对地址 var_38）；
  - `+4` size（与 var_38 相加得结束 var_3C）；
  - `+8` 相对配置区的文件偏移；
  - `+0xC` 压缩数据长度；
  - `+0x14` 解密/解压相关长度（与 +0xC 分别限定每块 pread 与 decrypt 的长度）。
- **mmap 目标区间**：`var_40 = var_38 & 0xFFFFF000`，`var_44 = (var_3C + 0xFFF) & 0xFFFFF000`，`var_48 = var_44 - var_40`；若 `*(item+0xC) != 0` 则 `mmap(var_40, var_48, 3 /*RW*/, 0x32 /*MAP_PRIVATE|MAP_FIXED|MAP_ANONYMOUS*/, -1, 0)`。
- **分块解密 + inflate**：每段 `while (inflateInit2(&strm, 0xFFFFFFF1 /*-15 = raw deflate，无 zlib 头*/, "1.2.3", 0x38) != 0);` 然后循环：
  - `var_4C = min(0x1000, *(item+0xC) - var_8)`；`var_50 = min(0x1000, *(item+0x14) - var_8)`；
  - `pread(fd, buf, var_4C, var_8 + 0x6D88 + *(item+8))`；
  - `decrypt("Tx:12345Tx:12345", buf, var_50, 0x10)`（16 字节 key，块长 0x10 对齐）；
  - `inflate_0(buf, 0)` 解压到目标内存；`var_8 += var_4C`；
  - 循环完 `inflateEnd_0`，再 `for (var_1C = var_38; var_38 + var_18 > var_1C; var_1C += 0x400) cacheflush(var_1C, 0x400)` 刷指令缓存（解压出的代码要刷新）。
- **收尾**：原文说明“后面会有一些符号替换的操作将 JNI_OnLoad 地址重新定位”（未展开）。
- **为什么这样设计**：追加式（overlay）数据不占 ELF 映射空间，静态文件大小与实际内存布局不一致；压缩 + 分块加密降低特征扫描命中；`-15` windowBits 表示无 zlib 头的 raw deflate（`inflateInit2` 第二参数传 -15）。

## 触发条件

- 目标为 libshella_3.0.0.0.so 或同类“尾部追加配置 + 段表”结构的加固 so；二进制依赖 libz（引用 `inflateInit2`/`inflate`）并读取自身文件。
- IDA 能定位到 `open/pread` 与 `inflateInit2` 调用；分析者能读 24 字节段表字段布局并对齐页大小。
- 静态分析（原文为纯静态汇编/伪代码分析）。

## 利用步骤

1. 在 IDA 中按字符串搜索定位函数：`"txtag"`、`"Tx:12345Tx:12345"`、`"1.2.3"`、`"load_bias:%p base:%p"`、`"min_vaddr:%x size:%x"`、`"load library %s at offset %x read count"`。
2. 梳理骨架：`open(自身so)` → `pread 0x58 字节配置 @0x6D88` → `mmap(min_vaddr, size, 0, 0x22, -1, 0)` 循环重试 + 算 load_bias → `malloc(var_ee*24)` + `pread 段表 @0x6D88+(int16)var_F0` → 逐项 `if (*(item+0xC))`：`mmap(页对齐区间, RW, 0x32, -1, 0)` + `inflateInit2(-15)` + 分块(`pread`→`decrypt`→`inflate`) + `cacheflush`。
3. 按伪代码恢复字段语义（+0 vaddr、+4 size、+8 文件偏移、+0xC / +0x14 长度），确认每块 key `Tx:12345Tx:12345` 与 0x10 块长。
4. 静态还原：模拟该流程（或直接按字段手工切块、解密后 raw inflate）即可得到每个段明文；也可动态在 `cacheflush`/`inflate` 后 dump 对应内存。
5. 原文停在伪代码还原，未给出可执行脚本/脱壳命令。

## PoC

原文无 PoC（纯静态分析）。以下为原文伪代码整理：

```c
var_28 = open(soPath, 0x80000);
pread(var_28, &cfg, 0x58, 0x6D88);              /* 尾部附加配置 */
/* var_F8=min_vaddr, var_F4=size */
do {
    var_C = mmap(var_F8, var_F4, 0, 0x22, -1, 0); /* /*MAP_PRIVATE|MAP_ANONYMOUS* */
} while (var_C == -1 || (var_C <= 0x457FFFFF && var_C > 0x40000000 - var_F4 && sdk <= 0xA));
load_bias = var_C - var_F8;

tbl = malloc(var_ee * 24);
pread(var_28, tbl, var_ee * 24, 0x6D88 + (int16)var_F0);
for (var_14 = 0; var_14 < var_ee; var_14++) {
    var_38 = *(uint32_t *)tbl + load_bias;       /* vaddr */
    var_40 = var_38 & 0xFFFFF000;
    var_3C = *(uint32_t *)(tbl + 4) + var_38;    /* size */
    var_44 = (var_3C + 0xFFF) & 0xFFFFF000;
    var_48 = var_44 - var_40;
    if (*(uint32_t *)(tbl + 0xC) != 0) {         /* 有压缩数据才处理 */
        mmap(var_40, var_48, 3, 0x32, -1, 0);    /* RW, FIXED|ANON */
        while (inflateInit2(&strm, 0xFFFFFFF1 /* -15 */, "1.2.3", 0x38) != 0);
        for (var_8 = 0; *(uint32_t *)(tbl + 0xC) > var_8; ) {
            var_4C = min(0x1000, *(uint32_t *)(tbl + 0xC) - var_8);
            var_50 = min(0x1000, *(uint32_t *)(tbl + 0x14) - var_8);
            pread(var_28, buf, var_4C, var_8 + 0x6D88 + *(uint32_t *)(tbl + 8));
            decrypt("Tx:12345Tx:12345", buf, var_50, 0x10);
            inflate_0(buf, 0);
            var_8 += var_4C;
        }
        inflateEnd_0(buf);
        for (var_1C = var_38; var_38 + var_18 > var_1C; var_1C += 0x400)
            cacheflush(var_1C, 0x400);
    }
    tbl += 0x18;                                  /* 24 字节/项 */
}
```

## 变体与关联

- 同一样本前一段：[[mobile-android-so-shell-init-array-jni-onload-decrypt]]（init_array 按页回扫 ELF magic、mprotect 后流密码解密 JNI_OnLoad 代码页）。
- 对比 [[mobile-android-shell-so-embedded-elf-carve-extract-dat]]：那张卡是静态从 stub so carve 内嵌完整 ELF；本卡是加密 + 压缩的段表，需按运行时语义还原。
- 对比 [[mobile-android-encrypted-so-runtime-dlopen-extraction]]：那张卡让 App 自己解密落盘后提取；本卡是壳在内存中 mmap + inflate 恢复段。
- 动态侧变体（原文未做）：Frida/IDA hook `cacheflush` 或 `inflate` 后 dump 目标区间；符号重定位部分可结合 [[mobile-android-jni-registernatives-static-real-function-locate]] 继续分析。
- 边界：偏移 0x6D88、key `Tx:12345Tx:12345`、var_ee 等字段位置均为该样本取值，版本变化会变；应靠 `"txtag"`、`"1.2.3"`、`"Tx:12345Tx:12345"` 等字符串锚点重新识别。

## 检测与防御

- 检测（逆向/取证）：so 文件尾部存在高熵附加数据；二进制引用 `inflateInit2(-15)`、字符串 `Tx:12345Tx:12345`/`1.2.3`/`txtag`；运行时大量 `mmap(MAP_FIXED)` + `cacheflush`。
- 分析/防御：对加壳 so 可用 YARA 匹配上述字符串与 inflate 调用特征；按本流程静态还原段内容或用动态 dump 获取明文；应用侧此类自解密/protected-loader 也常见于恶意 SDK，需警惕其隐藏载荷。
