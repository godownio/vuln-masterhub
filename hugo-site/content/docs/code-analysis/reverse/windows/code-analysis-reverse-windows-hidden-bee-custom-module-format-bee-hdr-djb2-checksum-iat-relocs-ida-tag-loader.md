---
id: code-analysis-reverse-windows-hidden-bee-custom-module-format-bee-hdr-djb2-checksum-iat-relocs-ida-tag-loader
title: Hidden Bee 自定义非 PE 模块格式逆向：t_bee_hdr 头（magic 0x10000301、dll_list/iat 偏移、ep、mod_size、relocs 与大小）+ DLL 分组 djb2(0x1505、×33+c) 校验和 IAT + 重定位偏移表；IDA 按 raw 加载并用 checksum→API 名 .tag + IFL 标注 thunk，动态侧自写加载器（RWX 映射→重定位→填 thunk→跳 EP）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: hidden-bee-custom-bee-hdr-djb2-checksum-iat-relocs-ida-tag-loader
tags:
- windows
- reverse-engineering
- malware-analysis
- custom-format
- loader
- iat
- checksum
- djb2
- relocation
- ida
- hiddenbee
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:10:25+08:00'
  notes: 已对照原文与配图 01-16 核对：t_bee_hdr 字段与取值（magic 0x10000301、dll_list 0x18、iat 0x60/0x61、ep 0x2A62/0xE7A、mod_size 0x509C/0x1E58、relocs 0x4D78/0x1C90、relocs_size 0x324/0x1C8）、DLL func_count 列表、djb2 checksum 代码（seed 0x1505、×33+c）、校验和到 API 名映射（已重算 htons/htonl 等校验和一致）、.tag 行与 IFL 标注、重定位偏移列表均与原文/截图一致；Python 解析为示意代码已注明。别名 0x10000301 原被 YAML 转成整数 268436225，已改为字符串
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-hidden-bee-custom-module-format-bee-hdr-djb2-checksum-iat-relocs-ida-tag-loader/
draft: false
kb_aliases:
- Hidden Bee
- t_bee_hdr
- 自定义模块格式
- '0x10000301'
- djb2 校验和 IAT
- 0x1505 33
- .wasm 加载器
- 非 PE 模块加载
- IFL .tag
- Cabinet 载荷
---

## 一句话结论

Hidden Bee 的两个释放载荷（第一个扩展名 `.wasm`，是下载并解压 Cabinet 的加载器；第二个从 Cabinet 解出）既不是 PE 也不是普通 shellcode，而是以 `t_bee_hdr` 头开头的自定义模块格式：`magic=0x10000301`，随后是 DLL 列表偏移（0x18）、IAT 偏移（0x60/0x61）、入口点偏移、模块大小、重定位表偏移与大小；DLL 列表每项是“WORD 函数数 + ASCII DLL 名”，IAT 是一串函数名校验和（`h = c + 33*h`，seed 0x1505，即 djb2 变体），重定位表是偏移 DWORD 列表。逆向时把模块当 raw code 加载进 IDA，再用 checksum→API 名映射生成 `.tag` 文件（IFL 插件加载）给每个 thunk 标注函数名；要运行则需自写加载器：申请连续 RWX 内存 → 重定位（把基址加到表内每个偏移处）→ 按校验和回填导入地址 → 跳到入口点。

## 原理

- **为什么会有自定义格式**：PE 有标准头/导入/重定位，Windows 加载器可直接执行但结构复杂；shellcode 又难实现复杂功能。Hidden Bee 用介于两者之间的自定义格式——只保留必需项（magic、导入信息、重定位、入口），比 PE 简单得多，又比独立 shellcode 多了“导入 + 重定位”能力，因此不能直接映射后跳入，必须先在语法/语义上解析。
- **t_bee_hdr 头**（原文重构）：

```c
typedef struct {
    DWORD magic;        // 0x10000301（两个模块相同；未找到对应模块号，疑为格式识别号）
    WORD dll_list;      // 0x18：DLL 列表偏移
    WORD iat;           // IAT 偏移（Cabinet 内模块 0x60，.wasm 加载器 0x61）
    DWORD ep;           // 入口点 RVA（.wasm 加载器 0xE7A，Cabinet 内模块 0x2A62）
    DWORD mod_size;     // 整个模块大小（0x1E58 / 0x509C）
    DWORD relocs_size;  // 重定位表大小（0x1C8 / 0x324）
    DWORD relocs;       // 重定位表偏移（0x1C90 / 0x4D78）
} t_bee_hdr;
```

  - IDA 中 `ep` 指向一个没有任何引用的函数开头（图 06：`0x2A62 push ebp; mov ebp,esp; sub esp,22Ch; call sub_2986; …`），据此认定为入口点。
  - `iat` 指向的 dword_60 被大量 `call ds:dword_60` 引用（图 04/05），确认是 IAT：调用处先 `push edi; push 3Fh; push ebx; call ds:dword_60`。
- **DLL 列表与导入计数**：每项是 `WORD func_count` + NUL 结尾的 DLL 名：

```c
typedef struct {
    WORD func_count;
    char name;
} t_dll_name;
```

  这个数不是固定 DLL 编号（两个模块里同一 DLL 的数值不同），而全部 `func_count` 之和恰好等于 IAT 的 DWORD 个数——即每个 DLL 导入的函数数。例：Cabinet 内模块 ntdll 0x13、MSVCRT 7、KERNEL32 0x1E、WS2_32 0x0C、iphlpapi 1；`.wasm` 加载器 ntdll 5、KERNEL32 0x1B、ADVAPI32 4、Cabinet 4、MSVCRT 3。
- **校验和导入**：IAT 每个 DWORD 是函数名校验和。在加载器组件里找到算法：

```c
DWORD checksum(char *func_name)
{
  DWORD result = 0x1505;
  while ( *func_name )
    result = *func_name++ + 33 * result;
  return result;
}
```

  即 djb2（5381 种子、乘 33 加字符）。对目标 DLL 导出名逐个计算即可反查，例：WS2_32.dll 的 `6128c683`=WSAStartup、`3b3fbe4e`=WSAGetLastError、`f32d59e0`=WSARecv、`494cb104`=closesocket、`7c9499e2`=bind、`583b354b`=WSAIoctl、`559f159a`=WSASocketA、`0f9a7751`=htons、`30d95d7f`=gethostbyname、`b1aebd2f`=inet_addr、`0f9a774a`=htonl、`f32de79a`=WSASend；iphlpapi.dll 的 `bc950fc5`=GetAdaptersInfo。解析出函数地址后写回 IAT 中校验和所在槽位。
- **重定位表**：是一串 DWORD 偏移（图 11：`284, 2c2, 309, 28b0, 2959, 2967, 2992, 29ad, 29c8, 29f7, …`）；加载时对每个偏移 `*(DWORD*)(base + offset) += base`，不做重定位模块会崩溃。
- **静态分析**：IDA 把模块当 raw 二进制加载；没有 PE 导入表，API 调用都表现为 `call ds:dword_XX`。作者写了工具把校验和解析为函数名并生成 `.tag` 文件（每行 `偏移;函数名`，图 14：`60;memchr`、`64;strcmp`、`68;strcpy`、`6c;tolower`、`70;_snwprintf`、`74;strlen`、`78;ZwOpenFile`、`7c;ZwClose`、`80;_snprintf`、`84;atoi`），用 IFL 插件载入 IDA 后每个 thunk 都会显示 API 名（图 15），随后即可读取逻辑——例如图 16 的 C2 连接代码（`call ds:dword_164 ; inet_addr`、`call ds:dword_160 ; gethostbyname`）。
- **动态分析/加载器**：该格式没有 section，需把整个模块放进一块连续 RWX 内存；按重定位列表把 base 加到对应 DWORD；按校验和解析导入函数并把地址填入 thunk；最后跳到入口点执行。通用工具不支持这种格式，要自写 header 分析器与加载器。
- **对比 PE**：与 PE101 可视化对比，这套格式只剩必须项，没有 DOS 头、节表、可选头、数据目录等。

## 触发条件

- 拿到 Hidden Bee 家族的一阶段元素（`.wasm` 后缀加载器，或由 Cabinet 解出的模块，如 `core.sdb`），文件不以 `MZ` 开头。
- 分析侧：IDA（可加载 raw 二进制）；有目标 Windows DLL 的导出名列表用于校验和反查；动态运行需自写加载器或在调试器里手工映射。

## 利用步骤

1. 看文件头：起始 DWORD `0x10000301` → 自定义格式；按 `t_bee_hdr` 解出 dll_list/iat/ep/mod_size/relocs/relocs_size。
2. 在 dll_list 偏移解析 `WORD func_count + DLL 名` 列表；把 func_count 求和，应等于 IAT 的 DWORD 个数。
3. 从 iat 偏移读 DWORD 数组（校验和）；在加载器代码里找到校验和函数（seed 0x1505，`h = c + 33*h`）。
4. 对每个校验和用对应 DLL 导出名表反查，得到 `偏移;函数名` 列表并生成 `.tag`，用 IFL 插件加载进 IDA。
5. IDA 以 raw code 加载模块，跳到 `ep` 看入口函数；结合标注分析 API 调用（WS2_32/iphlpapi → 连 C2 的迹象）。
6. 动态：自写加载器（VirtualAlloc RWX → 拷入模块 → 重定位 → 解析导入填 thunk → call ep），或在调试器里手工映射后跳入。

## PoC

原文给出的结构定义、校验和函数与头部取值：

```c
typedef struct {
    DWORD magic;
    WORD dll_list;
    WORD iat;
    DWORD ep;
    DWORD mod_size;
    DWORD relocs_size;
    DWORD relocs;
} t_bee_hdr;

typedef struct {
    WORD func_count;
    char name;
} t_dll_name;

DWORD checksum(char *func_name)
{
  DWORD result = 0x1505;
  while ( *func_name )
    result = *func_name++ + 33 * result;
  return result;
}
```

```python
# 按原文 t_bee_hdr 写的示意解析（原文未给脚本；以 Cabinet 内模块为例）
import struct
d = open('core.sdb', 'rb').read()
magic, dll_list, iat, ep, mod_size, relocs_size, relocs = struct.unpack_from('<IHHIIII', d, 0)
print(hex(magic), hex(dll_list), hex(iat), hex(ep), hex(mod_size), hex(relocs_size), hex(relocs))
# 0x10000301 0x18 0x60 0x2a62 0x509c 0x324 0x4d78

off = dll_list
while True:
    cnt = struct.unpack_from('<H', d, off)[0]
    if cnt == 0: break
    end = d.index(b'\x00', off + 2)
    print(cnt, d[off+2:end].decode('latin1'))
    off = end + 1
```

（`.tag` 行格式据图 14；原文未贴 .tag 生成工具与加载器源码。）

## 变体与关联

- 同类“自定义/改造加载器格式”卡：[[pentest-c2-udrl-custom-pe-header-data-section-xor-mask]]（UDRL 自定义 PE_HEADER_DATA 替换 PE 头）、[[code-analysis-reverse-windows-mz-less-scrambled-import-memory-dll-loader]]（无 DOS 头 + 打乱导入表的内存 DLL 加载器）、[[code-analysis-reverse-windows-pe-import-reloc-parser]]（标准 PE 的导入/重定位解析）。
- API 哈希/校验和解析：[[code-analysis-reverse-obfuscation-dridex-api-hash-crc32-xor-key]]（crc32 ^ key）、[[code-analysis-reverse-obfuscation-salted-fnv1a-api-hash-resolve]]（加盐 FNV-1a）、[[pentest-c2-iat-hidden-peb-walk-api-hash-crt-free]]（PEB 遍历 + hash 比对）。
- 变体：校验和函数可换成任意 djb2 种子/乘数（如 0x1505/33 之外）或第 4 位运算；DLL 列表也可改为按 DLL 的 hash 索引；`.wasm` 扩展名只是伪装，真实格式看头。
- 关联：Hidden Bee 一阶段以 `.wasm` 加载器下载并解压 Cabinet、再从 Cabinet 解出第二模块（原文概览），是“下载器 + 自定义模块”的分层结构。

## 检测与防御

- **检测**：非 PE 元素以 `01 03 00 10` 开头且含 `0x1505/×33` 校验和循环的特征；`.wasm` 扩展名的 Windows 可执行加载器；进程中出现大块 RWX 内存并含上述头结构。
- **静态/沙箱**：给 IDA/Ghidra 写 loader 插件按 `t_bee_hdr` 解析（设入口、导入、重定位），或先按本卡生成 `.tag` 人工分析；沙箱需能识别无 MZ/无 PE 头的可执行模块并 dump 内存。
- **防御**：这一类自定义格式本身不是漏洞；对下载器/解码后的内存段做 YARA 与行为监控，拦截 RWX 大块分配 + 跳转执行。
