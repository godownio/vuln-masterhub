---
id: binary-pwn-heap-glibc-setlocale-lc-category-tcache-grooming
title: glibc setlocale(LC_ALL,"") 的 LC_* 类别环境变量堆布局：按值长度控块大小、按类别顺序释放进 tcache
type: scenario
domain: binary
path: binary/pwn/heap
technique: glibc-setlocale-lc-category-tcache-grooming
tags:
- heap
- glibc
- setlocale
- tcache
- heap-grooming
- environment
- exploit-primitive
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1018
  verified_at: '2026-12-10T01:07:56+08:00'
  notes: 已对照原文及关键图（26/31/35/43/44）核对：setlocale(LC_ALL,"")→_nl_find_locale→_nl_make_l10nflist 的 __strdup/malloc 路径、A串长度决定 0x40/0xa0 块、非法 LC_NAME 触发按类别顺序 free、5 个 LC_* 构造 3 个 0x40+1 个 0xa0、0xa0 不被提前消耗等均与原文及图31的 tcache 结果一致；块编号布局图26与原文三个 service_user 目标块相符；卡片为通用 glibc 堆布局原语，CVE-2021-3156 完整链由既有卡覆盖，未重复。未实际运行 gdb/PoC。
url: /docs/binary/pwn/heap/binary-pwn-heap-glibc-setlocale-lc-category-tcache-grooming/
draft: false
kb_aliases:
- setlocale 堆布局
- LC_ALL 堆风水
- LC_* 环境变量构造空闲堆块
- _nl_find_locale 堆操作
- _nl_make_l10nflist malloc
- tcache 堆块顺序控制
- sudo 堆布局
---

## 一句话结论

很多 setuid 程序启动时都会调用 `setlocale(LC_ALL, "")`；glibc 会按类别读取 `LC_ALL`/`LC_<类别>`/`LANG` 环境变量，把非 "C" 的区域名 `__strdup` 成堆块（大小随值长度可控），一旦某个类别值格式非法导致 `new_composite_name` 失败，就把前面已分配的堆块按类别顺序 `free` 进 tcache——这就提供了一个"指定大小、指定数量、指定顺序"往 tcache 放空闲块的通用堆布局原语，可用于把后续溢出块精确摆到目标结构体之前。

## 原理

- **调用链**：`setlocale(LC_ALL, "")` → `_nl_find_locale`（读取 `LC_ALL`、`LC_<category>`、`LANG`，非 "C" 时 `__strdup` 保存名字）→ `_nl_make_l10nflist`（按 `language[_territory][.codeset][@modifier]` 规则拼接路径并 `malloc` 路径缓冲区，长度由各段长度决定）。每个类别都可能产生多次分配。
- **大小可控**：环境变量值形如 `C.UTF-8@AAAA...`，尾部 A 串长度直接决定 `_nl_make_l10nflist`/`__strdup` 的 malloc 大小。实测：A 串长度 33 时申请 malloc(33+8+1)=42，返回 0x40 chunk；长度 137 时申请 malloc(0x8a)，返回 0xa0 chunk。
- **释放可控**：`_nl_explode_name` 解析区域名格式，若某类别（如 `LC_NAME=xxxxx...`）格式非法，`_nl_find_locale` 返回 NULL，`setlocale` 的类别循环 break，`composite == NULL` 走失败分支，`for (++category; category < __LC_LAST; ++category)` 把此前 `newnames[category]`（`__strdup` 出来的堆块）按类别编号顺序 `free`。因此"哪些类别合法、哪个类别非法"决定放入 tcache 的块数量和释放顺序；实测类别处理从 `__LC_IDENTIFICATION` 开始。
- **为何有利用价值**：释放的块留在 tcache 中，后续 `get_user_info()` 等 NSS 初始化按同大小申请会把它们取走，从而让剩下的空闲块与随后 `malloc` 的漏洞缓冲区、目标结构体形成可控相邻关系；选择 0xa0 这类"抵达漏洞函数前不会被提前消耗"的大小可保证布局存活（较小块常被 main 前段的其他分配吃掉）。
- **前提**：程序在漏洞点之前调用 `setlocale(LC_ALL, "")`（sudo 在 main 开头就调用），且攻击者可控制环境变量；glibc 版本行为一致（案例 glibc-2.27）。

## 触发条件

- 目标 setuid/特权程序在可利用的堆操作之前调用 `setlocale(LC_ALL, "")`，且环境变量由攻击者控制（本地提权场景天然满足）。
- 攻击者能在 argv/envp 中布置多个 `LC_*` 变量，其中一个为非法格式以触发批量释放。
- 需要的块大小与数量已知（由目标程序的后续分配决定），tcache 未被其他分配提前耗尽是布局成功的关键。

## 利用步骤

1. 逆向/调试确认程序在目标堆操作前调用 `setlocale(LC_ALL,"")`，记录两次 setlocale 之间发生的 malloc（用 gdb 脚本 hook malloc/free 并统计大小分布）。
2. 用 `LC_<category>=C.UTF-8@A*len` 构造目标大小的块（0x40/0xa0 等），先用 gdb 在 `setlocale@plt` 断点验证环境变量被读取、在 `new_composite_name` 断点观察失败分支。
3. 加入一个非法类别（如 `LC_NAME=xxxxx`）迫使 `_nl_find_locale` 返回 NULL，从而把前面合法类别的块按顺序 free 进 tcache；用 `bins`/tcache 观察确认块大小与顺序。
4. 评估从 setlocale 到漏洞点的分配序列，选择不会被提前消耗的块大小（案例 0xa0），让 NSS 初始化等中间分配取走部分块后，仍有一个空闲块正好供漏洞函数申请。
5. 在漏洞函数申请该块后触发溢出，覆盖其后的目标结构体（如 NSS `service_user` 的 `name`/`library->lib_handle`），完成利用。

## PoC

```text
# gdb 环境变量布置示例（sudo 利用场景）
set environment LC_IDENTIFICATION=C.UTF-8@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA   # 0x40
set environment LC_MEASUREMENT=C.UTF-8@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA      # 0x40
set environment LC_TELEPHONE=C.UTF-8@AAAA...(len 137)                         # 0xa0
set environment LC_ADDRESS=C.UTF-8@AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA          # 0x40
set environment LC_NAME=xxxxxxxxxxxxxxxxxxxxx                                 # 非法值，触发批量 free
b setlocale@plt
b new_composite_name
# 运行后在 new_composite_name 之后查看 tcache：应有 3 个 0x40 与 1 个 0xa0 空闲块
```

```c
/* setlocale 失败分支的核心释放逻辑（glibc，节选语义） */
composite = new_composite_name(LC_ALL, newnames);
if (composite != NULL) { /* 正常更新 */ }
else
    for (++category; category < __LC_LAST; ++category)
        if (category != LC_ALL && newnames[category] != _nl_C_name)
            free((char *)newnames[category]);   /* 按类别顺序批量 free */
```

## 变体与关联

- CVE-2021-3156 利用中两种堆布局路线：一种用超长 `LC_ALL=C.UTF-8@...` 直接撑出固定空闲块（blasty PoC），另一种即本卡的多 `LC_*` 类别精确构造 tcache 块大小/顺序；两者最终都服务于覆盖 NSS `service_user` 后 dlopen 恶意库。
- 通用性：任何"早期 setlocale + 后续堆溢出"的特权程序都可尝试同一原语；`TZ` 环境变量（`__tzset`）会影响时区分支的堆使用，设为 `TZ=:` 可减少干扰分配。
- tcache 之外，若 glibc 版本/tcache 状态不同，释放可能进入 fastbin/unsorted bin，布局规则需按实际 bins 调整。

## 检测与防御

- 特权程序避免在安全关键路径前用攻击者可控环境做本地化/时区初始化；需要时先清空或白名单 `LC_*`/`TZ` 环境变量（sudo 后续版本对 locale 处理做了加固）。
- 对 setuid 程序做堆分配基线：启动早期出现与环境变量长度线性相关的分配/释放模式可作为可疑信号。
- 漏洞缓解：升级 glibc/sudo 等组件，启用 ASLR 的同时用 tcache 加固（glibc 2.32+ 的 safe-linking）提高堆布局利用难度。
