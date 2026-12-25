---
id: binary-pwn-stack-sscanf-int-controlled-pointer-arbitrary-write
title: 栈溢出改写 sscanf 的指针参数：借 %d 把解析值写到任意地址实现 4 字节任意写（高地址用负数补码）
type: scenario
domain: binary
path: binary/pwn/stack
technique: stack-overflow-controlled-sscanf-int-pointer-write
tags:
- pwn
- stack
- arbitrary-write
- scanf
- sscanf
- format
- i386
- ctf
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1179
  verified_at: '2026-12-13T18:29:29+08:00'
  notes: 已对照原文核对：唯一图片01确认FlowerShop栈布局，consumption节文字exp与卡片一致(s[1280]溢出改v13[0]、add内sscanf百分号d写*a3、负补码写高地址、改chunklist后edit写__free_hook再free触发system)；未在本机复跑；原文无组件版本，未填affected_versions
url: /docs/binary/pwn/stack/binary-pwn-stack-sscanf-int-controlled-pointer-arbitrary-write/
draft: false
kb_aliases:
- sscanf %d 任意地址写
- scanf 指针参数可控
- 负数补码写 libc 地址
- 栈溢出改指针参数任意写
- scanf 任意写原语
---

## 一句话结论

当程序把"用户输入解析出的整数"经 `sscanf(buf, "%d", *ptr)` 写进指针指定的地址，而该指针（或保存指针的栈数组）恰好在同一调用链的栈溢出覆盖范围内时，先用超长输入把指针参数改成目标地址，随后一次 `%d` 解析就是对任意地址的 4 字节写；`%d` 是有符号 int，目标在 0x80000000 以上（如 libc 区域）时要用负数补码表示。原文在 32 位菜单堆题里用这个原语改写全局块指针数组和长度数组，把后续 edit 的目标引到 `__free_hook`，写入 system 后 free 含 `/bin/sh` 的块 getshell。

## 原理

- **两个输入面分离了"写什么"和"写哪里"**：主循环用 `scanf("%4094s", s)` 读入 4094 字节到 `s[1280]`，可溢出覆盖相邻栈变量（包括下一层调用要用的指针数组 `v13`）；`add(size_str, src, (size_t **)v13)` 内部执行 `__isoc99_sscanf(size_str, "%d", *a3)`，把 `size_str` 解析成 int 写到 `*a3` 指向的位置。正常情况下 `a3` 指向栈上的临时数组，写入落在自己的栈缓冲；溢出改写 `a3`/数组首元素后，`*a3` 就成为攻击者选定的地址。
- **为什么是 4 字节写**：`%d` 对应 `int`，只写 4 字节；32 位进程里这就够覆盖一个指针/GOT 项。若目标是 libc 地址（≥0x80000000），十进制正数会超出 `int` 范围或被解析成负数；用 32 位补码 `v - 2^32` 以负数形式提交，写入内存后仍是正确的 4 字节值（原文的 `to_signed_32bit`）。
- **为什么能成立**：数值解析函数把写入目标交给"指针参数"决定，而指针参数来自可被另一次溢出污染的栈变量；解析失败或越界检查（如示例中 `(int)**a3 > 0x400` 的长度上限）只约束写入值，不约束写入地址。这类"受控指针参数 + 类型化写"是 write-what-where 的常见来源。
- **收尾方式**：拿到 4 字节写后，原文用它伪改全局 `chunklist`/`sizelist` 等结构，使 `edit(idx)` 把用户内容写到 `__free_hook`，再写入 system 地址，最后 delete 内容为 `/bin/sh` 的块触发 `system("/bin/sh")`；GOT（无 Full RELRO）或其它函数指针是等价目标。
- **环境坑**：远端 libc 与本地不一致时（作者未 patchelf 时 libcbase 偏 0x2000）偏移全部对不上；32 位地址要按目标实际 base 计算后再转补码。

## 触发条件

- 存在可溢出到"指针/指针数组"的栈写（本例 `scanf("%4094s", s)` 读入长度远大于缓冲区）。
- 同调用链里有 `scanf`/`sscanf` 等把用户解析的整数写入由该指针决定的位置，且指针来自可被污染的栈变量（或指向的数组可被改写）。
- 写入粒度 4 字节、值受有符号 int 限制（`%u` 则为无符号范围）；目标地址可在 32 位空间内表达。
- 存在后续可用的收尾目标：无 Full RELRO 的 GOT、glibc ≤2.33 的 `__free_hook`/`__malloc_hook`、全局函数指针或可被解析执行的函数结构。

## 利用步骤

1. 定位溢出到指针槽的偏移：用超长输入定位 `s` 与指针数组的距离（本例先用 1280 字节左右的填充到达 `v13` 附近）。
2. 构造第一次请求：size 字段填要写入的 4 字节值（目标为高地址时用 `val - 0x100000000` 的负数十进制），输入尾部覆盖指针槽为目标地址。
3. 发请求后，`sscanf("%d")` 把值写到目标；用可回读的全局变量/响应验证写入结果。
4. 重复原语改写块指针数组/长度数组（或直接写 GOT），为后续 edit/delete 指向 `__free_hook` 等目标。
5. 用 edit 写入 system 地址，delete/free 一个内容为 `/bin/sh` 的块触发命令执行。
6. 若远端 libc 与本地不同，先对齐 libc（patchelf/已知偏移修正）再跑 exp。

## PoC

漏洞模式最小示意（C）：

```c
// main：可溢出栈读入 + 把指针数组传给下层
char s[1280];
int v13[64];
while (1) {
    v13[0] = (int)v14;              // 正常指向栈缓冲
    __isoc99_scanf("%4094s", s);    // 溢出可改写 v13[0]
    add(size_str, cont, (size_t **)v13);
}

// add：把 size_str 解析出的 int 写到 *a3 指向处
int add(char *size_str, void *src, size_t **a3) {
    __isoc99_sscanf(size_str, "%d", *a3);   // write-what-where（4 字节）
    ...
}
```

利用骨架（pwntools，地址按目标替换）：

```python
def to_signed_32bit(v):
    return v - 0x100000000 if v > 0x7fffffff else v

# 第 1 步：size 字段填要写的值（高地址取补码），输入尾部覆盖指针槽
payload = b'{"choice":"1",...}'          # JSON 交互按题目解析器构造
payload = payload.ljust(0x500, b'\x00') + p32(target_slot)
io.sendlineafter(menu, payload)

# 第 2 步：原语就绪后，把 chunk 指针数组指向 __free_hook，写 system，free('/bin/sh')
```

原文 exp 的最终收尾即"改块指针数组 → edit 写 `__free_hook` → delete 含 `/bin/sh` 的块"；中间地址（`chunklist`、`free_got`、`__free_hook` 偏移）与 JSON 包装属该题特定布局，未在本机复跑。

## 变体与关联

- 变体：`%u` 可写满 32 位无符号值；`%ld`/64 位进程可写 8 字节；`scanf`/`fscanf` 家族同一模式；目标指针不一定是参数，也可能是被解析函数读取的全局变量。
- 变体：指针槽改法还包括先泄露栈、再用另一原语写指针，或直接把指针数组改成指向 GOT/全局函数指针表。
- 关联：[[binary-pwn-stack-controlled-pointer-memcpy-environ-orw]]（受控指针参数 memcpy 任意写 + environ 泄露栈）、[[binary-pwn-heap-exit-hook-onegadget-negative-size-arbitrary-write]]（负数长度导致的任意写）、[[binary-pwn-heap-menu-negative-index-show-leak]]（菜单堆题的负索引原语）。
- 边界：指针槽不可污染、解析函数校验目标地址、目标需 8 字节写或非对齐写、或开启 Full RELRO 且无 hooks 时，需换原语或改写对象。

## 检测与防御

- 检测：二进制中同时存在"超长栈读入"与"`scanf`/`sscanf` 数值写入指针解引用"的组合；运行期向 GOT/`__free_hook` 等敏感区域的 4 字节写入。
- 防御：限制读入长度（`scanf` 宽度、`fgets`），指针参数不由可被外部输入污染的栈变量推导；开启 stack canary、`_FORTIFY_SOURCE`、ASLR、Full RELRO，glibc 升级移除 `__free_hook`（2.34+）。
- 认知：这是原语级技术，最终危害取决于后续可控目标；单独 4 字节写需配合结构篡改或 GOT/hook 劫持才能 getshell。
