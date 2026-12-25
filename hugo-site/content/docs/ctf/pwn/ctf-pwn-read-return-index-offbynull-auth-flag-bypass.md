---
id: ctf-pwn-read-return-index-offbynull-auth-flag-bypass
title: read 返回值作下标补 NUL 的 off-by-null：读满 32 字节把相邻认证标志 v5 清零，auth 失败也进 readMeme 读 flag
type: scenario
domain: ctf
path: ctf/pwn
technique: read-return-index-offbynull-auth-flag-zero-bypass
tags:
- pwn
- ctf
- stack
- off-by-null
- read-return-index
- auth-bypass
- i386
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1349
  verified_at: '2026-12-17T07:27:25+08:00'
  notes: 已对照原文题解与反编译代码核对：buf[32] 在 ebp-0x29、v5 在 ebp-0x9（相距0x20），buf[read(0,buf,32u)]=0 的 NUL 落点与 v5 初值1及 auth 失败分支逻辑一致；exp 为 32 个 a；无 CVE；原文未给组件版本，未设 affected_versions。
url: /docs/ctf/pwn/ctf-pwn-read-return-index-offbynull-auth-flag-bypass/
draft: false
kb_aliases:
- buf[read()]=0 off-by-null
- 读满缓冲区写 NUL 覆盖认证变量
- read 返回值作下标溢出
- 单字节 off-by-null 绕过登录
---

## 一句话结论

i386 程序里 `buf[read(0, buf, 32u)] = 0;` 用 read 返回值直接当下标补 NUL：`buf[32]` 恰为 32 字节、栈上紧跟认证结果变量 `v5`（初始值 1），发送 32 字节后 NUL 写到 `buf[32]` 正好落进 `v5` 把它清 0，程序跳过 `auth()` 失败分支进入 `readMeme()` 输出 flag。

## 原理

- **栈布局**（main）：`char buf[32]` 在 `ebp-0x29`，`char v5` 在 `ebp-0x9`，两者相距 `0x20` 字节——`&buf[32] == &v5`。
- **补 NUL 越界一字节**：`read(0, buf, 32u)` 最多读 32 字节，随后 `buf[read(...)] = 0` 在下标 = 读入字节数处写 NUL。发送 32 字节时 read 返回 32，NUL 写到 `buf[32]`，即 `v5` 的那 1 字节。
- **为什么能绕过认证**：`v5 = 1` 初始化；`if (auth(buf)) v5 = 0;` 只有密码正确才清零；`if (v5) puts("[-] Auth error!"); else readMeme();`。NUL 覆盖使 `v5 == 0`，等于绕过了 `auth()` 的结果判断，直接走 `readMeme()`。
- **为什么不用猜密码**：`auth()` 每次生成新密码（同一题中不可预测/不可暴破），漏洞点只在 off-by-null 一字。
- **前提**：main 未开栈保护（反编译未见 canary）；`read` 为原始字节读取（socket/管道），不依赖换行截断。

## 触发条件

- 目标为 i386 程序，`buf[read(0, buf, N)] = 0`（或类似 `arr[len] = 0` 写法）且 `N == sizeof(buf)`。
- 缓冲区后紧邻控制认证/权限分支的栈变量（如 `v5` 标志），清零即“通过”。
- 无栈 canary 保护或 canary 不在覆盖路径上。

## 利用步骤

1. 反编译 main，确认 `buf` 与相邻变量的偏移差等于 read 的最大长度（本题 `0x29-0x9=0x20=32`）。
2. 连接程序，在 `Enter the password:` 提示后发送正好 32 字节的任意数据（原文用 32 个 `a`，不要多发换行）。
3. read 返回 32 → 写 `buf[32]=0` 命中认证变量 → 进入成功分支，读出 flag。

## PoC

```python
# 原文 exp 全部逻辑：输入 0x20 个 a
io.send(b"a" * 32)
```

## 变体与关联

- 变体：`scanf("%s")` 后 `buf[strlen(buf)] = 0`、`fread` 后补 NUL 同样会多写 1 字节；当 `sizeof(buf)` 小于限制或紧邻变量本身是长度/指针时可产生不同效果。
- 关联：off-by-null 的其他用法见既有卡 [[ctf-pwn-offbynull-stack-migration-format-leak-ret2libc]]（清 saved rbp 低字节做栈迁移）、[[ctf-pwn-linked-list-null-byte-next-pointer-lowbyte]]（清链表 next 低字节任意读）、[[ctf-pwn-mimic-note-offbynull-unlink-bss-rop-ret2dlresolve-blind-brute]]（off-by-null 触发 unlink）。
- 关联：相邻局部变量被直接覆盖的同类思路见 [[binary-pwn-stack-adjacent-local-variable-overwrite-check-bypass]]。

## 检测与防御

- 代码层面：补 NUL 前判断 `n > 0 && n < sizeof(buf)`，或把缓冲区多开 1 字节（`buf[33]`）；对“相邻栈变量承载安全判定”的布局做静态检查。
- 编译层面：`-fstack-protector-all` 可让相邻越界触发 canary 检查；把认证标志放在寄存器/单独作用域中也降低被相邻清零的概率。
