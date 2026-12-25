---
id: ctf-pwn-strcmp-null-prefix-random-secret-retry
title: strcmp 遇 NUL 截断的概率打法：输入以 \x00 开头变成空串，重连直到随机口令首字节恰为 NUL
type: scenario
domain: ctf
path: ctf/pwn
technique: strcmp-null-prefix-random-secret-retry
tags:
- ctf
- pwn
- strcmp
- null-byte
- random-password
- retry
- auth-bypass
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1117
  verified_at: '2026-12-13T04:44:01+08:00'
  notes: 已对照原文与30张截图核对；图17 main为fgets读入后strcmp(s,password)、图18 generate_password从/dev/urandom用fgets取口令、图19重连多次后发00 61 61 61 0a命中并读到flag，与卡概率机制一致；未复跑远程靶场属未验证点；与已知前缀NUL截断溢出卡非同链
url: /docs/ctf/pwn/ctf-pwn-strcmp-null-prefix-random-secret-retry/
draft: false
kb_aliases:
- strcmp NUL 概率绕过
- 随机口令重试
- 空串比较绕过
- \x00 开头密码
- /dev/urandom 口令
---

## 一句话结论

校验用 `strcmp(用户输入, 随机口令)` 且口令由 `/dev/urandom` 等随机源在每次连接生成时，发送以 `\x00` 开头的输入会让用户串在第一个字节处变成空串，比较实际只在「空串 vs 口令首字节」上进行；只要该次生成的口令首字节恰为 `\x00` 即判定相等，按约 1/256 的概率重连重试即可通过，无需知道口令内容。

## 原理

- **C 字符串在 NUL 处结束**：`fgets`/`read` 等把 `\x00aaa` 原样收进缓冲区后，`strcmp` 从首字节开始逐字节比较并在遇到 NUL 时停止。用户串首字节是 NUL → 视为空串；比较结果是空串与口令的字典序比较。
- **相等条件收窄为首字节**：`strcmp("", password) == 0` 当且仅当 `password[0] == 0`。口令其余 127 字节完全不参与比较。
- **随机口令把它变成概率事件**：口令每次连接从 `/dev/urandom` 重新读取 128 字节，首字节为 0 的概率约 1/256；重复建立连接并提交 `\x00` 开头的输入，成功时间服从几何分布，通常数百次内命中。若口令固定不变且未知，则该方法不成立（NUL 截断只能在你已知口令前缀时使用）。
- **为什么值得单列**：常见的 strcmp NUL 绕过是「已知正确口令 + NUL + 溢出数据」；这里是「未知随机口令 + NUL 前缀 + 概率重试」，利用的是随机源重新生成带来的可重试性。

## 触发条件

- 校验使用 `strcmp`（或按 NUL 截断语义比较的 `strncmp`/自定义比较）。
- 用户输入通道允许 NUL 字节进入比较缓冲区（`read`、`fgets`、socket 原始读取等；对 `scanf("%s")` 之类则不行）。
- 口令/密钥由随机源生成且每次连接（或每个进程）重新生成，使首字节为 NUL 的事件可重复抽样。
- 服务端没有连接频率限制或失败锁定，允许反复重连。

## 利用步骤

1. 审计/逆向确认口令的生成方式（如 `fopen("/dev/urandom")` + `fgets(password, 128, stream)`）与比较函数（`strcmp(s, password)`）。
2. 本地验证：发送 `b"\x00aaa"`，观察是否仅在口令首字节为 0 时成功。
3. 编写重连循环：每次新建连接、收到提示后发送 `\x00aaa`，命中成功标志（如 “Now you have the secret document”）即进入交互读取后续输出。
4. 若服务端为长驻进程且口令只生成一次，此概率法失效；改用已知前缀 + NUL 截断或其它泄漏渠道。
5. 成功后立即读取 flag/进入 shell，避免连接被回收。

## PoC

```python
from pwn import *
context(arch='amd64', os='linux')

while True:
    io = remote(host, port)
    io.recvuntil(b"Enter the password: ")
    io.sendline(b"\x00aaa")          # 首字节 NUL → strcmp 视为空串
    resp = io.recvuntil(b"safe.", timeout=0.3)
    if b"Now you have the secret document" in resp:
        io.interactive()
        break
    io.close()                        # 口令首字节非 0，重连重新抽样
```

原文截图显示脚本先多次收到 “The password is wrong…”，某次连接发送 `00 61 61 61 0a` 后命中 “Now you have the secret document” 并读到 flag，与上述概率机制一致。

## 变体与关联

- 变体：`strncmp` 场景同理，只要比较在 NUL 处停止；`memcmp` 需固定长度，不受 NUL 截断影响。
- 变体：已知口令前缀时用「正确前缀 + `\x00` + 溢出/填充数据」把截断与栈溢出结合，见 [[binary-pwn-stack-strcmp-nullbyte-read-overflow-ret2backdoor]]、[[binary-pwn-stack-strcmp-nullbyte-local-ptr-backfill-ret2text]]、[[binary-pwn-stack-strncmp-nullbypass-buf7-length-read-overflow-ret2libc]]。
- 边界：口令在进程启动时只生成一次、服务端拒绝含 NUL 的输入（如经过字符串处理）、或比较前做了长度校验时，概率法失效。

## 检测与防御

- 检测：同一来源短时间内高频重连并在首个输入固定携带 NUL 字节；认证失败率异常但无口令猜测模式。
- 防御：凭据比较使用长度明确的内存比较（`memcmp` + 已知长度）或 constant-time 比较；拒绝包含 NUL 的凭据输入；随机口令不要按「前缀比较可截断」的语义参与判断；对重试加频率限制与失败锁定。
