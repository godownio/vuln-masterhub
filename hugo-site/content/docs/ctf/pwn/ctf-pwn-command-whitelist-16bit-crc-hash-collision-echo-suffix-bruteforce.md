---
id: ctf-pwn-command-whitelist-16bit-crc-hash-collision-echo-suffix-bruteforce
title: 命令白名单按 16 位 CRC 类哈希比对整条输入：在任意命令后追加 &&echo 三字符垃圾并爆破，使整条命令哈希碰撞进内置 8 个合法哈希值，绕过白名单执行任意命令
type: scenario
domain: ctf
path: ctf/pwn
technique: command-whitelist-16bit-crc-hash-collision-echo-bruteforce
tags:
- ctf
- pwn
- whitelist-bypass
- hash-collision
- crc16
- command-injection
- bruteforce
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1422
  verified_at: '2026-12-20T11:52:22+08:00'
  notes: 已对照原文核对：0x14B8 函数 CRC-16(0xA001) 反编译实现、内置 8 个 16 位合法哈希值、&&echo 三可打印字符爆破 C 代码与原文一致；已澄清 PoC 中 256 项表 crc_table 与内置 8 值 table 的命名；未本机复跑
url: /docs/ctf/pwn/ctf-pwn-command-whitelist-16bit-crc-hash-collision-echo-suffix-bruteforce/
draft: false
kb_aliases:
- 哈希白名单碰撞
- 16 位哈希白名单绕过
- CRC16 命令白名单碰撞
- '&&echo 垃圾后缀爆破'
- 命令白名单哈希绕过
---

## 一句话结论

当远程命令服务不是按 token 比对、而是对**整条输入串**做哈希后查一张内置合法哈希表（且哈希只有 16 位）时，白名单可被碰撞绕过：在任意想执行的命令后追加 `&&echo <3 个可打印字符>`，本地复刻同一哈希函数并爆破这 3 个字符，使整条命令的哈希值落入内置的 8 个合法值之一；服务端放行后用 shell 执行整串，先跑真实命令、echo 只是无害陪跑。

## 原理

- **校验模型**：程序把用户输入整串送进一个哈希函数（原文反演 0x14B8 处函数：生成 256 项表时用 `0xA001` 多项式，主循环为 `crc = table[(byte ^ crc) & 0xff] ^ (crc >> 8)`，即 CRC-16/Modbus 型 16 位哈希），返回值只占 2 字节空间；再把返回值与内置数组比对：
  ```c
  unsigned short builtin[] = { 0xC027, 0x2564, 0x5772, 0xE56C, 0x3A96, 0x462C, 0xDB2E, 0xBB2F };
  ```
  命中即认为命令在白名单内（`ls`、`ps aux`、`uname -a` 等能跑，`cat flag.txt`、`ls -al` 报 Invalid command——因为整串哈希不在表里）。
- **碰撞面**：输出只有 `2^16 = 65536` 种，表内有 8 个合法值 → 随机一串字符命中的概率约 `8/65536 ≈ 1/8192`。枚举 3 个可打印字符（`0x20–0x7f`，约 95^3 ≈ 86 万种组合）几乎必然找到至少一个碰撞。
- **后缀设计**：真实命令里追加 `&&echo xxx`——即使服务端真用 shell 执行，`&&` 让前一条命令先执行，`echo` 只是无害输出，不影响取结果。
- **为什么成立**：校验对象是"全串哈希"而不是解析后的命令结构；哈希太短（16 位）抵消不了碰撞与暴力枚举；通过检查的原始字符串原样交给 shell，`&&` 被解释成命令分隔。

## 触发条件

- 服务端命令执行前只做"hash(整条输入) ∈ 内置哈希表白名单"这种弱校验（哈希输出空间小，≤ 32 位为宜；16 位最佳）。
- 通过校验的原始输入被原样交给 shell（`system`/`popen`），支持 `&&` 等元字符。
- 攻击者能反复发包爆破（平均 ~8192 次尝试），无速率限制。
- 能拿到二进制/固件以复刻哈希函数（或远端可做哈希 oracle）。

## 利用步骤

1. 逆向命令校验函数：确认输入被整串哈希（这里为 CRC-16，多项式 `0xA001`），并提取内置合法哈希表（8 个 16 位常量）。
2. 在本地复刻哈希（原文给出的 C 实现：按 `0xA001` 多项式建 256 项表 `crc_table`，再逐字节 `length = crc_table[(v4 ^ length) & 0xff] ^ (length >> 8)`，原文写作 `*(unsigned short*)&data[2*(v4^length)+4]`）。
3. 构造模板 `[COMMAND]&&echo [JUNK]`（如 `cat flag.txt&&echo ...`），三重循环枚举 3 个可打印字符计算整串哈希，命中表内任一值即停。
4. 把得到的整串发给服务（如原文先用密码进入提示符，再按协议发送），服务端放行并由 shell 执行，真实命令结果返回。

## PoC

原文爆破代码（整理）：

```c
#include <stdio.h>
unsigned short table[] = {0xC027, 0x2564, 0x5772, 0xE56C, 0x3A96, 0x462C, 0xDB2E, 0xBB2F};
/* hash() 为原文反编译的 CRC-16（0xA001）实现：先按多项式建 256 项表 crc_table，再逐字节
   crc = crc_table[(byte ^ crc) & 0xff] ^ (crc >> 8)；下面的 table[] 是内置 8 个合法哈希值 */

int main(int argc, char **argv) {
    char *command = argv[1];            /* 例： "cat flag.txt" */
    char buf[0x400];
    unsigned char i, j, k;
    for (i = 0x20; i < 0x80; i++)
      for (j = 0x20; j < 0x80; j++)
        for (k = 0x20; k < 0x80; k++) {
            sprintf(buf, "%s&&echo %c%c%c", command, i, j, k);
            unsigned short h = hash(buf, strlen(buf));
            for (int l = 0; l < 8; l++)
                if (h == table[l]) { printf("payload: %s\n", buf); return 0; }
        }
    return 0;
}
```

CRC-16 核心（原文反编译得到的循环体，用于自写 hash）：

```c
unsigned short crc_table[256];  /* hash() 内按 0xA001 多项式生成的 256 项表 */
unsigned short length = 0;
for (unsigned char *p = result; p != result + len; p++)
    length = crc_table[(*p ^ length) & 0xff] ^ (length >> 8);
```

说明：表中 8 个常量与 `&&echo` 三字符枚举均来自原文；未在本机复跑。

## 变体与关联

- 变体：哈希空间更小（8 位、12 位）时一两个字符即可碰撞；32 位以上时枚举成本过高，改找其它弱点（前缀匹配、正则、命令拆分不一致）。
- 变体：无 `&&` 可用时改用 `;`、`|`、反引号、`$()`；若只允许单 token，可找"参数不参与哈希"的实现错误。
- 关联：[[ctf-pwn-encrypted-command-whitelist-bypass-shell-injection]]（加密命令分支只校验首 token 的同类白名单绕过）、[[ctf-reverse-electron-asar-wasm-license-hash-collision-z3]]（30 位滚动哈希碰撞的另一场景）。
- 边界：整串哈希 + 32 位以上 + 无 shell 元字符 → 本手法不适用；若服务端把输入按空格拆成 argv 且对 argv 每个元素独立校验，`&&` 后缀思路失效。

## 检测与防御

- 不要用哈希/摘要做命令白名单：应把输入按空格解析成 argv，对 `argv[0]`（必要时逐个参数）做严格白名单，并用 `execve`/参数数组执行，不经过 shell。
- 拒绝输入中的 `&& || ; | & $( ) \`` 等 shell 元字符；对命令输入做速率限制与异常重复请求告警（爆破碰撞会产生数千次同 IP 的相近请求）。
- 检测：同一源在短时间内发送大量形如 `命令&&echo XXX` 的请求、或大量长度相近的输入，可作为碰撞爆破特征。
