---
id: code-analysis-reverse-linux-xorddos-remotestr-encrypt-code-c2-decrypt
title: XorDDoS C2 配置串还原：memmove(unk_80B0EE8,512) → encrypt_code(512) → 按 '|' 切分 host:port；IDA 动态调试在 encrypt_code 返回后读到 '|jun6.f3322.net:9986'
type: scenario
domain: code-analysis
path: code-analysis/reverse/linux
technique: xorddos-remotestr-encrypt-code-c2-host-port-decrypt
tags:
- code-analysis
- reverse
- linux
- malware
- c2
- string-decryption
- ida
- dynamic-debugging
- xorddos
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1447
  verified_at: '2026-12-21T01:22:55+08:00'
  notes: 已对照原文 decrypt_remotestr 反编译图与 IDA 动态调试截图核对：memmove(remotestr,&unk_80B0EE8,512)、encrypt_code(remotestr,512)、'|'(124) 切分、明文 |jun6.f3322.net:9986 均一致；encrypt_code 算法原文未给出
url: /docs/code-analysis/reverse/linux/code-analysis-reverse-linux-xorddos-remotestr-encrypt-code-c2-decrypt/
draft: false
kb_aliases:
- decrypt_remotestr
- encrypt_code
- XorDDoS C2 解密
- '|jun6.f3322.net:9986'
- 加密 C2 域名字符串
- 动态调试 C2 解密
- unk_80B0EE8
---

## 一句话结论

XorDDoS 样本启动时调用 `decrypt_remotestr()`：`memmove(remotestr, &unk_80B0EE8, 512)` 把 512 字节加密串从 .data 拷到缓冲区，再 `encrypt_code(remotestr, 512)` 原地解密，然后以 `'|'`（124）为分隔符把 `<host>:<port>` 条目逐个交给 `add_remotelist(buf)`；在 IDA 里对 `decrypt_remotestr` 动态调试，`encrypt_code` 返回后缓冲区（0x80cd720）即显示明文 `|jun6.f3322.net:9986`。

## 原理

- **`decrypt_remotestr()` 的结构**（原文反编译）：
  ```c
  void decrypt_remotestr() {
      char buf[512]; char *p; unsigned int i;
      memset(buf, 0, 512); i = 0;
      memmove(remotestr, &unk_80B0EE8, 512);   /* 从 .data 拷 512 字节密文 */
      encrypt_code(remotestr, 512);            /* 原地解密 512 字节 */
      p = remotestr;
      while (*p) {
          i = 0; memset(buf, 0, 512);
          while (*p != 124 && *p) buf[i++] = *p++;   /* 124 = '|' */
          if (buf[0]) add_remotelist(buf);
          if (*p) ++p;
      }
  }
  ```
- 分隔符 124 即 `'|'`，明文是 `|<host>:<port>` 形式：调试器寄存器窗显示 `EAX 080cd720 ASCII "|jun6.f3322.net:9986"`——即该样本的 C2 为 `jun6.f3322.net:9986`。
- **调用点**（原文反编译）：`CheckLKM()`/`lchown(self_file, ...)` 之后，先 `len = randomid(0, 0x17u)` 并用 `20 * len + ...` 把 `*argv` 置乱（样本的反调试/随机化细节），随后 `decrypt_remotestr()`；再遍历 `MainList` 对每个远端端口调用 `HidePidPort(3, port)`、对 `getpid()` 调 `HidePidPort(1, pid)`，最后 `init_crc_table()`。
- **动态调试定位法**：反汇编在 `0804d0f2 call memmove` 之后紧跟 `call encrypt_code`；断在 `encrypt_code` 返回处（截图 EIP 停在 `decrypt_remotestr+0x95` 附近），此时目标缓冲区已是明文（0x80cd720 → `|jun6.f3322.net:9986`），EAX 指回该缓冲区。
- **为什么这样设计**：C2 配置以密文形式硬编码在 .data（`unk_80B0EE8`）中、运行时才解密，静态 `strings` 看不到域名；寻找 `encrypt_code` 的调用者（或引用 `unk_80B0EE8` 的代码）是定位该函数的快捷线索。

## 触发条件

- 拿到样本（原文样本为 ELF 32-bit LSB executable，Intel 80386）并能用 IDA 载入。
- 有可运行/动态调试环境（原生或 qemu 等）让程序执行到 `decrypt_remotestr`；否则需静态还原 `encrypt_code` 的算法（原文未给出）。

## 利用步骤

1. 定位 `decrypt_remotestr`：查引用 `unk_80B0EE8` 或 `encrypt_code` 的函数。
2. 在 `call encrypt_code`（如 0x804d106）之后下断，运行时读目标缓冲区（截图 0x80cd720）或 EAX 所指内存的 0x200 字节明文。
3. 以 `'|'` 分割得到 `host:port` 列表。
4. 若不能动态调试，逆向 `encrypt_code` 的算法（原文未给出）静态解密。

## PoC

无 PoC（原文只给出 IDA 反汇编/调试截图与伪代码，未给出 `encrypt_code` 的算法）。

## 变体与关联

- 同一样本其它卡：持久化 [[pentest-persistence-linux-xorddos-initd-rcsymlink-chkconfig-cron-hourly]]、rootkit 隐藏 [[pentest-persistence-linux-xorddos-rs-dev-ioctl-hide-pid-port]]。
- 同类“从固件/样本提取 C2”参考：[[code-analysis-reverse-firmware-backdoor-binary-upx-c2-extraction]]。

## 检测与防御

- 检测：内存扫描/ YARA 命中 `|jun6.f3322.net:9986` 等明文 IOC（运行时解密后才出现）；对 .data 中 512 字节高熵块的调用点做逆向标记。
- 防御：封锁已知 C2 域名/IP；对未知 ELF 样本做沙箱动态执行，在解密函数返回处转储内存。
