---
id: ctf-reverse-apk-native-key-hide-dcd-xor-periodic
title: APK native 密钥数组的 DCD 常量经 hide_key 运行时异或还原后做周期 XOR：静态套用同一异或链恢复 key 解出 flag
type: scenario
domain: ctf
path: ctf/reverse
technique: native-data-key-xor-chain-periodic-xor-decrypt
tags:
- ctf
- reverse
- apk
- android
- native
- so
- xor
- key-recovery
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1031
  verified_at: '2026-12-10T07:46:26+08:00'
  notes: 已对照原文与图片核对：img01 hide_key 的 4 条 ^= 掩码（0x47/0x32/0x11/0x12）、img02 .data DCD 0x56/0x57/0x58/0x59（导出符号 key）、img03 Java baby_yor 与密文数组均与卡一致；按掩码还原 key=[0x11,0x65,0x49,0x4B] 与正文脚本一致，周期 XOR 解出 flag{1873832fa175b6adc9b1a9df42d04a3c}；已修正 dword 异或表述（32 位异或而非按字节作用）；CTF 题无版本区间；无 sources/URL/文章ID
url: /docs/ctf/reverse/ctf-reverse-apk-native-key-hide-dcd-xor-periodic/
draft: false
kb_aliases:
- babyapk
- hide_key
- native 密钥数组异或
- DCD 0x56 0x57 0x58 0x59
- 周期 XOR 解密
- baby_yor
---

## 一句话结论

APK 把 4 字节 XOR key 以 `DCD 0x56,0x57,0x58,0x59`（ASCII "VWXY"）存放在 so 的 `.data` 段，运行时由 `hide_key()` 就地改写——`key ^= 0x47`、`dword_2004 ^= 0x32`、`dword_2008 ^= 0x11`、`dword_200C ^= 0x12`——还原成 `0x11,0x65,0x49,0x4B` 后供 native 校验函数按 `key[i % 4]` 周期异或；逆向时不必运行样本，对静态 DCD 值套用同一组异或掩码即可得到 key，再对 Java 层传入的密文数组做同样的周期 XOR 即还原 flag。

## 原理

- **密钥常量与运行时自修改**：静态反编译 so 时 `.data` 里 `key` 只是 `0x56/0x57/0x58/0x59`，看不出含义；IDA 中 `hide_key(void)` 显示 `key ^= 0x47u; dword_2004 ^= 0x32u; dword_2008 ^= 0x11u; dword_200C ^= 0x12u;`，说明真正的 key 是这四个 dword 经各自掩码异或后的结果：`0x56^0x47=0x11`、`0x57^0x32=0x65`、`0x58^0x11=0x49`、`0x59^0x12=0x4B`。
- **XOR 自逆**：`baby_yor(int[] x)` 对每个输入字节执行 `x[i] ^ key[i % 4]`，Java 层再比较变换结果与固定密文数组；因为异或两次还原，用同一 key 对密文数组做 `c[i] ^ key[i % 4]` 即得明文字符串。
- **静态复现优于动态**：密钥在 `.data` 中由构造/初始化函数就地修改，静态读取看到的是混淆值；只需按 `hide_key` 的掩码顺序静态还原，或运行时在 `hide_key` 返回后 dump `.data`/Hook 函数取 key。两种方式等价，静态法更省环境。
- **机器码形态**：`DCD`（ARM 汇编器伪指令）表明是 32 位 ARM/Thumb so；四个 key 元素各是 32 位 dword（值为 0x56/0x57/0x58/0x59，高字节为 0），分别与对应 32 位掩码异或后低字节即真实 key 字节（0x11/0x65/0x49/0x4B），因此四字节 key 可逐字节独立还原。

## 触发条件

- Android APK 的校验在 native so 中，`System.loadLibrary` 加载后由 Java 传密文数组给 native 变换并与输入比较。
- so 的 `.data`/`.rodata` 中存在按 dword 存放的"可疑常量"（如 ASCII 可打印但无意义），且存在一个对它们做 `^= 常量` 的就地修改函数（常在 `JNI_OnLoad`/`init_array`/校验前被调用）。
- 密文数组在 Java/dump.cs 或资源中可见，长度已知。

## 利用步骤

1. jadx 打开 APK，定位 `MainActivity` 的 `onClick`：把输入串转成数组后调用 `native baby_yor(int[])`，返回值与按钮回调里的固定密文数组比较，`Arrays.equals` 成功显示 Success；确认 key 不在 Java 层。
2. 解包取 `lib/<abi>/libcreateso.so`（本例 `System.loadLibrary("createso")`），IDA 打开，找 `Java_*_baby_yor` 与实际变换循环，确认按 4 字节周期异或。
3. 在 IDA 中找 `hide_key`（或 `init_array` 中的构造函数），记录四个 dword 地址与各自异或掩码；读 `.data` 中 `DCD 0x56/0x57/0x58/0x59`。
4. 静态计算 `key = [0x56^0x47, 0x57^0x32, 0x58^0x11, 0x59^0x12]`。
5. 对密文数组 `c` 做 `c[i] ^ key[i % 4]`，拼接字符即 flag（本例 `flag{1873832fa175b6adc9b1a9df42d04a3c}`）。
6. 若不想手算，可 Frida attach 后在 `hide_key` 返回处 `Memory.readByteArray(key_ptr, 16)` dump，再离线解密。

## PoC

```python
c = [119, 9, 40, 44, 106, 84, 113, 124, 34, 93, 122, 121, 119, 4, 120, 124,
     36, 7, 127, 42, 117, 6, 112, 41, 32, 4, 112, 47, 119, 81, 123, 47,
     33, 81, 40, 120, 114, 24]
key = [0x56 ^ 0x47, 0x57 ^ 0x32, 0x58 ^ 0x11, 0x59 ^ 0x12]  # = [0x11, 0x65, 0x49, 0x4B]
print(''.join(chr(c[i] ^ key[i % 4]) for i in range(len(c))))
# flag{1873832fa175b6adc9b1a9df42d04a3c}
```

`hide_key` 的 IDA 伪代码：

```c
void hide_key(void) {
  key ^= 0x47u;
  dword_2004 ^= 0x32u;
  dword_2008 ^= 0x11u;
  dword_200C ^= 0x12u;
}
```

## 变体与关联

- **动态取 key**：Frida hook `hide_key` 或在 `JNI_OnLoad` 后直接读模块 `.data` 对应地址；与静态套掩码等价。
- **无 hide_key 的直读**：若 key 直接以明文 dword 写死，则跳过第 3-4 步；若 key 由更复杂的 KDF（哈希/表变换）派生，则按 [[ctf-reverse-apk-signature-sha1-xor-key-hidden-flag]] 一类思路先复现派生。
- **同源手法**：任何"静态常量在运行时被就地改写后参与校验"的场景（自修改 `.data`、`init_array` 解密表），都可静态复现修改逻辑或运行时 dump。
- **关联卡片**：[[ctf-reverse-byte-subtract-xor-100]]（简单字节变换逆向）、[[ctf-reverse-apk-native-neon-vqtbl-shuffle-xor-ror-custom-base64]]（native NEON 异或变体）。
- **边界**：key 长度/掩码随样本变化；若校验在 `strcmp`/哈希后比较，则需按相同方式还原整个变换链。

## 检测与防御

- **CTF/客户端防护视角**：把密钥放在 native 并在运行时改写只增加静态阅读成本，一旦攻击者能读 so 并复现掩码（或动态 dump），密钥必然泄露；客户端校验的密钥等价于公开信息。
- **实质防御**：校验/授权放服务端；客户端仅做展示。若必须本地校验，结合反调试、完整性校验与密钥分片提高成本，但不应把安全性建立在密钥隐藏上。
- **审计提示**：so 中 `.data` 常量在 `init_array`/`JNI_OnLoad` 中被 `^=`/加减改写的模式，是"运行时才出现真 key"的强信号，静态分析时应先跑一遍初始化逻辑的符号执行或手工模拟。
