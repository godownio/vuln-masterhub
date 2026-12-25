---
id: ctf-reverse-modified-rc4-const-xor-pcap-key-multifile
title: 魔改 RC4 的 PRGA 输出额外异或常量：密钥藏在配套 pcap 认证流量、密文在服务端二进制的多件套拆分
type: scenario
domain: ctf
path: ctf/reverse
technique: modified-rc4-const-xor-pcap-key
tags:
- ctf
- reverse
- rc4
- modified-crypto
- pcap
- wireshark
- key-recovery
- network
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1110
  verified_at: '2026-12-13T03:16:59+08:00'
  notes: 已对照原文及全部11张图片核对；KSA/PRGA结构、PRGA输出额外异或0x25、tcp.stream eq 8认证口令当key、服务端34字节常量密文均与原文一致；脚本未本机复跑
url: /docs/ctf/reverse/ctf-reverse-modified-rc4-const-xor-pcap-key-multifile/
draft: false
kb_aliases:
- 魔改 RC4
- pcap 取密钥
- 流量包中找 RC4 key
- client server pcap 三件套
- RC4 输出异或常量
---

## 一句话结论

逆向题把「算法、密文、密钥」拆到三个附件：客户端程序里只有魔改 RC4（PRGA 输出的密钥流在内层异或前又异或常量 0x25），密文是服务端二进制里被原地加密的 34 字节常量，密钥既不在二进制里也不在题面，而在同包 pcap 的一次认证 TCP 会话（`tcp.stream eq 8`）中；按 KSA/PRGA 指纹识别 RC4、复刻魔改点、从流量读出密码作为 key 即可解出明文。

## 原理

- **RC4 结构指纹**：256 字节 S 盒初始化（`S[i]=i`）+ KSA（`j=(j+S[i]+key[i%len])&0xFF`，swap）+ PRGA（`i=(i+1)&0xFF; j=(j+S[i])&0xFF; swap; k=S[(S[i]+S[j])&0xFF]`）。即使被魔改，这两个双层循环和两次 swap 的结构仍可识别。
- **魔改点**：本例 PRGA 每字节输出后 `*密文 ^= S[(S[i]+S[j])] ^ 0x25`，即在标准密钥流上再异或常量 0x25；等价于把密钥流每个字节异或 0x25，不改变流密码对称性。解密脚本照抄实际表达式即可：`P = C ^ S[...] ^ 0x25`。
- **密钥为什么在 pcap**：客户端连 8888 端口做口令认证（服务端 `recv` 后比较、回 `right`/`wrong`），认证口令同时被服务端当作 RC4 key 使用；题目通过抓包把这段会话留在 pcap 里，明文口令可在 Wireshark「追踪 TCP 流」直接读到。
- **密文位置**：服务端处理函数把 4 个 8 字节常量 + 1 个 2 字节常量（共 34 字节）作为待加密数据，认证通过后用它做 RC4 并回发；逆向时直接从 `.text`/栈常量提取。
- **为什么成立**：RC4 是对称流加密，解密与加密同一运算；只要拿到真实 key 并复刻魔改表达式，对密文常量再跑一遍即得明文。

## 触发条件

- 附件为 client/server 两个二进制 + 一个 pcap 的组合，二进制中密钥缺失但存在网络认证逻辑。
- 二进制中存在 S 盒初始化 + KSA + PRGA 结构，且输出侧多一个常量异或/加减。
- pcap 中存在对应端口/流号的完整认证会话，口令为可读文本。

## 利用步骤

1. 对两个二进制查壳并用 IDA 打开，定位 main：client/server 都在 8888 端口通信，服务端 fork 子进程处理连接。
2. 在服务端处理函数中定位 RC4 函数与 34 字节常量密文；在客户端中确认同一 RC4 实现与认证函数。
3. 识别魔改点：PRGA 输出与密文异或时多异或 0x25。
4. Wireshark 过滤对应流号（如 `tcp.stream eq 8`），追踪 TCP 流读出认证口令（一段可读 ASCII）作为 key。
5. 按其实际运算写解密脚本：标准 KSA/PRGA + 输出 `^0x25`，对 34 字节密文解密得明文。
6. 若密文在服务端被原地加密后回发，也可直接让程序跑通认证后抓回发数据再本地解密验证。

## PoC

无独立 PoC；文内脚本要点：`S=list(range(256))` 后按 key 字符合并 KSA，PRGA 中 `key_byte = S[(S[i]+S[j])&0xFF] ^ 0x25`，密文按 4×8 字节小端 int + 2 字节小端 int16 拼成 bytes 逐字节异或。

## 变体与关联

- 变体：同一题可让密文存在于客户端、密钥存在于服务端内存（需动态调试 dump），本质是「三件套拆分」。
- 变体：魔改点也可以是 `(P^K)+const`、半字节交换、KSA 中 key 异或常量等，见同类变种卡。
- 关联：密钥在 pcap 的思路与流量取证卡片互补；先流量后逆向的混合题优先在 pcap 里找常量/口令。

## 检测与防御

- 检测：样本中出现 256 字节 S 盒 + 两次 swap 的 RC4 结构但输出带常量异或；程序把网络认证口令复用为加密 key。
- 防御：不要把口令直接复用为加密密钥；会话密钥应随机派生并避免明文传输；抓包中不应出现可作为密钥的明文凭据。
