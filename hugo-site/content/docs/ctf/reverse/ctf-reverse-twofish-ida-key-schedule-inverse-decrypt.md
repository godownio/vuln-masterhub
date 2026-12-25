---
id: ctf-reverse-twofish-ida-key-schedule-inverse-decrypt
title: Twofish 逆向解密：PEID/KANAL 签名或结构特征识别后，按 IDA 还原密钥编排（RS 0x14d / MDS 0x169）重写 16 轮逆函数解出密文
type: scenario
domain: ctf
path: ctf/reverse
technique: twofish-reverse-ida-key-schedule-inverse-decrypt
tags:
- ctf
- reverse
- crypto
- twofish
- block-cipher
- feistel
- ida
- peid
- kanal
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1292
  verified_at: '2026-12-15T06:09:59+08:00'
  notes: 已对照原文与 17 张截图核对：KANAL TWOFSH 签名、sub_40302B 中 key/密文常量、expand_key 三段判定、rsm 0x14d 与 MDS/ext_s_keys 0x169（原文文字误写 0x166 已注明）、逆轮函数均与原文一致；未实际运行解密程序验证出明文。
url: /docs/ctf/reverse/ctf-reverse-twofish-ida-key-schedule-inverse-decrypt/
draft: false
kb_aliases:
- Twofish 逆向
- Twofish 算法识别
- twofish 解密函数
- rsm 0x14d
- GF 0x169
- Twofish 变体出题
---

## 一句话结论

逆向 PE 遇到两段式验证（key 硬编码 + 32 字节密文 memcmp）且算法是 Twofish：PEID 的 KANAL 插件可直接报出 TWOFSH 签名，无签名时按结构特征（40 个 K 子密钥、4 组 256 项 S-box、256 字节 Q0/Q1 置换、4×4 MDS 矩阵、GF(2^8) 乘法多项式 0x169 与 RS 用的 0x14d、16 轮 + 前后 whitening）识别；按 IDA 反编译重写密钥编排与逆轮（去输出 whitening → 15..0 轮 → 去输入 whitening）即可解出 32 字节密文；出题常改的三处 GF 参数（rsm 的 0x14d、S-box/MDS 乘法中的 0x169，原文文字处误写 0x166）须照反汇编抄进自己的解密代码。

## 原理

- **Twofish 流程**：128-bit 明文分 4 字 P(i)，输入白化 `R(0,i)=P(i)^K(i)`；16 轮 `R(r+1,0)=ROR(R(r,2)^F(r,0),1)`、`R(r+1,1)=ROL(R(r,3),1)^F(r,1)`、`R(r+1,2)=R(r,0)`、`R(r+1,3)=R(r,1)`；输出白化 `C(i)=R(16,(i+2) mod 4)^K(i+4)`。密钥支持 128/192/256 bit，产生 40 个 32-bit 子密钥 K 与 4 个密钥相关 S-box。
- **F 函数**：`t0=g(r0)`、`t1=g(rol(r1,8))`，`F0=(t0+t1+K(2r+8)) mod 2^32`，`F1=(t0+2*t1+K(2r+9)) mod 2^32`（PHT 加）。`g` 把 32 位字按字节拆成 4 个 `s(i)(x(i))` 查表再按字节拼回。
- **密钥编排**：`expand_key` 把不足 16/24/32 字节的 key 补 0 到 16/24/32；`Twofish_generate_subkey` 从 key 拆出 Me/Mo（每 8 字节奇偶各 4）并用 RS 矩阵 `rsm(...)`（gf 多项式 0x14d，字节系数 0x01,0xa4,0x55,0x87,0x5a,0x58,0xdb,0x9e 等，逆序存 s[g]）生成 S；`ext_k_keys` 以 `p=0x01010101` 循环 20 次做 h+`Twofish_mds_mul`（gf 0x169）得到 40 个 K（`k[i]=a+b`、`k[i+1]=rol(a+2*b,9)`）；`ext_s_keys` 对 i=0..255 求 h(x,x,x,x) 再乘 MDS 得 4×256 S 表。
- **h 函数**：按 stage（key 字节数 4 时多一轮 q1/q0/q0/q1 与 s[3]，>2 时多一轮与 s[2]）再固定 `out[0]=q1[q0[q0[y0]^s[1][0]]^s[0][0]]` 等四路组合；q0/q1 是标准 256 字节置换表。
- **识别**：PEID + KANAL v2.90 对 Twofish 报 `TWOFSH [8x8]` 签名；即使插件不识别，看到“4×256 S-box、40 个 K、MDS 4×4、GF 乘法（0x169/0x14d）、16 轮 swap + 前后 whitening”也可确定是 Twofish。
- **逆轮**：Twofish 的轮函数不必求逆，解密只需反向轮序：输入 whitening 用 K[4..7]，`for i=15..0` 计算 F 后 `c2=rol(r2,1)^f0; c3=ror(f1^r3,1)` 并换位，最后输出 whitening 用 K[0..3] 还原（对应解密函数的 r2/r3/r0/r1 重排）。
- **题目中的变体点**：源码级实现的三处 GF 参数最易被出题修改——`rsm` 宏里 `gf(..., 0x14d)`、`Twofish_generate_ext_s_keys` 与 `Twofish_mds_mul` 里的 `gf(..., 0x169)`（原文文字两处写作 0x166，代码与反汇编为 0x169/361）；识别到函数结构后照反汇编的立即数改参数即可。

## 触发条件

- 逆向一个 PE（如 PEID 报出 TWOFSH 签名），主流程有硬编码 key 与 32 字节密文 memcmp 的验证函数。
- 程序中实现的是标准 Twofish 或其参数变体（GF 多项式、RS 系数被改）。
- 可用 IDA 反编译定位 expand_key/generate_subkey/h/mds_mul/f/encrypt 各函数；能按结构重写 C/Python 实现。

## 利用步骤

1. PEID（KANAL 插件）查壳/签名：显示 `TWOFSH [8x8] :: 00003A40 :: 00405040`，确认 Twofish。
2. IDA 看主函数菜单：1._jiemi_(admin only)、2._jiami_、3._jiemi__flag(admin only)、4.exit、5._yanzheng__；只有 2（加密）与 5（验证）可用。
3. 进验证函数（sub_40302B）：key 硬编码（如 `0x64647361` → 字节串 `asddsaasddsaasdq` 16 字节），读入 flag 明文，`sub_402E5D(&key, plain, &v3)` 两次 16 字节块加密得 32 字节，再与常量密文 memcmp，返回 right!/error!。
4. 按调用链还原算法：`sub_402E5D` → `sub_401570(key, 128)`（expand_key→generate_subkey→ext_k_keys(p=0x01010101)→ext_s_keys）→ `sub_401626`（输入白化、16 轮、输出白化，内部 `sub_401AF0` 为 F 函数，`sub_4023AC` 为 h，`sub_40206B` 为 MDS 乘 gf 361=0x169，`sub_402DF8` 为 gf 乘，`sub_402D53` 为 expand_key 的补位判定）。
5. 对照两处可疑改动：expand_key 的位数判定被改（`a2>15 / >23 / <=31` 的三段分支）；再在反汇编里核对 `rsm` 与 `mds_mul`/`ext_s_keys` 的 gf 立即数（0x14d / 0x169）。
6. 写 Twofish 实现（结构体 `{len; k[40]; s[4][256]}`），实现 `Twofish_setup`、`Twofish_encryt`、`Twofish_decryt`（逆轮），用 key 解 32 字节密文（`DA3AFBC7...C91CB1B08C`）验证得到明文。
7. 出题变体：只改 `rsm` 的 0x14d 或 `gf` 的 0x169 即可让标准库解密失败，需把参数同步进自己的实现。

## PoC

```c
// 逆轮核心（原文解密函数）
void Twofish_decryt(twofish_t* tf, uint8_t *cypher, uint8_t *data)
{
    uint32_t r0,r1,r2,r3,f0,f1,c2,c3;
    /* Input Whitening（用 K[4..7]） */
    r0 = tf->k[4]^pack(cypher);   r1 = tf->k[5]^pack(cypher+4);
    r2 = tf->k[6]^pack(cypher+8); r3 = tf->k[7]^pack(cypher+12);
    for (int i=15; i >= 0; --i) {
        Twofish_f(tf, i, r0, r1, &f0, &f1);
        c2 = rol(r2,1)^f0;  c3 = ror(f1^r3,1);
        r2 = r0; r3 = r1; r0 = c2; r1 = c3;   /* swap */
    }
    /* Output Whitening（用 K[0..3]） */
    c2 = r0; c3 = r1;
    r0 = tf->k[0]^r2; r1 = tf->k[1]^r3; r2 = tf->k[2]^c2; r3 = tf->k[3]^c3;
    for (int i=0;i<4;++i) {
        data[i]=unpack(r0,i); data[i+4]=unpack(r1,i);
        data[i+8]=unpack(r2,i); data[i+12]=unpack(r3,i);
    }
}
// 变体点：gf(x,y,0x14d)（rsm）/ gf(x,y,0x169)（MDS、ext_s_keys）
// Twofish_f: f0 = g(r0) + g(rol(r1,8)) + k[2*r+8]; f1 = g(r0) + 2*g(rol(r1,8)) + k[2*r+9];
```

## 变体与关联

- **GF 参数变体**：rsm 的 0x14d、MDS/S-box 的 0x169（原文文字 0x166 为笔误）可被改成其他不可约多项式/系数，标准实现解不出就是命中变体。
- **expand_key 判定改动**：补位长度的三段分支被改写（如 `a2>15…<=31`），按反汇编照抄。
- **q0/q1 顺序**：g 里 `s[0..3]` 的组合是 q 查表的嵌套顺序，随实现可能有出入，以 dump/表为准。
- 关联：[[ctf-reverse-twofish-table-dump-decrypt]]（另一道 .NET AOT Twofish 题，从内存 dump 表后解密）。
- 边界：密文/明文长度不是 16 字节整数倍、key 不在二进制中（需运行时取）时不适用。

## 检测与防御

- 识别：PEID/KANAL/findcrypt 可识别 Twofish 常量（Q 表、MDS 矩阵、RS 系数）；IDA 中 40 个子密钥与 4×256 表是强特征。
- 防护：算法与 key 不要硬编码可执行文件；可对常量做加密/混淆或在服务端解密；变体参数仅提高门槛，无法阻止基于结构重写解密。
- 研发：实现时用标准测试向量验证加解密一致性，变体参数与标准分离记录。
