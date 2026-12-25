---
id: ctf-reverse-mod3-rotating-xor-constant-xref-hidden-validation
title: C++ 逆向：按 i%3 轮换 0x1f/0x20/0x21 异或的还原 + 用 Str/unk 全局变量 X-ref 挖出主流程“结束后”的隐藏校验函数（access denieda 逆推）
type: scenario
domain: ctf
path: ctf/reverse
technique: mod3-rotating-xor-constant-xref-hidden-validation
tags:
- ctf
- reverse
- xor
- ida
- xref
- cpp
- vtable
- strlen
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1351
  verified_at: '2026-12-17T08:03:19+08:00'
  notes: 已对照原文全文与全部 24 张图片核对：sub_413E30 主流程（长度 14-32、strcpy_s 到 Str、sub_411352→sub_413910 按 i%3 异或 0x1f/0x20/0x21）、Str 与 unk_421008 的 X-ref 列表（8 条，sub_4119C0+1E 在首）、sub_41B70（Str[i]^=i 与 j_strcmp 输出 g/o/0/d）、sub_4119C0 调 aAccessDenieda（.data 0041E000，XREF sub_4119C0+34）、PoC 复算得 ~B@yWW9CLxCOwL 均与截图一致；CTF 题无版本/CVE；无 sources/source_url；无比赛名或题目名；未执行原文 PoC
url: /docs/ctf/reverse/ctf-reverse-mod3-rotating-xor-constant-xref-hidden-validation/
draft: false
kb_aliases:
- i%3 轮换异或
- 0x1f 0x20 0x21 异或
- X-ref 找隐藏函数
- access denieda 逆向
- IDA 交叉引用找后续校验
- 全局变量交叉引用 逆向
---

## 一句话结论

程序对输入只做了一次按位置轮换的异或（`i%3==0 → ^0x1f`、`==1 → ^0x20`、`==2 → ^0x21`）就 `return 0`，表面看没有校验；用 IDA 对全局 `Str` 与各小函数共用的 `unk_421008` 做交叉引用（X），能挖出藏在后面的校验函数 sub_41B70 / sub_4119C0（内含 `access denieda` 常量）。把 `access denieda` 逐字符异或下标 i、再异或轮换常量，即得答案 `~B@yWW9CLxCOwL`。

## 原理

- **主流程 sub_413E30（F5）**：`scanf((const char *)&my_input, (unsigned int)Src, 32)` 读输入到全局 `Src[32]`；`if (strlen(Src) >= 0xE && strlen(Src) <= 0x20)`（长度 14–32）；`strcpy_s(Str, 0x20u, Src)` 拷到全局 `Str[32]`；`sub_411352(a1, Str)`；随后 `return 0`——看上去校验到此为止。
- **轮换异或 sub_413910（sub_411352 调它）**：`for (i = 0; i < strlen(Str); ++i) { if (i%3==0) Str[i] ^= 0x1f; else if (i%3==1) Str[i] ^= 0x20; else Str[i] ^= 0x21; }` —— 按位置轮换三个常量做异或。
- **用交叉引用找后续**：
  - 在 .data 找到 `Src`（0041E6CC）与 `Str`（0041E6EC）两个 `char[32]` 全局变量（XREF 都指向 sub_413E30）。对 `Str` 按 X，「xrefs to Str」窗口三条引用中第三条是未分析的 `sub_41B70: push offset Str; Str2`。
  - 打开 sub_41B70：`for (i = 0; i < strlen(Str); ++i) Str[i] ^= i;` 再 `if (!j_strcmp(Str, ::Str))` 依次 `cout "g" "o" "0" "d"` —— 又做一次逐字符异或下标 i 并比较。
  - 各 helper 函数开头都调用 `sub_4112F8((int)&unk_421008)`；对 `unk_421008` 按 X 得 8 条引用（sub_4119C0+1E、sub_413340+23、sub_413560+42、sub_413910+1E、.text 两处、sub_413E30+1E、sub_417B70+23），最上面一条 `sub_4119C0+1E` 就是隐藏入口。
  - sub_4119C0：`sub_4114E7(&unk_41E70C, a1, (int)aAccessDenieda); v1 = sub_4112FD(sub_419F30); return sub_411302(1, v1, a1);`——其中 `aAccessDenieda`（.data:0041E000，XREF sub_4119C0+34）内容为 `'access denieda'`。
- **为什么能找到**：字符串/全局变量的 X-ref 会列出所有引用点，包括尚未 F5、或经初始化/虚函数表间接调用的函数（原文提到本题涉及虚函数表知识点）；共用全局变量（unk_421008）的引用列表里往往能反向推出最早被调用的“入口”函数。
- **逆推**：两步异或都是自逆的：`input = 'access denieda' ^ i ^ key[i%3]`（key = 0x1f/0x20/0x21）。逐字符算得 `~B@yWW9CLxCOwL`（14 字符，正好满足长度区间下限）。

## 触发条件

- CTF 逆向题：C++（Visual Studio 201x DEBUG 编译，32 位，无壳）程序，输入长度 14–32。
- 主函数只做一次变换就返回，后续校验通过其它函数/虚函数表调用，不直接出现在主流程引用里。
- .data 中有全局输入缓冲（如 `Str[32]`）与多个 helper 共用的全局对象（如 `unk_421008`），可借 X-ref 追出隐藏函数。

## 利用步骤

1. Exeinfo 确认 32 位、VC++ DEBUG、无壳；IDA x32 载入，Shift+F12 找到 `Please input:`，X-ref 进入 sub_413E30，F5 看主流程。
2. 读主流程：读 `Src`，长度 14–32，拷到 `Str`，sub_411352 → sub_413910 按 i%3 异或 0x1f/0x20/0x21，然后 return 0。
3. 找后续：在 .data 点 `Str` 按 X，第三条未分析引用 `sub_41B70: push offset Str` → 打开：`Str[i] ^= i; strcmp(Str, ::Str)` 输出 "g","o","0","d"。
4. 对 `unk_421008` 按 X（8 条引用）：最上面的 sub_4119C0 是隐藏入口，`sub_4114E7(&unk_41E70C, a1, (int)aAccessDenieda)`；双击 `aAccessDenieda` 得 `.data:0041E000` 的 `'access denieda'`（XREF sub_4119C0+34）。
5. 逆推：`flag[i] = ord('access denieda'[i]) ^ i ^ [0x1f, 0x20, 0x21][i % 3]`。
6. 把结果作为输入验证（长度 14 满足约束；程序应输出 good 相关提示）。

## PoC

```python
str2 = 'access denieda'
flag = ''
for i in range(len(str2)):
    t = ord(str2[i]) ^ i                 # 逆逐字符异或下标
    flag += chr(t ^ [0x1f, 0x20, 0x21][i % 3])   # 逆 i%3 轮换常量异或
print(flag)   # ~B@yWW9CLxCOwL
```

```text
# 主流程里看到的轮换异或（sub_413910）
for (i = 0; i < strlen(Str); ++i) {
  if (i % 3 == 0)      Str[i] ^= 0x1f;
  else if (i % 3 == 1) Str[i] ^= 0x20;
  else                 Str[i] ^= 0x21;
}
```

## 变体与关联

- 变体：按位置轮换的 key 可以是更多常量、key 数组或 `i % n` 周期；逆运算同样是逐位置异或。
- 变体：主流程“看着结束”时的排查顺序——(1) 全局输入变量/关键字符串的 X-ref；(2) 各 helper 共用全局对象的 X-ref，找最早入口；(3) 虚函数表/构造函数/atexit 注册（见 [[ctf-reverse-atexit-reverse-order-dct-coefficients-rot13]]）。
- 关联：[[code-analysis-reverse-linux-cpp-class-this-vptr-ctor-dtor-rtti-identification]]（C++ 虚表识别）、[[ctf-reverse-base64-strrev-index-xor-three-layer-inverse]]（同文另一题：base64 + strrev + 异或下标）、[[ctf-reverse-odd-even-split-index-permutation-xor]]。
- 边界：多步 XOR 顺序可交换（本案 i 与轮换 key 都是异或，次序无关）；若中间夹有非线性步骤须按伪代码顺序逆推；需先确认比较的目标常量（本卡用 `access denieda`）。

## 检测与防御

- CTF 验证：用解出的输入跑程序确认输出；长度 14 在 [14, 32] 区间内。
- 防御视角：XOR 混淆不是加密，可逆变换能被直接反推；关键校验应使用 HMAC/签名等不可逆机制。
