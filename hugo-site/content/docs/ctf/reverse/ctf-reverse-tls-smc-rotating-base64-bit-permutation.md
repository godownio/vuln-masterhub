---
id: ctf-reverse-tls-smc-rotating-base64-bit-permutation
title: TLS 回调 SMC + 双线程轮换表 Base64：按组左移码表并重排 6 位索引的逆向
type: scenario
domain: ctf
path: ctf/reverse
technique: tls-callback-smc-rotating-table-base64-bit-permutation
tags:
- ctf
- reverse
- smc
- tls-callback
- base64
- anti-debug
- junk-code
- windows
cve: []
severity: medium
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V966
  verified_at: '2026-11-18T09:32:23+08:00'
  notes: 已对照8175原文核对（EasyCM 图片为外链 gitee 未落地，依据正文与IDC/正向脚本）：TLS三回调+花指令、D0g3 key 按 i%4 异或解密 .cyzcc(0x41E000-0x41F200)、另一线程解密标准base64表并同步换表、位重排公式 out0/out1/out2 与原文脚本逐位一致；本会话实际用原文正向脚本生成密文，再用卡内逆脚本按位域反解+XOR rra，成功还原 D0g3{cyzcc_have_ten_girlfriends}，闭环通过。dedup：与 ctf-reverse-base64-table-index-mutation（固定换表+索引异或/加key）、ctf-reverse-base64-custom-table-then-repeating-xor（固定换表+轮密钥XOR）不同，本卡码表按组左旋且6位索引位序重排，理由成立。CTF题不涉及组件版本。未验证点：未在原PE上动态验证SMC解码
url: /docs/ctf/reverse/ctf-reverse-tls-smc-rotating-base64-bit-permutation/
draft: false
kb_aliases:
- TLS 回调自解码
- 轮换表 base64
- 双线程换表
- 位重组 base64
- 花指令 SMC
---

## 一句话结论

PE 程序把关键加密函数用 TLS 回调在入口点之前做 SMC 自解码（节区数据按重复 key 逐字节异或），加密函数则是一个“变表 Base64 的变体”：每处理 4 个字符先把 64 字符表左移一位（`table[64]=table[0]`），再从当前表查出 4 个 6 位索引，并按固定的位重排公式拼成 3 个输出字节；解密时顺序反过来——按组还原旋转后的表、从 3 字节反解出 4 个索引、查表回字符，再异或掉重复 key 即得明文。

## 原理

- **TLS 回调先于入口执行**：PE 的 TLS Directory 里的回调函数在进程/线程初始化阶段、`main`/`WinMain` 之前运行，常被用来执行反调试与 SMC。静态分析应从 TLS Directory 入手，而不是只看入口点；案例中有三个回调，其中两个带花指令，真正的解码逻辑藏在回调里。
- **SMC 自解码**：回调把某节区（案例为 `.cyzcc`，地址 0x41E000–0x41F200）按四字节循环 key `'D','0','g','3'` 逐字节异或，解码出真正的加密函数。key 是“D0g3”，说明解密脚本可以直接按 `i%4` 选择 key 字符对目标节区做异或还原。
- **双线程换表**：程序另开线程先解密一段数据得到标准 Base64 码表，再与主线程做线程同步，每加密一组前把码表指针前移一格并把被移出的字符补到表尾（等价于左旋一位）；因此同一明文字符在不同组里对应不同的表索引，“换表”随组号变化。
- **位重排公式**：对当前表查得 4 个 6 位索引 a、b、c、d 后，3 个输出字节按以下位域拼接（`<<2` 后再 `&` 遮罩表示取该索引的 bit5–4 放到目标高位区）：
  - `out0 = a<<2&0xC0 | c<<2&0x30 | d>>2&0x0C | b&0x03`
  - `out1 = b<<2&0xC0 | a<<2&0x30 | d&0x0C | c&0x03`
  - `out2 = c<<2&0xC0 | b<<2&0x30 | d<<2&0x0C | a&0x03`
  这是一个 12 位到 12 位的双射，逆运算即从 3 字节中按同样的位域拼回 a、b、c、d 四个 6 位值。
- **两层还原顺序**：输出密文先经 XOR（key 为一段 32 字节数组，重复使用）再进入该编码；解密必须先去自定义 Base64、再 XOR key，顺序反了得到乱码。
- 花指令使 IDA 反编译出现缺口（关键循环“缺失”），需要先 `PatchByte` 解码、再手工去掉花指令或用调试确认控制流。

## 触发条件

- 待分析 PE 存在 TLS 回调，且入口点附近代码明显不完整/花指令多。
- 二进制中出现 64 字符表、`table[index]`、按 4 个字符一组处理、以及对码表指针做自增/回填的循环。
- 有可复现的输入-比较对（案例为固定比较字符串），用于验证解密方向。

## 利用步骤

1. 用 IDA 打开，先看 TLS Directory 定位回调；对回调反编译，找到节区异或循环与 key（案例 `D0g3`）。
2. 用 IDC/IDAPython 对目标节区做异或还原（或手动解密 PE 对应节区数据），再对解密后代码去花指令。
3. 定位加密函数：确认“查表 + 码表左旋 + 位重排”的结构；用调试或静态数据跟踪确认码表初值与旋转时机。
4. 找到密文来源：XOR key 数组与固定比较字符串；确定先 XOR 后编码的顺序。
5. 写逆脚本：逐 4 字符组先旋转表，按位域反解 a/b/c/d 并查表得 4 个中间字符，全部还原后按 `i%len(key)` 异或回原文。
6. 用“重新按正向编码得到原密文”做闭环验证（案例脚本正是正向编码，可用来对拍）。

## PoC

```c
// IDA IDC：对 0x41E000–0x41F200 按 "D0g3" 循环异或还原 SMC
auto s = 0x41E000, e = 0x41F200, i = 0;
for (; s + i < e; i++) {
    auto k = "D0g3"[i % 4];
    PatchByte(s + i, Byte(s + i) ^ k);
}
```

```python
# 逆运算：每组 3 个输出字节 -> 反解 4 个 6 位索引 a,b,c,d -> 查当前表得 4 个中间字符
table = list("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
mid = []
for j in range(0, len(cipher), 3):
    table = table[1:] + table[:1]          # 等价于 *(p+64)=*p; p++（每组左旋一次，累积）
    o0, o1, o2 = cipher[j], cipher[j+1], cipher[j+2]
    a = ((o0 >> 6) & 3) << 4 | ((o1 >> 4) & 3) << 2 | (o2 & 3)
    b = ((o1 >> 6) & 3) << 4 | ((o2 >> 4) & 3) << 2 | (o0 & 3)
    c = ((o2 >> 6) & 3) << 4 | ((o0 >> 4) & 3) << 2 | (o1 & 3)
    d = ((o0 >> 2) & 3) << 4 | ((o1 >> 2) & 3) << 2 | ((o2 >> 2) & 3)
    mid += [table[a], table[b], table[c], table[d]]
plain = [chr(ord(ch) ^ key[i % len(key)]) for i, ch in enumerate(mid)]  # key 即文中 rra 数组
# 正向校验：对 plain 先异或 key 再按同一编码公式重算，应与原密文完全一致
```

## 变体与关联

- 与 [[ctf-reverse-base64-table-index-mutation]] 的区别：那张卡是固定换表 + 索引异或/加 key；本卡的码表本身按组左旋，且 6 位索引到字节的位序被打乱，必须按位域反解而不是直接查表。
- 与 [[ctf-reverse-base64-group-char-swap-position-permutation]] 的区别：那张卡在字符/位置上做置换，本卡在“表指针”和“位”两个层面做变换。
- 变体：码表可能右旋、按组旋转步长不为 1、或两个线程交替换表；逆脚本应以正向实现的旋转函数为准，别死记方向。
- 同类保护组合：TLS 回调 + 花指令 + `CheckRemoteDebuggerPresent`，见 [[ctf-reverse-double-layer-smc-antidebug-junk-tea-key-xor-caesar]]。

## 检测与防御

- 防御方视角：正常 PE 极少使用 TLS 回调，恶意软件常用它做 SMC/反调试；检测 TLS Directory 非空且回调指向可写节区、运行期对代码节做异或/解密的行为。
- 分析侧：静态先解密 SMC 并去花指令，再动态对照；对变表编码用“正向重编码闭环”验证逆脚本，避免方向性错误。
- 上线检测：对进程启动早期（入口点之前）修改自身代码页的写入做监控（VirtualProtect/写代码段）。
