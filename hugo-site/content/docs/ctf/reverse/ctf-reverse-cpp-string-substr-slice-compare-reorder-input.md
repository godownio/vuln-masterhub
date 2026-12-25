---
id: ctf-reverse-cpp-string-substr-slice-compare-reorder-input
title: C++ std::string substr 切片互比校验：按 (pos,len) 映射重排内置参考串还原输入
type: scenario
domain: ctf
path: ctf/reverse
technique: cpp-string-substr-slice-compare-reorder-input
tags:
- ctf
- reverse
- crackme
- cpp
- std-string
- substr
- ida
- f5
- compare
- slice
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:26:21+08:00'
  notes: 已对照原文与 F5 伪代码截图核对三对 substr 偏移(8,6)/(0,8)/(14,6) 及重排脚本一致；卡内用示意串未泄露答案字面量；dedup 仅命中自身；未实机复现
url: /docs/ctf/reverse/ctf-reverse-cpp-string-substr-slice-compare-reorder-input/
draft: false
kb_aliases:
- std::string substr 切片比较
- substr 切片重排
- 切片互比还原输入
- std::string substr 校验逆向
- basic_string::substr 识别
- substr 分段比较 operator==
---

## 一句话结论

C++ 校验函数若把用户输入和内置参考串各自 `substr(pos,len)` 后用 `operator==` 逐段互比、且各片段不重叠，逆向时无需爆破或符号执行：在 F5 伪代码里识别出 `std::string::substr`（函数体带 `basic_string::substr` 断言串）、长度比较和 `operator==`，抄下每对 `(pos,len)` 的对应关系，再把参考串按同样的切片偏移重排（Python 里一行切片拼接）就是期望输入。

## 原理

- **F5 伪代码里 std::string 调用的识别**（MSVC 编译、IDA 未把库函数标为符号时都会显示成 `sub_xxx`）：
  - `sub_44CB80(&s, ..., "字面量", ...)`：内部 `strlen` 后走 `memcpy` 拷贝助手（`sub_448160`：`memcpy(dst+12, a3, strlen)`）→ `std::string(const char*)` 构造，调用处可见内嵌参考串。
  - `sub_4267F0(&s)`：取 `std::string::size()`；校验函数开头 `if (size(ref) != size(input)) goto fail` 即输入长度必须等于参考串长度。
  - `sub_426810(&dst, &dst, src, pos, len)`：`std::string::substr(pos, len)` 返回副本；函数体里有 `if (pos > this->size())` 时引用 `"basic_string::substr"` 与 `"%s: __pos (which is %zu) > this->size() (which is %zu)"` 的断言串（`sub_469120`），据此可确认就是 substr，参数顺序为 `(this=src, pos, len)`。
  - `sub_46B040(&a, &b)`：两个刚由 substr 生成的 std::string 传入、返回 bool → `operator==`（或 `compare(...)==0`）；`if (!sub_46B040(...)) goto fail` 即“两段不相等就失败”。
- **校验结构**（成功返回 1、失败返回 0 的 `check(std::string input)`）：
  1. 用字面量构造参考串 `ref`（原文 `sub_44CB80(..., "…", ...)`），并清零若干临时串标记；
  2. 比大小：`size(ref) != size(input)` → `goto fail`；
  3. 成对取片比较，原文实例为三对：
     - `input[8:14] == ref[0:6]`（`substr(a1, 8, 6)` 对 `substr(ref, 0, 6)`）；
     - `input[0:8] == ref[6:14]`（`substr(a1, 0, 8)` 对 `substr(ref, 6, 8)`）；
     - `input[14:20] == ref[14:20]`（两边都 `substr(..., 0xE, 6)`）。
  4. 全部相等 → 返回 1；任何一对不等 → `goto` 失败标签（设返回 0 并析构临时 std::string）。
- **为什么直接重排即可**：每对约束都是“等长两段直接相等”，且输入各片段互不重叠、恰好铺满全长，于是约束退化成置换：`input = ref[6:14] + ref[0:6] + ref[14:20]`。不需要逆任何变换，只需按偏移从参考串抄出三段拼起来。
- **程序入口流程的辅助线索**：`main` 先 `do { 打印 "please input your number: "; 读整数; } while (num != 常数);`，通过后打印 `"pass..."`；再 `do { std::getline 读入 std::string; pr = check(&s); if (pr) { 打印 "congratulations!..." ; exit; } else { 提示重输; } } while (再来一次);`——成功/失败提示串是定位 check 函数的锚点；长度比较和循环条件里的常量（如要求输入长度）也在此暴露。

## 触发条件

- 目标是 C++（MSVC 或 libstdc++）控制台 crackme，输入经 `std::string` 传递；
- 校验核心是若干次 `substr(pos,len)` 结果之间的 `operator==`/`compare` 比较，参考串以字面量明文内嵌（F5 或字符串窗口可直接看到）；
- 比较片段互不重叠且覆盖全长（存在 0 偏移的全长切片可验证完整性）；
- 无壳/反调试阻碍静态阅读（原文直接用 IDA 32 位 F5 读完）。

## 利用步骤

1. 运行程序确认交互：先问数字（错会循环问），再问 flag（错会提示重输并循环），成功打印 congratulation 并退出。
2. IDA 打开（原文用 32 位 x86 形态），Functions window 找 `main`，F5 得到伪代码：`do { ... v3 = sub_401610(&v8); if (v3) { 成功提示; exit } else { 提示重输; v4 = 1 } } while (v4 == 1)`。由成功提示串定位 `check` 函数（原文 `sub_401610`）。
3. 在 `check` 的 F5 结果里按“参数是字符串字面量→std::string 构造”找到参考串 `ref`；找 `size(ref) != size(input)` 的长度门槛（确认输入共 20 字节）；找函数体含 `basic_string::substr` 的 `sub_xxx` 确认为 substr；找比较两个 string 返回 bool 的函数为 `operator==`。
4. 按调用顺序记录每对比较：比较双方各自 `substr(src,pos,len)` 的 `(src,pos,len)`；若写成 `if (!cmp(a,b)) goto fail`，则记 `输入片段 == 参考串片段`。
5. 写出置换：把 ref 的各被引片段按其在 input 中的偏移拼接（或不重叠时直接 `ref[p1:p1+l1] + ref[p2:p2+l2] + ...`），用 Python 打印得到期望输入。
6. 把得到的串输入程序验证；若原文的最终 flag 还拼了前置数字等装饰，再按提示组装。

## PoC

```python
# 示意：ref 为 F5 中看到的字面量参考串；偏移取自 substr(pos,len) 与 operator== 比较对
ref = "ABCDEFGHIJKLMNOPQRST"          # 长度 20，与 size(ref) 检查一致
# 约束：input[8:14] == ref[0:6]；input[0:8] == ref[6:14]；input[14:20] == ref[14:20]
inp = ref[6:14] + ref[0:6] + ref[14:20]
print(inp)                            # GHIJKLMNABCDEFOPQRST
```

## 变体与关联

- 关联：[[ctf-reverse-long-if-chain-compare-immediate-static-extract]]（同样从比较逻辑静态还原期望输入，但那边是逐字节 `cmp al,imm8` 机码模板扫描，无 substr）、[[ctf-reverse-base58-xor-key-bruteforce]]（同样优先在 IDA 里找 `std::string::basic_string` 构造的初始常量，而非硬啃加密函数）、[[ctf-reverse-cpp-stl-transform-accumulate-lambda-reverse]]（同为 C++ STL 模板噪声遮挡真实校验的逆向手法）、[[ctf-reverse-self-compare-decoy-encryption-hardcoded-ciphertext]]（先识别校验结构再决定是否值得逆）。
- 变体：比较函数可能是 `std::string::compare` 返回值与 0 比较（`!sub_xxx(...)` 语义相同）；比较方向可能反过来（`ref.substr(...) == input.substr(...)`）；切片可能跨多个参考串或先用 `find`/`rfind`（库函数断言串为 `basic_string::find` 等）再比较 → 变成位置约束，可用 z3/`str.find` 求解；IDA 有 FLIRT/类型库时可直接把 `sub_xxx` 改成 `std::string::substr` 再反编译，伪代码会更直白；GCC/libstdc++ 下凭 `std::__cxx11::basic_string` / `__throw_out_of_range_fmt` 等断言串同样可识别。
- 边界：切片重叠或约束不是纯置换时，把每个等式抄成约束用 z3/angr 求解；若参考串在比较前还被异或/编码过，要先还原参考串；输入若含对参考串不存在的位（如 sprintf 格式化位），需按等式另补。

## 检测与防御

- 这是对本地客户端校验的逆向提取，无网络侧可检测信号。
- 出题/防护启示：纯切片互比等于把答案明文留在二进制里，仅靠重排没有保护作用——参考串应以不可逆或带密钥的形式保存（哈希校验、运行时派生），不要把完整 flag 文本以字面量放在 `.rdata`；若要做保护，至少应把切片结果再经后处理或只在 `substr` 相等后继续解密下一段。
- 蓝队/样本侧：`strings`/binwalk 扫 `.rdata` 中出现可读长串或与提示串（"flag""correct""congrats"）同模块的常量；IDA 搜索 `basic_string::substr` 断言串引用可快速定位这类校验函数。
