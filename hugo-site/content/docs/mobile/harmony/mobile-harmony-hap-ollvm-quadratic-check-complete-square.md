---
id: mobile-harmony-hap-ollvm-quadratic-check-complete-square
title: 鸿蒙 HAP 逆向：ArkTS 调 libentry.so 校验，OLLVM 大数运算还原为二次多项式并配方求逆
type: scenario
domain: mobile
path: mobile/harmony
technique: harmony-hap-native-quadratic-check-complete-square
tags:
- harmonyos
- hap
- arkts
- modules-abc
- napi
- libentry
- ollvm
- obfuscation
- math
- reverse
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1089
  verified_at: '2026-12-12T21:29:05+08:00'
  notes: 已对照原文22图核对，并修正配方求逆：大数除2为向下取整，x奇时2c+4=(x+1)^2、x偶时2c+5=(x+1)^2，原isqrt(2c+4)-1写法对偶数组差1；修正后PoC本地复跑得完整明文，首组0x54435553与图一致
url: /docs/mobile/harmony/mobile-harmony-hap-ollvm-quadratic-check-complete-square/
draft: false
kb_aliases:
- 鸿蒙 native check 逆向
- libentry.so 校验函数
- OLLVM 大数运算混淆
- 二次多项式校验求逆
- isqrt 配方还原
- 大数除法 除2 乘法 混淆
---

## 一句话结论

HAP 解包后，`ets/modules.abc` 反编译可见 ArkTS 页面 `import testNapi from 'libentry.so'` 并调用 `check(input)`；在 `libentry.so` 中按 NAPI 注册表定位校验函数后，其 6 个 OLLVM 混淆的大数加减乘除/除 2 子函数组合起来只是 `c = (x*x + 2*x - 3) / 2`（整数除法向下取整），对每个 64 位十进制密文 `c` 按奇偶配方（`x` 为奇时 `2c + 4 = (x+1)²`，为偶时 `2c + 5 = (x+1)²`）还原 32 位输入块，按小端拆成 4 字节即得完整 flag。

## 原理

- **HAP 结构与入口**：HAP 是 ZIP，解压后有 `ets/modules.abc`（ArkTS 编译后的方舟字节码）与 `libs/`（native 动态库）。用 abc-decompiler（JADX + ABC 插件）打开 `modules.abc`，在页面类中可看到输入框、Check 按钮和 `handleInput`；`handleInput` 通过 `import testNapi from 'libentry.so'` 调用 `testNapi.check(this.message)`，说明校验在 native 层。
- **定位 native 校验函数**：`libentry.so` 导出 `RegisterEntryModule`（函数体为 `napi_module_register(&module)`）；模块初始化函数里 `napi_define_properties` 的属性描述数组（通常在 `.data.rel.ro`）把字符串 `"check"` 与函数指针绑定。对 `"check"` 字符串做 XREF，即可定位到真正的校验函数（本例 `sub_3750`）——该 NAPI 注册链的完整定位方法见关联卡。
- **校验函数骨架**：入口先打印输入，判断 `len == 32`（32 字节 = 8 组 × 4 字节）；循环每次取一组 4 字节输入拼成的 32 位整数 `x`，与 `.data` 中第 m 个十进制密文字符串一起传给核心算法函数（本例 `sub_57B0`），最终与密文比较。
- **混淆只是拆碎运算**：`sub_57B0` 内部调用 6 个子函数，逐个看是十进制大数的乘法、加法、减法、除 2（逐位 `%10`/`/10` 处理字符串，乘法为双重循环累加），按调用顺序组合为 `s1 = (x*x + 2*x - 3) / 2`（大数十进制除 2 为向下取整）。OLLVM 指令混淆只把简单运算改写得更难读，不改变代数语义；识别出"大数运算模板"后可直接写出表达式。
- **配方求逆（注意整数除法奇偶分支）**：大数除 2 向下取整，故 `c = floor((x² + 2x - 3)/2)`。`x` 为奇数时 `x² + 2x - 3` 为偶数，恰有 `2c + 4 = (x + 1)²`；`x` 为偶数时该式为奇数被截断，变为 `2c + 5 = (x + 1)²`。统一求法：`r = isqrt(2c + 4)`，若 `r² == 2c + 4` 则 `x = r - 1`，否则 `x = r`（此时 `(r+1)² == 2c + 5`）。`x` 是 32 位整数、`c < 2^63`，两种情况都是精确完全平方，无歧义、无需爆破（原文脚本用浮点 `sqrt` 时恰好因 float64 舍入掩盖了这一分支，换用精确 `isqrt` 必须显式处理）。
- **字节序**：每组输入 4 字节被当作小端 32 位整数参与运算；还原 `x` 后用 `to_bytes(4, 'little')` 取回 4 个 ASCII 字符（等价于 `hex(x)` 后按字节对反转），8 组拼接即 flag。
- **为什么可行**：校验是"单变量多项式 + 无密钥"的确定性等式，密文直接存在二进制里；只要能把混淆代码归纳成大数运算序列，就能代数求解而不是逐指令模拟。
- **边界**：若除 2 的取整语义不确定（floor/round），在 `2c+3`～`2c+5` 中找出完全平方者即可还原；若输入按大端拼整数，字节序相应调整；若核心换成 S 盒/哈希/加密，则配方不适用，需黑盒或符号执行。

## 触发条件

- 拿到 HAP 或解包后的 `modules.abc` + native `.so`，且输入校验走 NAPI native 调用。
- 校验函数被 OLLVM 指令混淆，但本质是算术运算（加法/乘法/减法/除法），可代数化简。
- 密文以常量形式存放在 `.data`/`.rodata`（如十进制字符串数组），且与输入分组一一对应。
- 已知输入长度与分组宽度（本例 32 字节，每组 4 字节按小端拼成 32 位整数）。

## 利用步骤

1. 解包 HAP；用 abc-decompiler 反编译 `ets/modules.abc`，在页面类中找到 `handleInput`/`onSubmit`，确认 `import ... from 'libentry.so'` 与校验函数名（如 `check`）。
2. IDA 打开 `libs/` 下的 so，从 `RegisterEntryModule` → `napi_module_register` → 模块初始化函数 → `napi_define_properties` 描述数组中，按校验函数名字符串的 XREF 定位到实现函数。
3. 在实现函数中确认输入长度判断（如 32）、分组方式（每 4 字节拼 32 位整数）与比较点，提取 `.data` 中的密文常量（字符串/数组）。
4. 逐个分析核心算法调用的子函数，识别十进制大数的乘法、加法、减法、除 2 模板，按调用顺序写出表达式并化简（本例为 `(x² + 2x - 3)/2`）。
5. 对每个密文 `c` 用 `r = math.isqrt(2*c + 4)` 求根：`r² == 2c + 4` 时 `x = r - 1`，否则 `x = r`（偶数分支 `(r+1)² == 2c + 5`）；再以 `x.to_bytes(4, 'little')` 还原 4 字节，按组顺序拼接。
6. 提交/核对结果；若个别组不匹配，检查分组宽度、字节序与整数除法是否向下取整（取整语义决定 `2c+4` 还是 `2c+5` 是完全平方）。

## PoC

```python
import math

# 从 .data 提取的 8 个十进制密文（每组对应 4 字节输入）
cipher = [
    999272289930604998,
    1332475531266467542,
    1074388003071116830,
    1419324015697459326,
    978270870200633520,
    369789474534896558,
    344214162681978048,
    2213954953857181622
]

flag = b""
for c in cipher:
    # c = floor((x*x + 2*x - 3) / 2)：
    # x 奇 => 2c + 4 = (x+1)^2；x 偶 => 2c + 5 = (x+1)^2
    r = math.isqrt(2 * c + 4)
    x = r - 1 if r * r == 2 * c + 4 else r
    flag += x.to_bytes(4, "little")   # 输入按小端 32 位整数参与运算

print(flag.decode())
```

## 变体与关联

- **NAPI 定位前置步骤**：`RegisterEntryModule`/`napi_module_register`/`napi_define_properties` 的完整注册链见 [[mobile-harmony-napi-register-module-define-properties-locate]]；HAP/ABC 反编译工作流见 [[mobile-harmony-hap-abc-reverse-sourcemaps-workflow]]。
- **同类 native 数学变换**：sbox + 128 位仿射变换用 Unicorn 黑盒 + GF(2) 恢复见 [[mobile-harmony-hap-arkts-native-sbox-affine-unicorn]]。
- **控制流/指令混淆还原**：OLLVM 控制流平坦化与虚假控制流见 [[code-analysis-reverse-obfuscation-ollvm-deflat-bss-opaque-predicate-d810]]；本卡是"算术被拆碎"的另一种情形，靠代数化简而非反平坦化。
- **变体**：除 2 非向下取整（如四舍五入）时按 `2c+3`～`2c+5` 逐个验证完全平方；输入按大端拼接时用 `to_bytes(4, 'big')`；分组为 8 字节时扩展到 64 位输入与 `isqrt` 于 128 位整数（Python 原生支持）。
- **边界**：核心为 S 盒/哈希/加密时配方失效，需黑盒拟合或符号执行。

## 检测与防御

- **保护方（提高逆向成本）**：不要把校验写成无密钥的单变量多项式等式；引入密钥化变换（S 盒、带密钥的哈希/MAC）、服务端校验或随机挑战；OLLVM 之外叠加常量加密、MBA 表达式与查表，避免密文与输入存在可代数求逆的直接关系。
- **避免明文密文**：不要以十进制字符串/数组形式把等式右端直接放在 `.data` 中（`strings` 即可提取）；改为加密比较或运行时派生。
- **分析方（防御检测视角）**：对大数运算模板（逐位 `%10`/`/10`、双重循环乘加）优先归纳为表达式；可用符号执行/黑盒拟合验证化简结果；完整性校验可对比多组输入输出向量。
- **软件保护检测**：二进制中出现成组大十进制常量、`napi_define_properties` 暴露敏感校验入口，都是可被逆向利用的特征，应做符号剥离与入口收敛。
