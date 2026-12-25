---
id: binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write
title: Skia 路径绘制按对象裁剪通过即关闭逐像素裁剪：裁剪检查 round_down_to_int 与光栅化 SkScalarRoundToFDot6 对 -0.499 结论相反（0 vs -0.5），再叠加 SkFixedMul 负数乘积右移失真把线起点 x 压到 -0.5 以下，整数化后在 x=-1 绘制，SVG 图像即可触发越界写
type: scenario
domain: binary
path: binary/pwn/browser
technique: skia-path-clip-precision-rounding-sfixedmul-oob-write
tags:
- skia
- svg
- path-clipping
- fixed-point
- float-precision
- rounding
- oob-write
- browser
- pwn
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:25:41+08:00'
  notes: 已对照原文与 img01-04 核对（a=-1/2^16、b=1/2^16、积 -1/2^32、右移后 0xFFFFFFFF 即 -1/2^16）；round_down_to_int(-0.499)=0 与 SkScalarRoundToFDot6=-32 及 Firefox 中 SVG 成功触发与原文一致；后续利用原篇未展开，卡片已写明；无作者/厂商名；无 affected_versions；无 CVE
url: /docs/binary/pwn/browser/binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write/
draft: false
kb_aliases:
- Skia 路径裁剪精度误差越界写
- 逐对象裁剪与逐像素裁剪不一致
- round_down_to_int 与 SkScalarRoundToFDot6 舍入差
- SkFixedMul 负数乘法右移误差
- SK_RASTERIZE_EVEN_ROUNDING 取整不一致
- SVG 路径坐标准确性越界写
- Skia OOB write path clipping precision
---

## 一句话结论

Skia 绘制路径时先按整个对象做一次裁剪检查，若判定"整个对象都在绘图区域内"就禁用逐像素裁剪直接光栅化；裁剪检查用的 `round_down_to_int` 与 `SkEdge::setLine` 实际把坐标转整数的 `SkScalarRoundToFDot6` 对同一负数舍入结论相反（-0.499 前者得 0、后者得 -32 即 -0.5），再叠加 `SkFixedMul` 对负定点数乘积做算术右移的失真（-1/2^16 × 1/2^16 应约为 0，却得 -1/2^16），可把线起点 x 压到 -0.5 以下，最终在 x=-1 处落笔、写进图像缓冲区之外，形成越界写；只需绘制一幅坐标取上述病态值的 SVG 图像即在 Firefox 中触达。

## 原理

- **按对象裁剪 + 快路径**：Skia 为省 CPU 不对每个像素做裁剪检查，而是先对整条路径/线（对象）做一次裁剪，三种结果：
  - 完全在绘图区域外 → 不绘制，直接返回；
  - 部分在内 → 绘制并逐像素裁剪（通常依赖 `SkRectClipBlitter`）；
  - 整个对象在内 → 直接画进缓冲区，**禁用逐像素裁剪**。
  第三种情况是入口：对象级裁剪检查与像素绘制/取整之间若有精度不一致，且该不一致让像素坐标落到绘图区域外，就会越界写。
- **哪些绘制会关掉逐像素裁剪**（原文举了两处）：
  - `hair_path`（只画路径不填充）：clip 初值为 null（即关闭裁剪），仅当路径边界（按绘制选项向上取整并扩展 1~2 像素）不落在绘图区域内时才设置 clip。只扩展 1 像素不是安全余量——开抗锯齿时绘制会落到邻近像素上。
  - `SkScan::FillPath`（关闭抗锯齿的路径填充）：路径边界先经 `kConservativeRoundBias` 扩展再四舍五入得到"保守"边界，然后创建 `SkScanClipper`；边界已完全落在绘图区域内且非预裁剪（irPreClipped 仅路径坐标极大时出现）时直接用普通 blitter，不走 `SkRectClipBlitter`。
- **Skia 的数字格式**：SkScalar = 32 位 float；SkFDot6 = 26.6 定点（0x00000001 = 1/64）；SkFixed = 16.16 定点（0x00000001 = 1/2^16）。
- **精度误差一：裁剪取整与绘制取整不一致（整数↔浮点）**
  - 对象级裁剪检查对边界框左侧/顶部等较低坐标用：
    ```c
    static inline int round_down_to_int(SkScalar x) {
       double xx = x;
       xx -= 0.5;
       return (int)ceil(xx);
    }
    ```
    对大于 -0.5 的数返回 ≥ 0，因此能通过裁剪检查。
  - 而 `SkEdge::setLine` 在定义了 `SK_RASTERIZE_EVEN_ROUNDING`（Firefox 即此配置）时用"加魔数、取低 32 位"的 `SkScalarRoundToFDot6` 取整：
    ```c
    inline SkFDot6 SkScalarRoundToFDot6(SkScalar x, int shift = 0) {
       union { double fDouble; int32_t fBits[2]; } tmp;
       int fractionalBits = 6 + shift;
       double magic = (1LL << (52 - fractionalBits)) * 1.5;
       tmp.fDouble = SkScalarToDouble(x) + magic;
       return tmp.fBits[0];          // 小端
    }
    ```
  - 对 x = -0.499：`round_down_to_int` 返回 0（裁剪假设成立），`SkScalarRoundToFDot6` 返回 -32（FDot6 即 -0.5）——同一坐标两个函数结论相反，裁剪放行而实际取整后的坐标比原值更小（更靠外）。
- **精度误差二：SkFixedMul 负数乘法右移失真**
  - `SkEdge::setLine` 调用 `SkFixedMul`：
    ```c
    static inline SkFixed SkFixedMul(SkFixed a, SkFixed b) {
       return (SkFixed)((int64_t)a * b >> 16);
    }
    ```
  - 取 a = -1/2^16（SkFixed 原值 -1 = 0xFFFFFFFF）、b = 1/2^16（原值 1）：精确乘积是 -1/2^32（原约 -2.3e-10），应截断为 0；但 `(int64_t)(-1) >> 16` 是算术右移得 -1 = 0xFFFFFFFF，即 SkFixed 的 -1/2^16（约 -1.5e-5）。结果严重偏负（量级差 2^16 倍）。
  - 该乘积用来调整线段初始点的 x 坐标，因此可额外贡献最多约 1/64 像素的误差，把线起点进一步推过绘图区域边界。
- **合成效果**：两个误差叠加使线起点 x < -0.5 → `SkScalarRoundToFDot6` 取整为 -1 → Skia 在 x=-1 处落笔，该列位于图像缓冲区之外，而对象级裁剪此前已判定路径在区域内、未启用逐像素裁剪 → 越界写。原文在 Firefox 中成功利用该漏洞，只需绘制一幅坐标为上述病态值的 SVG 图像即可。

## 触发条件

- 目标使用 Skia 作为 2D 图形库（Chrome、Firefox、Android 等浏览器/平台；原文的越界写实证在 Firefox，因其定义 `SK_RASTERIZE_EVEN_ROUNDING`）。
- 触发入口是攻击者可直接控制几何坐标的绘制：canvas 2D 或 SVG 图像/路径最直接。
- 路径被判定"完全位于绘图区域内"而走不逐像素裁剪的快路径（如 hairline 或 FillPath 的保守边界检查）。
- 坐标同时命中两处精度缺陷：坐标在 -0.5 附近（-0.499 型）且经 `SkFixedMul` 做负定点数乘法调整（a=-1/2^16、b=1/2^16 型）。

## 利用步骤

1. 在 SVG/canvas 中构造一条线或路径，使对象级裁剪的边界坐标落在 -0.499 量级：`round_down_to_int` 得 ≥ 0，判定整个对象在绘图区域内。
2. 让 `SkEdge::setLine` 中的 `SkFixedMul` 做负定点数乘法（a=-1/2^16、b=1/2^16），失误差把初始点 x 向负方向多推最多 1/64 像素。
3. 两项叠加使线起点 x < -0.5，`SkScalarRoundToFDot6` 将其取整为 -32（FDot6，即 -0.5），最终在整数坐标 x=-1 处绘制。
4. 因对象级裁剪已判定整个对象在绘图区域内，未启用 `SkRectClipBlitter` 逐像素裁剪，x=-1 的像素被写进图像缓冲区之外的堆内存 → 越界写。
5. 原文在 Firefox 中给出一幅坐标取上述值的 SVG 图像即可复现；上篇止于越界写，未给出后续利用。

## PoC

无完整 PoC（原文未给出 SVG 文本或利用代码）。原文给出的关键数值关系：`round_down_to_int(-0.499) == 0`，而 `SkScalarRoundToFDot6(-0.499) == -32`（FDot6，即 -0.5）；`SkFixedMul(-1, 1)`（SkFixed 原值）经 `(int64_t)(-1) >> 16` 得 -1（0xFFFFFFFF，即 SkFixed 的 -1/2^16），而精确乘积为 -1/2^32。复现要点是让 SVG 线段端点坐标落在 -0.5 附近并经上述定点乘法调整。

## 变体与关联

- 同篇姊妹场景：[[binary-pwn-browser-swiftshader-texture-upscale-float-accumulation-oob-read]]（SwiftShader 纹理放大浮点迭代累加误差 → 越界读）。
- 变体：任何"裁剪检查用一个取整函数、实际绘制/取样用另一个取整语义"的组合都是同类入口；`SkScalarRoundToFDot6` 的魔数取整被用于多处 SkEdge 初始化，偏差方向取决于输入符号。
- 变体：SkFixedMul 的算术右移问题对所有"负 × 正"定点乘法成立，凡用其结果做坐标/步长调整之处都可能受影响。
- 关联检索：Skia 裁剪/光栅化不变量相关实现可按 `SkScanClipper`、`SkRectClipBlitter`、`SkScan::FillPath`、`SK_RASTERIZE_EVEN_ROUNDING` 等符号追踪。
- 修复：让对象级裁剪与光栅化取整使用一致语义，裁剪余量要覆盖抗锯齿取样误差（1 像素不够）；修正 SkFixedMul 负数的算术右移（改用带舍入偏置或除法的语义）；对最终整数坐标加范围断言。

## 检测与防御

- 检测（源码/测试）：对路径坐标为 -0.5 附近、超大定点数乘法的 SVG/canvas 输入做 fuzz；调试构建开启 Skia 像素写入的边界断言；崩溃报告中出现 SkScan/SkEdge 相关越界写可提示此类问题。
- 防御：修复取整不一致与 SkFixedMul 负数乘积；对裁剪边界使用保守外扩（覆盖抗锯齿与取整误差）；对"对象完全在区域内"的判定留出安全余量或强制逐像素裁剪（有性能代价）。
- 边界：若路径被判定"部分在内"而走 `SkRectClipBlitter` 逐像素裁剪，越界写会被裁掉；若平台未启用 `SK_RASTERIZE_EVEN_ROUNDING` 或已修复取整不一致，该组合不再成立。
