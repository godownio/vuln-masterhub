---
id: binary-pwn-browser-swiftshader-texture-upscale-float-accumulation-oob-read
title: SwiftShader 纹理放大复制循环用浮点迭代累加（x += w）传播舍入误差：源/目标宽度 5828→8132 时末尾列采样坐标反而偏大约 0.64，int 截断成越界索引，越界读源纹理分配之后整行像素并经 WebGL 泄漏给 JS
type: scenario
domain: binary
path: binary/pwn/browser
technique: swiftshader-texture-upscale-float-accumulation-drift-oob-read
tags:
- swiftshader
- webgl
- texture-upscale
- float-precision
- accumulation-drift
- oob-read
- info-leak
- browser
- pwn
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1445
  verified_at: '2026-12-21T00:25:37+08:00'
  notes: 已对照原文与 5828->8132 对比表逐项核对（2046/2856/2857/2859/8129-8131 数值一致），代码片段与原文一致；边界如实标注：原文展示越界读一整行像素并称可经 WebGL 泄漏，GPU 进程控制的完整组合留在后续篇，卡片已写明；无作者/厂商名；无 affected_versions；无 CVE
url: /docs/binary/pwn/browser/binary-pwn-browser-swiftshader-texture-upscale-float-accumulation-oob-read/
draft: false
kb_aliases:
- SwiftShader 纹理放大越界读
- 纹理放大 浮点迭代累加 精度漂移
- x += w 累加误差 越界采样
- WebGL 纹理越界读取 信息泄漏
- 软件光栅化 采样坐标 精度误差
- float accumulation drift texture sampling
---

## 一句话结论

SwiftShader（Chrome 各平台在无可用 GPU/驱动时承载 WebGL 等渲染 API 的 CPU 软件渲染回退）在纹理放大的像素复制循环里用浮点迭代累加 `x += w` 逐列推进源纹理采样坐标，而不是按 `xStart + i*w` 一次乘出；迭代舍入误差随循环逐次累积传播，在源/目标宽度 5828→8132 这组宽高比下，末尾列的坐标反而比精确计算大约 0.64 像素，转成整数后越出源纹理边界，越界读取源纹理分配之后的一整行像素，并可经 WebGL 把数据带回 JavaScript，构成信息泄漏原语。

## 原理

- **精度误差型漏洞**：IEEE 754 单精度浮点只有约 24 位有效尾数（`float a = 100000000; float b = 1; a + b == 100000000`）。与整数溢出（结果太大无法表示）相反，这类问题是"运算结果的一部分太小而无法表示"，使程序对数值的假设失效。
- **目标代码**：SwiftShader 是 OpenGL ES 与 Direct3D 9 的 CPU 高性能实现，Chrome 把它作为备选渲染库用于突破硬件/驱动限制，在更多设备上运行 WebGL 等高级 JS 渲染 API。纹理放大（upscale）把小源纹理（sRect）绘制到更大的目标区域（dRect）时，由 `copyInternal(source, i, j, x, y, filter)` 逐像素复制，源坐标是浮点：

  ```c
  float w = sRect.width() / dRect.width();
  float h = sRect.height() / dRect.height();
  const float xStart = sRect.x0 + 0.5f * w;
  float y = sRect.y0 + 0.5f * h;
  float x = xStart;
  for (int j = dRect.y0; j < dRect.y1; j++) {
    x = xStart;
    for (int i = dRect.x0; i < dRect.x1; i++) {
      dest->copyInternal(source, i, j, x, y, options.filter);
      x += w;   // 迭代累加：每列都舍入一次，误差逐列传播
    }
    y += h;
  }
  ```

- **为什么危险**：进入该函数前所有边界检查已完成，代码假定 `(i,j)` 在 dRect 内、`(x,y)` 在 sRect 内即安全。开发者本意等价于 `x = xStart + i*w; y = yStart + j*h;`——一次性乘法的误差不传播、大小与操作数成正比；而迭代加法每一步都做一次舍入，误差像滚雪球一样越滚越大，在末尾索引处最大（原文还用"左迭代 / 右乘法"对比表展示了误差从 0 到同值、到更小、到持续偏大的变化过程）。
- **病态比值的搜索**：Chrome 不允许纹理宽高大于 8192，SwiftShader 还要求偶数；原文对源宽/目标宽的所有比值暴力枚举、逐索引对比"迭代加法"与"乘法"两种实现，得到 5828→8132。对比表节选（左=迭代累加，右=乘法）：

  ```
  2046: 1467.391724 1467.391724   此前完全一致
  2856: 2047.898315 2047.898438   首个有效位误差出现，迭代值更小
  2857: 2048.614990 2048.614990   再次一致
  2859: 2050.048584 2050.048340   此后迭代误差总让结果偏大
  8129: 5827.567871 5826.924805
  8130: 5828.284668 5827.641602
  8131: 5829.001465 5828.358398   末索引差值已约 0.64，int 截断得到 oob 索引
  ```

- **越界读**：乘法实现的结果不会越过源纹理边界；迭代实现则可能返回源纹理边界之外的索引。采样坐标转 int 得到的越界索引使读取落在源纹理分配之后——原文读取了整整一行像素，并指出这很容易通过 WebGL 泄漏给 JavaScript 代码。原文预告该原语将与 SwiftShader 的另一安全漏洞组合，从 JavaScript 控制 GPU 进程。

## 触发条件

- 目标 Chrome 在无可用 GPU/驱动（或渲染回退被强制）时使用 SwiftShader 渲染 WebGL。
- 攻击者可控 WebGL 纹理/绘制区域的尺寸，并构造出让迭代累加误差持续朝"偏大"方向积累的源/目标尺寸比（如宽 5828→8132，高同理）；纹理尺寸需为偶数且 ≤ 8192（Chrome 限制）。
- 放大绘制走入 SwiftShader 的 `copyInternal` 浮点采样路径（`options.filter` 滤波放大）。
- 越界采样得到的纹理数据能经 WebGL 回读路径（画回 canvas/读回纹理）返回给 JavaScript。

## 利用步骤

1. 在 Chrome 中用 WebGL 创建源纹理（偶数尺寸，如宽 5828、高按同样方法配比值），并让待泄漏的数据对象位于源纹理分配之后的相邻内存（原文未展开堆布局细节）。
2. 以更大的目标区域（宽度 8132）做放大绘制，触发 SwiftShader 的纹理放大复制循环。
3. 末尾列 `x += w` 的累积误差使 x 比其一次性乘法结果大（约 0.64 像素），转 int 后 5829 ≥ 源宽度 5828 → 越界采样。
4. 越界读到的整行像素（源纹理分配之后的相邻内存）经 WebGL 回填到 JS 可读对象并被读出，得到时/址信息泄漏原语。
5. 原文后续篇把该原语与 SwiftShader 另一漏洞组合，实现从 JavaScript 控制 GPU 进程（本篇未展开）。

## PoC

无完整 PoC。原文未给出 WebGL 触发代码，只给出算法对比数据：源/目标宽 5828/8132 时，末尾索引 8131 处迭代累加得 5829.001465、一次性乘法得 5828.358398，前者 int 截断后越过源纹理宽度（5828）。核心对比示意（非可运行 PoC）：

```c
// w = (float)5828 / 8132
float x = 0.5f * w;                      // 迭代累加实现
for (int i = 0; i < 8132; i++) { /* 以 x 采样 */ x += w; }
float exact = 0.5f * w + 8131.0f * w;    // 乘法实现：不越界
```

## 变体与关联

- 变体：同一循环里 `y += h` 的行方向累加同样会累积误差；任何"按步进浮点加法推进采样坐标"的软件光栅化/缩放循环（图像 resize、字体/矢量光栅化、小地图缩放等）都是同类入口。
- 姊妹场景（同一篇文章）：Skia 路径绘制中对象级裁剪检查与光栅化取整精度不一致 + SkFixedMul 定点数负乘法误差导致的越界写，见 [[binary-pwn-browser-skia-path-clip-rounding-sfixedmul-precision-oob-write]]。
- 修复方向：把迭代累加改为 `xStart + i*w`（或 double 累加），或对转换后的整数采样坐标做显式 clamp；对浮点步进实现做误差上界分析并留足安全余量。
- 边界：放大循环若用乘法实现或对采样索引做边界钳制，则不成立；走硬件 GPU 渲染路径不经过 SwiftShader；纹理尺寸 ≤ 8192 且要求偶数的限制让可搜索空间很小，原文靠暴力枚举才找到 5828/8132。

## 检测与防御

- 修复：用乘法形式 `xStart + i*w` 或更高精度（double）计算采样坐标，并在转整数前对源坐标做 clamp 到 `[sRect.x0, sRect.x1)`。
- 源码审计检测：在软件光栅化/缩放代码中搜索 `x += w` / `y += h` 式浮点步进、`(int)` 截断采样坐标且无逐像素边界检查的循环；对比迭代实现与高精度实现的最大偏差是否超过 1 像素。
- 运行时检测：对比 SwiftShader 软渲染与硬件渲染的 WebGL 输出是否出现异常像素；关注使用极端宽高比 upscale 的 WebGL 页面，以及软渲染进程读回纹理的异常模式（仅作辅助，不能替代修复）。
