---
id: web-generic-auth-svg-captcha-path-length-recognition
title: svg-captcha 默认配置 SVG 验证码识别：字符 path 的 d 属性长度与字符一一对应，按长度查表、同长冲突用最小 x/y 区分，实现自动化识别绕过
type: scenario
domain: web
path: web/generic/auth
technique: svg-captcha-path-length-recognition
tags:
- web
- auth
- captcha
- svg
- automation
- recognition
- brute-force
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-14'
updated: '2026-12-14'
affected_versions: svg-captcha 1.x 默认配置（原文提及 3.0 计划修复该问题）
verification:
  verified_by: V1208
  verified_at: '2026-12-14T03:06:32+08:00'
  notes: 已对照原文全文与全部 10 张图片核对：svg-captcha 默认配置下同字符 path d 长度固定、位置颜色干扰线不影响长度、lengthMap 节选（998/2546/3878/2318/1274/1598/2382/2580）、N 与 X 同长 1598 的截图与 getMinXY 区分、issue 中 3.0 随机化修复计划均与原文及截图一致；affected_versions 1.x 有图 10 原文 Now for 1.x 支撑。dedup 因索引锁返回空候选，人工核对 auth 目录无其他 SVG 验证码卡，最近的光栅 OCR 卡手法不同，无重复。无 source 字段、无比赛名。
url: /docs/web/generic/auth/web-generic-auth-svg-captcha-path-length-recognition/
draft: false
kb_aliases:
- SVG 验证码识别
- svg-captcha 识别
- path d 长度查表
- SVG captcha 破解
- 验证码自动化识别
- 长度映射 lengthMap
- 同长字符最小坐标区分
---

## 一句话结论

使用 svg-captcha 默认配置生成 SVG 验证码时，每个字符由固定的矢量字形数据绘制，其 `<path d="...">` 字符串长度只取决于字符本身（以及字体/配置），与字符位置、颜色和干扰线无关；正则取出每个字符 path 的 `d` 长度查长度映射表即可识别，长度冲突（如 N 与 X 同为 1598、L 与 y 同为 1274）再用路径坐标的最小 x/y 区分，即可对默认配置实现接近 100% 的自动化识别，用于绕过验证码进行爬虫或登录爆破。

## 原理

- **SVG 是矢量图形**：字符轮廓由 `<path>` 的 `d` 属性描述（`M` 移动、`L` 直线、`Q`/`C` 贝塞尔曲线、`Z` 闭合等命令加坐标）。svg-captcha 对每个字符使用固定的字形数据，同一字符生成的 `d` 字符串完全相同，因此其长度固定。
- **位置、颜色、干扰线都不影响长度**：字符顺序变化只改变各 `<path>` 在文档中的先后与坐标偏移，`d` 长度不变；颜色只改 `fill` 属性；干扰线是单独的 `<path stroke=... fill="none">`，与字符 path（带 fill 颜色）可区分。
- **识别即查表**：对 0-9、a-Z 逐一用同一库生成样本，记录每个字符的 `d` 长度，建立“长度 → 字符”映射（原文 lengthMap，如 998→1、2546→2、3878→3、2318→4、2382/2580→0、1274→L/y、1598→N/X）。抓取目标验证码 SVG 后，正则提取字符 path 的 `d` 长度查表即得明文。
- **同长冲突的区分**：不同字符可能长度相同（如 N/X 均为 1598、L/y 均为 1274）。解析 `d` 中所有坐标对，取最小的 x 与 y（绘制起点/范围不同）即可区分，例如原文用 `getMinXY` 函数对同长字符再判定。
- **为什么能 100%**：默认配置下字形静态、无随机变形，长度与字符严格对应；一旦启用自定义字体或随机变形（svg-captcha 3.0 计划用形状随机化/虚拟网格破坏长度映射），长度表失效，需要重新采样或改用更稳的 path 结构指纹。
- **本质**：验证码把“识别”问题变成了“对公开生成器指纹查表”问题——字形数据是确定的，攻击者只需枚举生成器的输出即可建立完整字典，不需要图像识别模型。

## 触发条件

- 目标验证码由 svg-captcha 默认配置（默认字体、无随机变形）生成，或使用同样“静态字形 + path 描述”的实现。
- 攻击者能拿到验证码 SVG 源码（页面内联、接口返回或 `<svg>` 元素）。
- 字符 path 与干扰线 path 可区分（如按 `fill`/`stroke` 属性）。
- 验证码未与服务端强绑定（如一次性、限次、设备指纹），识别结果可直接用于自动提交。

## 利用步骤

1. 抓取一次验证码响应，确认是内联/接口返回的 SVG，提取所有 `<path.*?/>`。
2. 按 `fill` 非 `none` 筛出字符 path，读取 `d` 属性长度。
3. 用同一版本的 svg-captcha 与相同配置逐一生成 0-9、a-Z 样本，建立“长度 → 字符”映射表。
4. 目标验证码每个字符 path 的长度查表；对同长冲突（N/X、L/y 等）解析坐标取最小 x/y 或绘制命令序列再区分。
5. 得到明文后自动填写并提交，配合登录爆破/爬虫流程；若目标更换字体或升级到随机变形版本，重新采样建表或改用 path 结构哈希。

## PoC

提取字符 path 并取 d 长度（原文思路）：

```python
import re

path_list = re.findall(r'<path.*?/>', svg_data)
for p in path_list:
    m = re.search(r'd="([^"]+)"', p)
    if m:
        print(len(m.group('d')), p[:60])
```

长度映射（原文 lengthMap 节选）：

```text
998: ['1'], 2546: ['2'], 3878: ['3'], 2318: ['4', 'W'],
1274: ['L', 'y'], 1598: ['N', 'X'], 2382: ['0'], 2580: ['0'],
...（其余长度由同一库枚举 0-9、a-Z 得到）
```

同长冲突用最小坐标区分（原文函数）：

```python
def getMinXY(data):
    xs, ys = [], []
    i = 0
    for f in re.findall(r'\d+\.\d+', data):
        if i % 2:
            ys.append(float(f))
        else:
            xs.append(float(f))
        i += 1
    xs.sort(); ys.sort()
    return [xs[0], ys[0]]
```

说明：原文用 svg-captcha 默认配置验证了同字符 d 长度固定、位置/颜色/干扰线不影响长度，并给出 N/X 同长 1598 的冲突示例与最小坐标区分方法；长度表全量来自同库枚举与参考项目。

## 变体与关联

- **光栅验证码识别**（ddddocr 等 OCR 模型）见 [[web-generic-auth-captcha-ocr-username-enum-bruteforce]]；本卡针对 SVG 矢量验证码的确定性指纹，不需要 OCR 模型。
- **其它验证码绕过**：客户端校验、验证码复用、参数可控万能码、短信验证码类型参数删除等见同目录 captcha 系列卡；本卡是“服务端生成但字形可指纹”的一类。
- **变体**：除长度外还可用 `d` 字符串哈希、命令序列、字符 path 的包围盒（min/max x/y）等更稳的指纹；若 svg-captcha 设置自定义字体或升级 3.0 的随机变形，需重新采样字典或改回图像识别。
- **边界**：验证码加了随机旋转/扭曲/多字体/虚拟网格（3.0 方向）、服务端强绑定一次性或行为校验时，单纯长度查表失效。

## 检测与防御

- **防御**：使用 svg-captcha 3.0 及以上的随机变形/多字体/虚拟网格，避免固定字形直接输出；或改用服务端强绑定、限次、滑块/行为验证码；验证码一次一用并在服务端校验。
- **检测**：短时间高频获取验证码 SVG、验证码提交成功率异常高、同一来源快速重试；监控对验证码接口的批量请求与自动化特征（固定 UA、无页面上下文）。
- **修复参考**：svg-captcha 维护者在 issue 中说明 3.0 将对形状做随机化与虚拟网格处理，使“长度 → 字符”映射失效；1.x 建议使用多字体增加识别成本。
