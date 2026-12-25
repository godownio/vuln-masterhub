---
id: web-generic-auth-slider-captcha-scrambled-bg-slice-rebuild-pixel-diff-gap
title: 滑块验证码乱序背景图还原与缺口定位：按 CSS background-position 切片拼回完整图，再逐像素比对求缺口横坐标
type: scenario
domain: web
path: web/generic/auth
technique: slider-captcha-scrambled-bg-slice-rebuild-pixel-diff-gap
tags:
- web
- auth
- captcha
- slider-captcha
- image-processing
- pixel-diff
- anti-automation
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1512
  verified_at: '2026-12-22T07:01:35+08:00'
  notes: 已对照原文核对：取图响应中的 fullbg/bg 乱序背景图、按 CSS background-position 切片坐标还原完整图、get_dist 逐像素比对返回缺口横坐标的代码与原文一致；get_merge_image 与 is_similar 细节原文未贴出，补充的 rebuild 代码为示意。
url: /docs/web/generic/auth/web-generic-auth-slider-captcha-scrambled-bg-slice-rebuild-pixel-diff-gap/
draft: false
kb_aliases:
- 滑块验证码缺口识别
- 乱序背景图还原
- background-position 拼图还原
- 背景图切片拼接
- 像素差定位缺口
- 缺口距离 d 计算
---

## 一句话结论

某类滑块验证码下发的背景图是“局部重合”产生的乱序图，页面在浏览器里按 CSS `background-position` 把整图切成 10px 宽的小段再拼接显示；攻击者记录每个小段对应的源图坐标（location_list）后，就能在本地把 bg/fullbg 两张乱序图按同样方式还原成肉眼所见的完整图，再逐像素比较两张图，第一处不同像素的横坐标就是缺口距离 d。

## 原理

- **下发的图为什么是乱码**：取图请求（原文为 `get.php?` 的响应里出现 `fullbg` 字段）返回的背景图是“局部重合”产生的乱序图——同一张图被切段、重叠、重排，直接看无法分辨缺口位置，用来阻止脚本直接下载图片找缺口。
- **页面如何显示**：查看验证码图片的审查元素可以发现，页面展示的图片是从原始乱码图中多次截取小段再合成出来的，合成方式写在元素的 CSS 上：`background-position: -157px,-58px` 表示该小段取源乱码图的 `(157,58)` 到 `(157+10,58+58)` 区域（宽 10、高 58）。乱序只是“显示时的排列”，切片坐标完整暴露在 DOM 样式里。
- **还原**：把页面上每个切片元素的 background-position 按显示顺序收集成 `location_list`，再用同一个 `location_list` 对下载到的原始乱序 bg 图和 fullbg 图逐段裁剪、按显示位置拼回，就得到两张“非乱码”的完整背景图（即用户在页面上看到的样子，原文称 `get_merge_image(jpgfile, location_list)`）。这一步不需要知道乱序算法，只需要 CSS 的切片位置。
- **为什么差分能定位缺口**：bg 是带缺口的背景图、fullbg 是完整背景图，同一挑战的两张图除缺口区域外像素一致；还原并对齐后逐列扫描，第一处像素不同的列就是缺口的左边缘。缺口在图中水平移动，所以只取横坐标，不用纵坐标，即缺口距离 d（原文：“缺口左上角横坐标的值即为 d”）。
- **原文实现**：`get_dist(image1, image2)` 用 `location_list.pkl` 还原两张图后，扫描 `i in range(260)`、`j in range(116)`，遇到第一处 `is_similar(...) == False` 的像素就 `return i`；原文称验证码图片总长大概 250 左右。
- **边界**：依赖两个前提——服务端同时下发 bg 与 fullbg（或有可对照的完整图），且页面仍用 CSS 切片渲染使 `location_list` 可从前端取得。若服务端直接返回拼好的最终位图、不下发 fullbg，或每次请求切片方案都变化且无法同步读取，则需改为动态读取切片列表或用模板匹配/边缘检测等 CV 方案。

## 触发条件

- 滑块验证码的背景图是乱序/重叠拼图，页面上由切片元素按 CSS `background-position` 拼出显示；
- 能从响应拿到 bg 与 fullbg 两张原始图（原文来自取图请求里的 `fullbg` 等字段），二者是同一底图、仅缺口处不同；
- 页面 CSS 的切片位置可读（打开页面/看元素的 background-position），且同期的不同挑战切片排列一致、可复用 `location_list`；
- 目标是求缺口横坐标 d，供轨迹重放/生成或提交滑块结果使用。

## 利用步骤

1. 抓取取图请求（如 `get.php?`）的响应，确认返回中有 `fullbg`（完整背景）和 bg（带缺口背景）两个图片字段/地址。
2. 查看验证码图片元素的切片：读取各切片元素的 `background-position`（如 `-157px,-58px` 表示取源图 `(157,58)` 起的 10×58 小段），按显示顺序记录成 `location_list` 并保存（原文 `location_list.pkl`）。
3. 下载 bg、fullbg 两张乱序图；用 `location_list` 逐段裁剪源图对应小段并按页面显示位置拼回，得到两张还原后的完整图（`get_merge_image`）。
4. 逐像素/逐列比较两张完整图；第一处不相似像素的横坐标 i 即缺口距离 d（`get_dist` 返回 i）。
5. 将 d 用于滑块提交（配合轨迹重放/轨迹生成），或作为落点搜索基准。

## PoC

原文给出的缺口距离计算函数（Python 2 写法；`get_merge_image`、`is_similar`、`location_list` 的构造细节原文未贴出，见原文项目源码）：

```python
# 计算缺口距离
def get_dist(image1, image2):
    # 合并图片使用
    location_list = cPickle.load(open('location_list.pkl'))

    jpgfile1 = cStringIO.StringIO(urllib2.urlopen(image1).read())
    new_image1 = get_merge_image(jpgfile1, location_list)
    new_image1.save('image1.jpg')

    jpgfile2 = cStringIO.StringIO(urllib2.urlopen(image2).read())
    new_image2 = get_merge_image(jpgfile2, location_list)
    new_image2.save('image2.jpg')

    i = 0
    for i in range(260):
        for j in range(116):
            if is_similar(new_image1, new_image2, i, j) == False:
                # 找到缺口  返回缺口的横坐标i
                # 因为图片是水平移动 所以不需要缺口的纵坐标
                return i
```

按原文原理整理的重建示意（切片尺寸 10×58 取自原文 background-position 示例；具体每片贴到哪个显示位置由页面切片元素的布局决定）：

```python
# location_list: 按页面切片元素的显示顺序记录的 (源x, 源y)，来自各元素的 background-position
def rebuild(scrambled_img, location_list, slice_w=10, slice_h=58):
    out = new_canvas(260, 116)
    for (sx, sy), (dx, dy) in zip(location_list, display_positions()):
        out.paste(scrambled_img.crop((sx, sy, sx + slice_w, sy + slice_h)), (dx, dy))
    return out

def gap_distance(bg_img, fullbg_img, location_list):
    a, b = rebuild(bg_img, location_list), rebuild(fullbg_img, location_list)
    for x in range(260):
        for y in range(116):
            if not is_similar(a, b, x, y):
                return x          # 缺口左上角横坐标 d
```

说明：`display_positions` 需按页面实际切片布局实现（若切片在页面上按固定顺序排列，可简化为依次水平/分行铺放）；`is_similar` 需容忍 JPEG 压缩噪声，原文细节在项目源码中。

## 变体与关联

- 变体（读取切片列表）：`location_list` 静态时缓存复用；若每次挑战切片排列变化，就在浏览器中动态读取当前元素的 background-position 再还原。
- 变体（缺口判定）：除逐像素 `is_similar` 外，可改为逐列统计差异像素数并按阈值判定（容忍压缩噪声），取第一个超过阈值的列；或用 numpy 向量化加速。
- 变体（缺 fullbg）：只有一张图时改用模板匹配/边缘检测/轮廓法求缺口块的 x。
- 关联 [[web-generic-auth-slider-captcha-recorded-human-track-replay-bypass]]：本卡求出的 d 是轨迹重放卡的查表键。
- 关联 [[web-generic-auth-slider-captcha-ecdh-aes-gcm-protocol-bypass]]：该卡用 NCC + alpha 遮罩在标准背景图/拼图块上检测缺口，本卡是针对乱序切片的“还原后再差分”。
- 关联 [[web-generic-auth-aj-captcha-blockpuzzle-secretkey-automation-bypass-sms-bomb]]：另一类滑块需要拼图缺口坐标；若背景图未乱序可直接用 CV，乱序时也可复用本卡思路。
- 边界：服务端若把图片在服务端拼成最终位图下发、不下发可差分对照图，或切片坐标不体现在前端，本手法失效，需要转向图像识别。

## 检测与防御

- **不要依赖前端 CSS 切片混淆**：乱序切片只是展示方式，切片坐标必然暴露给浏览器；应在服务端合成最终图片，或不下发可用来差分的完整背景图（fullbg 不提供给客户端）。
- **缺口信息最小化**：不要把 bg 与 fullbg 作为两张只差缺口像素的图同时下发；必要时对背景做与缺口无关的随机化，避免直接差分。
- **叠加行为/轨迹风控**：即使缺口可被算出，也要结合拖动轨迹校验（见关联卡）与设备指纹，防止纯图像解法直接通过。
- **检测信号**：同一 IP/UA 高频拉取取图接口、只请求背景图而不加载页面 JS/CSS 的自动化流量、大量请求复用同一份切片布局、从取图到提交耗时极短且落点高度精确。
