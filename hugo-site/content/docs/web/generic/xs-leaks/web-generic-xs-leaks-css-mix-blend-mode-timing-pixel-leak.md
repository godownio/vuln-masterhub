---
id: web-generic-xs-leaks-css-mix-blend-mode-timing-pixel-leak
title: CSS mix-blend-mode 混合模式渲染耗时边信道：在跨域 iframe 上堆叠 1×1 混合图层逐像素扫描，按渲染耗时判定像素颜色并重建用户名/头像/点赞状态
type: scenario
domain: web
path: web/generic/xs-leaks
technique: css-mix-blend-mode-timing-pixel-leak
tags:
- web
- xs-leaks
- side-channel
- css
- css3
- mix-blend-mode
- timing-attack
- iframe
- cross-origin
- pixel-leak
- de-anonymization
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
affected_versions: Blink 引擎浏览器 v49–v62、Gecko 引擎浏览器 v59（原文标记：Blink 系自 v49 起完整支持混合模式、v63 修复；Gecko 系自 v59 起完整支持、v60 修复；WebKit 引擎因混合模式已向量化不受影响）
verification:
  verified_by: verifier-V1457
  verified_at: '2026-12-21T05:17:44+08:00'
  notes: '已对照原文全文与两张配图核对：mix-blend-mode 为 2016 年引入 CSS3 标准、共 16 种混合模式；Blink 引擎浏览器自 v49 起完整支持、v63 修复，Gecko 引擎浏览器自 v59 起完整支持、v60 修复，WebKit 引擎因混合模式已向量化不受影响（affected_versions 区间按原文两端点标注）；图 01 叠层结构（Preprocess 6 层自下而上 Difference/Lighten/Difference/Color-Dodge/Multiply/Saturation，Trigger delay >200 层）一致；演示截图 #Layers 2500、Calibrated threshold 69 ms、Like/Name/Image leak/Toggle hide 按钮一致；用户名约 20 秒、点赞状态约 500 毫秒、头像约 20 分钟耗时与原文一致；卡内已匿名化（无研究者人名、机构名、真实站点域名与浏览器产品名）。dedup top 为自身，最近候选 css-ligature-font-scrollbar-exfil 为 related（cos 0.887，需 CSS 注入的另一路线），无重复；dup-scan 无本篇 pair。未验证点：原文无代码 PoC，未复跑；原文未给 CVE 编号。'
url: /docs/web/generic/xs-leaks/web-generic-xs-leaks-css-mix-blend-mode-timing-pixel-leak/
draft: false
kb_aliases:
- CSS mix-blend-mode 边信道
- mix-blend-mode 像素窃取
- CSS blend mode side-channel
- 跨域 iframe 像素重建
- iframe 去匿名化
- CSS pixel stealing
- 混合模式渲染计时 oracle
- DIV 堆叠像素扫描
---

## 一句话结论

CSS3 `mix-blend-mode` 的混合模式渲染耗时随底层像素颜色不同而变化：攻击者页面把大量 1×1 像素的 DIV 图层按选定混合模式叠在跨域 iframe 之上（预处理层 + 200 层以上的触发延迟层放大耗时差），只需对整叠图层计时就能判定被覆盖的那个 iframe 像素的颜色；逐像素移动叠层「扫描」即可在无法读取 iframe DOM/像素的跨域限制下重建其画面，从而把访问者去匿名化（还原显示名、低分辨率头像、对某页面的点赞/未点赞状态）。

## 原理

- **根因在浏览器实现**：`mix-blend-mode` 是 2016 年加入 CSS3 标准的特性（共 16 种混合模式，如 multiply、color-dodge、difference、lighten、saturation 等），允许把 Web 组件叠放并控制混合效果。浏览器对混合模式的计算耗时并非对颜色恒定（不同像素值走到不同代价的合成路径），因此「渲染整叠混合图层的耗时」会随底层像素颜色而变。
- **把跨域 iframe 像素接进耗时表达式**：攻击者页面用 iframe 嵌入目标站点页面，在 iframe 上方绝对定位叠加大量 DIV 图层；每一层只是一张 1×1 像素图，只能覆盖 iframe 的一个像素——即每叠一次测得的是「该坐标处屏幕最终显示的像素」。
- **叠层结构（原文配图）**：最底为跨域 iframe 的目标像素；其上为「预处理」组（Preprocess，图中 6 层，混合模式自下而上依次为 Difference、Lighten、Difference、Color-Dodge、Multiply、Saturation），把目标像素颜色变换成让计时差异可区分的结果；再往上是「触发延迟」组（Trigger delay，图中标注 >200 层），把小到难测的单层耗时差放大为可测的总渲染时间。
- **为什么绕过同源/反点击劫持**：跨域下攻击者既读不到 iframe 的 DOM，也取不到其像素，浏览器和站点侧的反点击劫持措施正是为此设防；但本手法不读取数据，只观测「渲染这叠 DIV 要多久」，因此不触发任何跨域读限制。前提只是目标页面允许被 iframe 嵌入。
- **扫描**：把叠层逐坐标挪动（原文称「扫描」），就能确定 iframe 的全部内容。原文未给出混合模式的数学推导与具体计时 API，只给出上述图层结构与结论。

## 触发条件

- 攻击者能诱导受害者访问自己控制的页面（如「在线测试」或长文阅读），并让受害者在页面停留足够时间（分钟级）。
- 攻击者页面能以 iframe 嵌入目标站点页面；目标站点允许被嵌入（未用 X-Frame-Options / CSP frame-ancestors 禁止）。原文强调影响面不限于某一社交平台，而是所有允许经 iframe 将其内容嵌入其他网页的网站。
- 受害者在目标站点处于登录/有内容状态，且敏感信息被渲染成像素（显示名文本、头像图片、点赞按钮的视觉状态等）。
- 浏览器以非向量化的方式实现 mix-blend-mode 合成：原文标记 Blink 引擎浏览器自 v49 起完整支持、v63 修复；Gecko 引擎浏览器自 v59 起完整支持、v60 修复；WebKit 引擎的实现已向量化，不受该问题影响。
- 遮挡无济于事：iframe 可被移出屏幕或藏到其他元素（演示中藏在猫照片）之后，仍会被渲染与计时。

## 利用步骤

1. 选定可被 iframe 嵌入的目标页与要读的像素区域（显示名、头像、点赞状态等）。原文演示结果：还原用户名约需 20 秒；检查「对某页面是否点赞」约 500 毫秒；还原低分辨率头像约 20 分钟。
2. 构造攻击者页面：iframe 指向目标 URL，在其上按目标坐标叠放 1×1 像素 DIV 图层；自下而上依次为预处理层（图中混合模式为 Difference、Lighten、Difference、Color-Dodge、Multiply、Saturation）与超过 200 层的触发延迟层，用于放大计时差。
3. 标定阈值：把图层数设置到足够大（演示页截图显示 `#Layers: 2500`，并注明「图层数越高精度越好、速度越慢」的取舍），测量渲染叠层的耗时并标定出判定阈值（截图示例：Calibrated threshold: 69 ms）。
4. 逐像素扫描：对每个坐标叠好图层组并计时，按耗时是否越过阈值把该像素分类（黑/白或颜色类别），扫完整块矩形后拼出画面。
5. 读结果：文本像素拼出用户名；灰度像素拼出头像低清图；按钮区域像素差异给出点赞/未点赞状态。演示页提供了 Like leak / Name leak / Image leak / Toggle hide 等模式与图层数输入框。

## PoC

无代码 PoC（原文只给出两个在线演示页的链接与运行截图，未公开源码细节）。演示页可复现的配置（据截图）：`#Layers: 2500`、标定阈值 `69 ms`、模式按钮含 Like leak / Name leak / Image leak / Toggle hide，并提示「higher #Layers → better precision」。攻击页面核心结构可示意为：

```html
<iframe src="https://target.example/profile" style="position:absolute;..."></iframe>
<!-- 叠在被读像素上方的图层组：每层 1x1 像素，逐层设置 mix-blend-mode -->
<div class="layer" style="position:absolute;left:Xpx;top:Ypx;width:1px;height:1px;
     background:#fff;mix-blend-mode:saturation"></div>
<!-- 预处理：difference / lighten / difference / color-dodge / multiply / saturation
     触发延迟：>200 层同类 1x1 DIV 放大耗时差 -->
```

（上图为按原文配图整理的示意，非原文代码；原文没有给出每层颜色取值与计时函数。）

## 变体与关联

- 变体：被读的「像素秘密」可换成任意渲染成像素的敏感状态（文本、头像、按钮/图标是否高亮、邮件是否已读标记等）；凡允许被 iframe 嵌入的站点都适用，原文明确指出影响面不限于某一社交平台。
- 变体：隐蔽性——iframe 移出视口或压在图片等元素下方仍可计时，受害者界面可看起来完全正常。
- 关联：[[web-generic-xs-leaks-css-selector-has-timing-jquery-hash]]（同样用渲染/求值耗时做 oracle 的 CSS 选择器时序攻击，但需要选择器注入点）、[[web-generic-xs-leaks-window-length-frame-counting]]（iframe 帧计数 xs-leak，无需注入）、[[web-generic-xs-leaks-css-attribute-selector-exfil]] 与 [[web-generic-xs-leaks-css-ligature-font-scrollbar-exfil]]（CSS 注入外带文本，属另一路线）、[[web-generic-xs-leaks-timeless-timing-response-order]]（网络层计时侧信道）。
- 边界与修复：浏览器厂商通过在合成前对混合模式计算做向量化消除数据相关的耗时差（Blink 于 v63、Gecko 于 v60 修复；WebKit 引擎原本即向量化故不受影响）；某独立研究人员也在 2017 年 3 月独立发现并报告了该问题。禁用第三方 iframe 或目标站点拒绝被嵌框可切断入口；叠层数量与测量次数决定精度与耗时（原文演示以 2500 层、数十毫秒级阈值为例）。

## 检测与防御

- 检测：页面审计中检索大量 `mix-blend-mode` 元素（几百个 1×1 像素 DIV 覆盖在 iframe 上、绝对定位随像素坐标移动）的异常结构；浏览器遥测/扩展可标记「跨域 iframe 上叠加 >200 层混合模式图层 + 高频布局计时」的页面；前端监控中关注对同一区域反复重排+计时的脚本。
- 防御：升级浏览器到修复版本（Blink v63+ / Gecko v60+ 已向量化混合模式计算；受影响的旧版区间见 affected_versions）；站点侧用 `X-Frame-Options: DENY/SAMEORIGIN` 或 CSP `frame-ancestors` 拒绝被恶意页面嵌入（原文：影响仅限于允许 iframe 嵌入的站点）；不要把关键敏感信息仅以可渲染像素形式暴露给可被嵌入的页面（如避免在可 framable 的公开页展示「已登录者专属」的姓名/头像/点赞状态，或要求点击后才加载）；对必须嵌入的场景，可评估在嵌入层禁用 mix-blend-mode 的隔离方案。
