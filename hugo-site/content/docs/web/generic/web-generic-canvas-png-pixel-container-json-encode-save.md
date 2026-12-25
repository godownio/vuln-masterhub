---
id: web-generic-canvas-png-pixel-container-json-encode-save
title: 浏览器无存储保存 JSON：UTF-8 字节整字节写入 canvas ImageData 的 RGB、alpha 置 255 防 RGB 受损，首像素红通道存方阵边长，256×256 画布 toDataURL 经 <a download> 存 PNG（移动 Safari 忽略 download 时改展示图片）
type: scenario
domain: web
path: web/generic
technique: canvas-png-pixel-whole-byte-container-json-encode-save
tags:
- web
- canvas
- png
- steganography
- data-hiding
- covert-channel
- javascript
- imagedata
- todataurl
- client-side
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1416
  verified_at: '2026-12-20T09:01:27+08:00'
  notes: '已对照原文及3张图核对：TextEncoder/JSON.stringify、dataSize=ceil(sqrt(len/3))、3→4元组 alpha=255（原文链提到 alpha=0 会使 canvas 损坏 RGB）、256×256 画布 #AA0000 底、首像素 rgb(dataSize,0,0) 尺寸头、putImageData(imageData,0,1)、toDataURL+隐藏<a download> 点击保存及移动 Safari 忽略 download 的动机均与原文一致；PoC 为原文代码拼合。与既有提取侧卡 pentest-initial-access-png-pixel-data-container-canvas-extract 为写入/读取互补两侧，非重复。'
url: /docs/web/generic/web-generic-canvas-png-pixel-container-json-encode-save/
draft: false
kb_aliases:
- PNG 像素存 JSON（写入侧）
- canvas 数据容器写入
- 被劫持的 PNG 写入
- ImageData RGBA 4元组打包
- 首像素红通道尺寸头
- toDataURL 保存数据
- 无 cookie/localStorage 保存
---

## 一句话结论

在不能依赖 cookie/localStorage/服务端存储的 Web 应用里，可以把 JSON 序列化后的 UTF-8 字节整字节写进 PNG 像素：每像素 R/G/B 各存 1 字节、alpha 恒置 255（canvas 在 alpha=0 时会损坏 RGB）；方阵边长 `dataSize = ceil(sqrt(bytes/3))` 写入 (0,0) 像素的红通道，数据方阵用 `putImageData(imageData, 0, 1)` 画进 256×256 离屏画布，`canvas.toDataURL()` 得到 PNG data URL 后用 `<a download>` 触发下载（移动版 Safari 忽略 download 属性时退化为在新窗口展示图片）。

## 原理

- **需求背景**：原文应用既要有保存/加载功能，又不能依赖 cookie、localStorage 或服务器端存储（无账户、无登录）。常规做法是 `JSON.stringify` → data URL + `<a download>` 点击下载，桌面浏览器可用，但移动版 Safari 忽略 link 的 `download` 属性，序列化后的 JSON 会直接显示在浏览器窗口里；改用“把数据存进图片”来保存/展示（二维码因解码需要臃肿库被放弃）。
- **像素即字节容器**：图像是 2D 像素阵列，每像素是 RGB 三元组（每个分量 0–255）。把 ASCII 码直接当颜色强度：`['F','T','W']` = 70/84/87 叠成一个像素；整句 "The quick brown fox jumps over the lazy dog"（43 字符）按 3 字节一组铺开即 15 个像素，最后不足 3 字节的三元组用 0 填充（原文图 1、图 2）。
- **方阵与尺寸头**：单行像素图难以点击，故必须用足够大的方形图；预设最大尺寸 256×256，第一行像素用来存“数据方阵边长”，最后一列被“没收”，最大方阵 255×255。边长用第 1 个像素的红色分量表达：`ctx.fillStyle='rgb('+dataSize+',0,0)'; ctx.fillRect(0,0,1,1)`；有效载荷字节数则靠尾部 0 填充在解码时裁剪（原文提到也可用第一行剩余部分存长度，但作者未采用）。
- **容量**：255×255 = 65025 像素 × 3 字节 ≈ 195075 字节（约 190 KB），远大于原文约几十 KB 的 JSON 需求。
- **类型与 alpha 坑**：`ImageData` 需要 `Uint8ClampedArray`，而 `TextEncoder.encode()` 产出 `Uint8Array`；PNG 为无损格式、canvas 按 RGBA 存储，所以要把 3 字节/像素扩成 4 字节/像素并把第 4 字节（alpha）填 255。原文踩坑：alpha 置 0 时 canvas 会损坏 RGB（预乘 alpha 导致颜色信息丢失），必须设为完全不透明 255；副作用是解码时可以轻松跳过所有零填充（alpha 恒 255 便于识别）。
- **绘制**：离屏 canvas 256×256，先用纯色（`#AA0000`，颜色无关紧要）铺底，写入首像素尺寸头，再 `putImageData(imageData, 0, 1)` 从第 2 行开始放数据方阵。
- **导出**：`canvas.toDataURL()` 生成 PNG 的 data URL，动态插入隐藏的 `<a download="image.png">` 并 `.click()`，浏览器即把图片存到设备（移动 Safari 则由系统展示图片，用户可长按保存）。
- **安全视角**：这是把图片当数据容器的整字节隐写/隐蔽信道写入原语——数据不以业务文件形式出现，只存在于图像像素中；配合浏览器 canvas 可在页面内无文件地暂存/取回 JSON/文本载荷（读取/提取侧为配套下篇）。

## 触发条件

- Web 应用需要在不使用 cookie / localStorage / 服务端存储的前提下保存约几十 KB 的 JSON 等文本数据。
- 运行环境支持 canvas 2D、`ImageData`、`TextEncoder`、`canvas.toDataURL()`；输出必须是无损 PNG（JPEG 等有损压缩会改变像素值，破坏数据）。
- 桌面浏览器可用 `<a download>` 下载；移动版 Safari 忽略 `download` 属性，只能展示图片由用户自行保存（原文以此为动机）。
- dataURL 长度与方阵大小匹配：方阵边长 ≤ 255（单通道存边长），单图上限约 190 KB。

## 利用步骤

1. 序列化并编码：`JSON.stringify(obj)` → `new TextEncoder('utf-8').encode(str)` 得 `Uint8Array`；`dataSize = Math.ceil(Math.sqrt(uint8array.length / 3))`。
2. 3→4 元组填充：新建 `Uint8ClampedArray(dataSize*dataSize*4)`，按步长 3 拷贝 R/G/B，并在每像素第 4 字节写 255（alpha 完全不透明）。
3. `new ImageData(paddedData, dataSize, dataSize)` 构造 ImageData。
4. 建 256×256 离屏 canvas：`fillStyle='#AA0000'; fillRect(0,0,256,256)` → `fillStyle='rgb('+dataSize+',0,0)'; fillRect(0,0,1,1)` 写尺寸头 → `ctx.putImageData(imageData, 0, 1)` 放数据方阵。
5. 保存：`canvas.toDataURL()` 塞进 `<a download="image.png" style="display:none">`，append 到 body，触发 `click()` 后移除。
6. 读取端（配套下篇）：`new Image` + canvas `drawImage`/`getImageData` 取回像素，跳过 alpha 合成 `Uint8Array`，去尾部 0 填充，`TextDecoder('utf-8')` 解码回 JSON。

## PoC

```javascript
// 1) 对象 -> UTF-8 字节 -> 方阵边长
var strData = JSON.stringify(myObjData);
var uint8array = (new TextEncoder('utf-8')).encode(strData);
var dataSize = Math.ceil(Math.sqrt(uint8array.length / 3));

// 2) RGB 3 元组 -> RGBA 4 元组，alpha 固定 255（alpha=0 会使 canvas 损坏 RGB）
var paddedData = new Uint8ClampedArray(dataSize * dataSize * 4);
var idx = 0;
for (var i = 0; i < uint8array.length; i += 3) {
  var subArray = uint8array.subarray(i, i + 3);
  paddedData.set(subArray, idx);
  paddedData.set([255], idx + 3);
  idx += 4;
}

// 3) 构造 ImageData
var imageData = new ImageData(paddedData, dataSize, dataSize);

// 4) 256x256 离屏画布：纯色底 + 首像素红通道尺寸头 + 数据方阵
var imgSize = 256;
var canvas = document.createElement('canvas');
canvas.width = canvas.height = imgSize;
var ctx = canvas.getContext('2d');
ctx.fillStyle = '#AA0000';
ctx.fillRect(0, 0, imgSize, imgSize);

ctx.fillStyle = 'rgb(' + dataSize + ',0,0)';
ctx.fillRect(0, 0, 1, 1);

ctx.putImageData(imageData, 0, 1);

// 5) 经 data URL + download 属性保存为 PNG（移动 Safari 忽略 download，会展示图片）
$('body').append('<a id="hiddenLink" href="' + canvas.toDataURL() +
  '" style="display:none;" download="image.png">Download</a>');
var link = $('#hiddenLink')[0];
link.click();
link.remove();
```

## 变体与关联

- 配套读取侧（下篇）：[[pentest-initial-access-png-pixel-data-container-canvas-extract]]（首像素红通道取 dataSize → `getImageData` 跳过 alpha → 去尾部零 → `TextDecoder` 还原 JSON）。
- 同源容器不同用途：[[web-generic-xss-csp-bypass-png-canvas-hidden-js]]（PNG 像素藏 JS，canvas `getImageData` 还原 `eval`，借图片域绕过 CSP）、[[web-generic-xss-malvertising-image-stego-canvas-getimagedata-eval-font-gate]]（逐像素取蓝通道还原 75 字符再 eval）。
- PNG 隐写投递：[[pentest-initial-access-png-lsb-steganography-fileless-shellcode-loader]]（LSB 位级 + shellcode 内存执行）。
- 变体：写入前先压缩/加密字节流；第一行剩余像素可存更大长度头或魔数指纹；扩到多张图或更大尺寸以突破 255 边长/190 KB 上限；用 `OffscreenCanvas`/Worker 生成；alpha 不用 255 时可直接用 RGBA 4 字节/像素提升容量。

## 检测与防御

- 检测：页面 JS 出现 `TextEncoder` → `new ImageData(` → `putImageData(` → `toDataURL()` → 隐藏 `<a download>` 点击的组合；导出的 PNG 尺寸特殊（256×256）且呈彩色噪声状、高熵；`getImageData(0,0,1,1)`/首像素红通道读长度头的解码侧特征。
- 防御：对上传/外发/落地的图片做统一重编码（破坏像素值）；跨域图片默认污染画布可阻止第三方读取像素；DLP/网关做隐写分析；在安全评估中把“图片即数据”的通道视为不可信输入，不要把 canvas 图像当可信数据源。
- 说明：原文为开发者博客（写入侧），用途是绕开移动 Safari 对 `download` 属性的忽略；代码非最优但完整可用，示例数据为测试 JSON。
