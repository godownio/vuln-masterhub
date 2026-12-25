---
id: ctf-misc-png-alpha-channel-whole-byte-file-extract
title: PNG Alpha 通道整字节隐写提取：canvas getImageData 每像素取 alpha（data[i+3]）顺序拼成文件 Blob；把 RGB 隐写脚本改写为仅读 Alpha
type: scenario
domain: ctf
path: ctf/misc
technique: png-alpha-channel-whole-byte-stego-extract
tags:
- ctf
- misc
- stego
- png
- alpha-channel
- canvas
- getimagedata
- blob
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1496
  verified_at: '2026-12-22T00:56:29+08:00'
  notes: 已对照原文核对：canvas getImageData 按像素取 data[i+3]（Alpha 整字节）顺序拼数组、两次去尾部 0、Uint8ClampedArray→Blob→createObjectURL 下载，以及把原 RGB canvas 隐写脚本改为仅读 Alpha 的做法与原文 0x03 段一致；原文无本地图片，首行像素锯齿与汉信码解码依正文描述。dedup 仅命中自身草稿；既有 PNG 整字节 RGB 容器卡与 LSB/位平面卡均不同（本卡为整字节 Alpha，互补），不重复。PoC 为原文脚本整理并已注明骨架补齐；无受影响版本/CVE。
url: /docs/ctf/misc/ctf-misc-png-alpha-channel-whole-byte-file-extract/
draft: false
kb_aliases:
- PNG Alpha 通道隐写
- Alpha 值还原文件
- getImageData alpha 字节流
- 像素透明通道隐写
- canvas 提取 Alpha 隐写文件
- Alpha 通道按字节存文件
---

## 一句话结论

PNG 每个像素的 Alpha（透明度）通道可被当作“每像素 1 字节”的数据载体：把隐藏文件内容按字节写进各像素 alpha 值（RGB 不改，肉眼看不明显，黑底或缩略图下可见锯齿），提取端在浏览器用 `canvas.getImageData` 遍历像素取 `data[i+3]` 顺序收集成 `Uint8ClampedArray`，包成 `Blob` 下载即可还原原文件；若手上只有支持 RGB 隐写的 canvas 加解密脚本，把读写通道索引改成 `i+3`（仅 Alpha）即可。

## 原理

- **Alpha 通道是可读写的独立字节**：PNG 真彩带 alpha 每像素 4 字节 RGBA，`getImageData().data[i+3]` 就是 alpha（0–255）。文件字节 0–255 与 alpha 值一一对应；RGB 不动时透明度差异肉眼不明显，但在黑色背景查看或缩略图下能看到异常（原文首行像素出现锯齿）。
- **canvas 读回 alpha 无损**：`ctx.drawImage(img)` 后 `getImageData` 按原像素顺序返回 RGBA；透明像素的 RGB 会被 premultiplied alpha 乘掉，但 alpha 字节本身不丢，所以“只读 alpha”正好避开这个坑。
- **还原文件**：把 alpha 序列放进 `Uint8ClampedArray` → `new Blob([buf])` → `URL.createObjectURL`，挂到 `<a download>` 即下载；格式未知保持 `type: ''`，下载后按实际扩展名打开（已知是 PNG 则可指定 type 直接显示）。
- **改写现成脚本**：原文的 canvas 加解密脚本原本用 RGB 三原色隐写（每像素 3 字节），题目提示“Alpha”后把读取循环改为只 `oFile.push(imgData.data[i+3])`（跳过 RGB），就成了仅 Alpha 通道的还原页。
- **为何怀疑 Alpha**：题面文案反复出现 Alpha/random/QRcode 等词（“旧 alpha 版本有随机数问题，正式版换新二维码”），把数据指向“alpha 版本”也就是 Alpha 通道；看首行像素异常即可定位数据藏匿处。

## 触发条件

- 拿到可疑 PNG（带 alpha），常规 strings/binwalk/常见 LSB 位平面无果，题面/文件名/提示指向 Alpha、透明度或“alpha 版本”。
- 能在浏览器或本地解析像素（canvas 或 Pillow 等）。
- 数据按 alpha 整字节顺序存放（不是 LSB 位平面；LSB 位平面属其他卡）。

## 利用步骤

1. 观察：把 PNG 放黑底查看或缩小看像素异常（首行锯齿、透明度异常）。
2. 在浏览器里用 canvas 打开：`FileReader.readAsDataURL` → `Image` → `ctx.drawImage` → `getImageData(0,0,w,h)`。
3. 按像素顺序取 `imgData.data[i+3]` 组成数组（必要时去掉尾部 0 填充）。
4. `new Blob([new Uint8ClampedArray(arr)])` → `URL.createObjectURL` → `<a download>` 保存，得到还原文件。
5. 若还原出的是另一张码图（如汉信码/QR 等），再选对编码用对应解码器读出内容。
6. 若拿到的是只读 RGB 的 canvas 隐写脚本，把通道索引改成 `i+3` 再运行。

## PoC

（按原文改写的 canvas 提取页整理，补上通用页面骨架）

```html
<script>
function uncrypto(f) {
  var dl = document.getElementById('dl');
  var reader = new FileReader();
  reader.readAsDataURL(f);
  reader.onload = function () {
    var image = new Image();
    image.src = this.result;
    image.onload = function () {
      var c = document.getElementById("canvas");
      var ctx = c.getContext("2d");
      c.width = this.width; c.height = this.height;
      ctx.drawImage(this, 0, 0, this.width, this.height);
      var imgData = ctx.getImageData(0, 0, this.width, this.height);
      var oFile = [];
      for (var i = 0; i < imgData.data.length; i += 4) {
        oFile.push(imgData.data[i + 3]);               // 只需要通过 Alpha 值还原文件 buffer
      }
      if (oFile[oFile.length - 1] === 0) oFile.pop();  // 去尾部 0 填充
      if (oFile[oFile.length - 1] === 0) oFile.pop();
      var dataBuf = new Uint8ClampedArray(oFile.length);
      for (var b = 0; b < oFile.length; b++) dataBuf[b] = oFile[b];
      var fileBlob = new Blob([dataBuf], { type: '' }); // 已知格式可指定 type 直接显示
      dl.href = window.URL.createObjectURL(fileBlob);
      dl.download = f.name.slice(0, f.name.length - 8);
    };
  });
}
</script>
<input type="file" id="file" onchange="uncrypto(this.files[0])" />
<a id="dl">download</a>
<canvas id="canvas" width="0" height="0"></canvas>
```

说明：以上为按原文修改后的脚本整理（原文未附完整可运行 HTML，页面骨架为通用补齐）；原文按提示把图片改名后传入该页还原出隐藏文件。

## 变体与关联

- 关联：[[ctf-misc-png-header-tamper-iend-alpha-lsb-sm4-cbc]]（Alpha 通道 LSB 位平面藏 key，与本卡“整字节 alpha”不同）、[[ctf-forensics-mirage-tank-alpha-two-image-checkerboard]]（alpha 混合双图）、[[ctf-forensics-png-dct-qim-blue-channel-pyc-alpha-lsb]]（alpha LSB 还原明文）、[[web-generic-canvas-png-pixel-container-json-encode-save]] 与 [[pentest-initial-access-png-pixel-data-container-canvas-extract]]（canvas 像素整字节容器，但存 RGB 并跳过 alpha，与本卡互补）、[[ctf-misc-stegsolve-data-extract-channel-lsb-xor]]。
- 变体：若 alpha 值为半透明混合或经重压缩，可用 Pillow 直接读 `img.getchannel('A')` 的字节；整字节 alpha 也可由服务器端脚本写入。
- 边界：截图/缩放/二次压缩会破坏 alpha；部分编辑器丢 alpha；若数据是 LSB 位平面而非整字节，本卡循环需改为按位提取。

## 检测与防御

- 检测（CTF）：stegsolve/Data Extract 看 Alpha 平面；`zsteg -a` 查 alpha 通道；统计异常 alpha 值分布或首行与其余行 alpha 不一致。
- 防御（业务）：不把敏感数据以隐写形式分发；对外图片统一重编码去除 alpha/元数据；DLP 关注异常 PNG 传送。
