---
id: code-analysis-reverse-firmware-vxworks-lzma-largest-segment-dd-carve
title: VxWorks 固件主程序手动提取：binwalk 签名表按段大小挑最大 LZMA，dd 按偏移切出并裁掉尾部冗余后解压
type: scenario
domain: code-analysis
path: code-analysis/reverse/firmware
technique: vxworks-lzma-largest-segment-dd-carve
tags:
- firmware
- reverse
- vxworks
- lzma
- binwalk
- dd
- carving
- iot
cve: []
severity: info
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1162
  verified_at: '2026-12-13T14:16:53+08:00'
  notes: 已对照原文全文与14张图核对：binwalk 签名表中 57620 段占比最大、dd skip=57620 count=619532、010 Editor 尾部灰度冗余裁剪、57620.lzma 内版权/证书/XML 字符串均一致；基址部分按启发式表述，IDA 截图实为 li $t5,0x8000600（正文写 0xB0000600 与截图矛盾），卡未写死错误值，最终 0x80000000 基址与图14一致；未复跑提取流程。
url: /docs/code-analysis/reverse/firmware/code-analysis-reverse-firmware-vxworks-lzma-largest-segment-dd-carve/
draft: false
kb_aliases:
- binwalk 自动提取失败
- 手动提取固件主程序
- LZMA 段 dd 提取
- 按段大小挑主程序
- 裁剪 LZMA 尾部冗余
- 固件反编译基址试错
---

## 一句话结论

当 `binwalk -Me` 只能识别出 VxWorks/`IMG0` 头和一大堆彼此独立的 LZMA 压缩流、却解不出完整主程序时，可以让 binwalk 输出所有段的“起始偏移 + 解压后大小”，按解压后大小把最大的一段当作主程序，用 `dd bs=1 skip=<偏移> count=<段长>` 精确切出该段，在十六进制编辑器里删掉段尾与压缩流无关的冗余字节，再单独解压/送入 IDA、Ghidra 反编译。

## 原理

- **为什么 binwalk 解不干净**：`binwalk -Me` 依赖已知容器/文件系统签名递归提取。VxWorks 映像常由 `IMG0` 头 + U-Boot + 多个裸 LZMA 流组成，没有 SquashFS/CPIO 之类的目录结构签名；binwalk 能逐个报出 LZMA 流的偏移、属性、字典大小和解压后大小，却不会自动把“最大那段”拼回主程序。
- **为什么按解压后大小挑**：设备主程序（Web/CLI/协议栈等）通常是固件中最大的代码段，解压后大小远大于配置、证书、脚本类小段；把各段解压后大小画成饼图/排序，最大的一段（示例起始偏移 57620、长度 619532 字节）就是主程序。
- **为什么要精确 dd**：LZMA 流没有文件名，只能按字节范围切。`dd if=firmware.bin of=seg.lzma bs=1 skip=<offset> count=<length>` 以 1 字节块保证偏移精确（大文件慢但可靠）；`count` 取该流的实际压缩长度（可由下一段起始偏移、或 binwalk 的解压结果推算）。
- **为什么还要裁尾**：切出来的字节范围里常混有流结束后的填充/对齐/下一段头部；十六进制编辑器里这段数据的灰度/熵与压缩流明显不同（示例中尾部一截“灰度不同”），删掉后 LZMA 解压器才会接受输入。
- **解压后的 rebase**：VxWorks 固件无固定虚拟布局，IDA/Ghidra 默认按 0 加载时地址全错。示例先在反汇编里看到跳转/立即数指向 `0x8000600` 一类的地址，推测代码基址在 `0x8000000` 或 `0x80000000` 量级；按初猜基址反编译后若出现“部分指针以 0x8000000 开头、字符串解引失败”，说明基址仍不对，把基址改成与最多指针前缀一致的 `0x80000000` 后，字符串和函数引用恢复正常。

## 触发条件

- 固件中含 `IMG0`/VxWorks 头或多个裸 LZMA 流，`binwalk -Me` 无法直接得到可分析的 rootfs/主程序。
- 能根据 binwalk 输出拿到候选段的起始偏移与（压缩/解压）大小，且固件文件可本地拷贝。
- 有 010 Editor/hexdump 等十六进制工具与 `dd`/`unlzma`/7z 等解压工具；有 IDA/Ghidra 做后续反编译。

## 利用步骤

1. `binwalk -Me --run-as=root firmware.bin` 看签名表：记录每个 LZMA 段的偏移、属性、字典大小、解压后大小。
2. 按解压后大小排序/画图，选最大的一段作为主程序候选；记录其起始偏移与压缩长度。
3. `dd if=firmware.bin of=<offset>.lzma bs=1 skip=<offset> count=<length>` 切出候选段。
4. 用 hexdump/010 Editor 检查尾部：位于 LZMA 流结束之后、灰度/熵明显不同的冗余字节删掉。
5. 对裁剪后的文件运行 `binwalk`/`unlzma`/7z 验证能解压；解压产物中可见字符串、证书、XML、版权信息等即说明命中主程序。
6. 将解压产物送入 IDA/Ghidra，先按跳转目标/立即数推测基址（如 `0x80000000`），再检查函数引用与字符串解引是否一致；不一致就换基址重载，直到交叉引用全部落在函数/数据开头。

## PoC

```bash
# 1) 自动提取并查看签名表
binwalk -Me --run-as=root fr100pacv1.bin

# 2) 选取解压后最大的 LZMA 段（示例：偏移 57620，压缩长度 619532）
dd if=fr100pacv1.bin of=57620.lzma bs=1 skip=57620 count=619532

# 3) 十六进制编辑器删掉尾部冗余后验证
binwalk 57620.lzma
unlzma -k 57620.lzma        # 或 7z x 57620.lzma

# 4) IDA/Ghidra 加载解压产物，按跳转目标/指针前缀试基址
#    示例最终以 0x80000000 为基址反编译成功
```

说明：示例固件为某 PoE AC 路由一体机，`binwalk` 签名表中同时存在 `IMG0 (VxWorks)` 头、U-Boot 版本串和数十个 LZMA 流；按解压后大小画图后 57620 段占比最大，切出后经 010 Editor 删除尾部冗余即可解压，反编译时按 0x80000000 基址恢复字符串与函数引用。

## 变体与关联

- **基址定位**：本卡的“跳转目标/指针前缀试错”只是启发式；更可靠的方法见 [[code-analysis-reverse-firmware-vxworks-base-jump-table]]（绝对地址减文件偏移并按页对齐）、[[code-analysis-reverse-firmware-vxworks-base-myfirmware-header-dword]]（MyFirmware 头 +0x18 的 RAM_LOW/RAM_HIGH）与 [[code-analysis-reverse-firmware-vxworks-symbol-table-base]]。
- **容器化解包**：若固件有加密容器/自定义头，先按容器格式解密再谈 LZMA 段切分，见 [[code-analysis-reverse-firmware-shrs-container-aes-cbc-sha512-repack]]（分段 dd + 校验 + AES 解密）。
- **仿真接续**：提取出的主程序可进一步用 qemu-user/qemu-system 仿真，见 [[code-analysis-reverse-firmware-dlink-dir816-goahead-qemu-mipsel-emulation]] 等固件仿真卡。
- 边界：多段 LZMA 中“最大段”未必是主程序（大字典的配置/字体段也可能很大）；段边界判断错误或裁剪过度会解压失败；基址错误时反编译结果看似成功但引用全错，需用字符串/函数交叉引用验证。

## 检测与防御

- 该场景是固件逆向分析流程；防御视角：厂商不要把“隐蔽的段布局”当安全边界，固件应做签名校验与加密，避免攻击者直接 dd 出主程序做漏洞挖掘。
- 分析侧可自动化：用 binwalk JSON 输出段偏移/大小、按解压大小排序、批量尝试 `unlzma`，并用基址扫描（basefind 类工具）替代手工试错。
