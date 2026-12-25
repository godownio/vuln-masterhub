---
id: ctf-forensics-window-title-hex-credential-recovery
title: 从窗口对象恢复口令：calc 进程 memdump+GIMP 读显示值，windows 插件按值检索窗口名 hex 串转 ASCII
type: scenario
domain: ctf
path: ctf/forensics
technique: memory-window-name-hex-credential-recovery
tags:
- ctf
- forensics
- memory
- volatility
- windows-plugin
- gimp
- credential
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-12'
updated: '2026-12-12'
verification:
  verified_by: V1081
  verified_at: '2026-12-12T15:37:37+08:00'
  notes: 已对照原文与img 31/32/33/34核对；calc进程memdump、GIMP读显示值、windows插件窗口名hex转ASCII口令均一致
url: /docs/ctf/forensics/ctf-forensics-window-title-hex-credential-recovery/
draft: false
kb_aliases:
- 内存取证计算器窗口
- windows 插件窗口名口令
- 窗口标题 hex 密码
- calc.exe memdump 密码
- GIMP 看计算器
---

## 一句话结论

内存镜像里若运行过计算器等 GUI 程序，`memdump` 该进程后用 GIMP 按原始图像能读到界面显示的部分数字；再用 Volatility `windows` 插件按该数字 grep 窗口对象，可拿到完整窗口名（十六进制串），十六进制转 ASCII 即得到压缩包密码，从而解出 flag。

## 原理

- **窗口对象保存标题字符串**：Windows 每个窗口的 `tagWND` 结构保存窗口名/标题（UNICODE_STRING），Volatility2 `windows` 插件遍历窗口站并输出 `Window Handle ... Name: <标题>`；标题由程序设置，可能承载题目故意留下的十六进制口令。
- **界面显示与完整口令的关系**：截图或原始内存视图里只能看到计算器显示区分辨率内的部分字符（本例显示 `132424464`），而窗口标题保存的是完整串（`5E26473132424464`）；用可见片段作为锚点搜索窗口名，可找回被截断的前后缀。
- **GIMP 原始视图的作用**：`memdump -p <PID>` 得到计算器进程的整个地址空间，GIMP 以 Raw Image Data 打开并调宽高/通道后，可直接看到当时计算器界面（显示的数字），由此获得检索锚点。
- **十六进制转 ASCII**：窗口名 `5E26473132424464` 每两字符一组转字节得到 `^&G12BDd`，正是 zip 密码；这是“口令以 hex 形式存在内存、界面只露一部分”的典型设计。
- **为什么成立**：GUI 程序把界面状态放在用户态内存，进程 dump 保留窗口对象与 DIB 缓冲区；窗口名是可检索的稳定字符串。

## 触发条件

- 有 Windows 内存镜像且 profile 匹配；镜像中目标 GUI 进程仍存活（本例 `calc.exe`）。
- 题目提示计算器/界面/“看看进程”，常规文件与命令历史找不到密码。
- 有 Volatility2（含 `windows` 插件）与 GIMP/010。

## 利用步骤

1. `pslist | grep calc`（或 mspaint/notepad 等 GUI 进程）找到 PID；`memdump -p <PID> -D ./` 导出 `<PID>.dmp`。
2. 用 GIMP 以 Raw Image Data 打开 dmp，调宽高/通道直到看见计算器界面，读出显示的数字片段（如 `132424464`）。
3. `vol.py -f <image> --profile=<profile> windows | grep <片段>`，定位包含该片段的窗口名，取完整十六进制串（如 `5E26473132424464`）。
4. 十六进制转 ASCII（CyberChef From Hex 或 `xxd -r -p`）得到密码。
5. 用密码解压 `filescan`/`dumpfiles` 导出的压缩包，读取 flag。

## PoC

```bash
vol.py -f baby_misc.raw --profile=Win7SP1x64 pslist | grep calc
vol.py -f baby_misc.raw --profile=Win7SP1x64 memdump -p 1516 -D ./
# GIMP 打开 1516.dmp（Raw Image Data）→ 计算器显示 132424464

vol.py -f baby_misc.raw --profile=Win7SP1x64 windows | grep 132424464
# Window Handle: #10234 at 0xfffff900c0629680, Name: 5E26473132424464

echo 5E26473132424464 | xxd -r -p    # -> ^&G12BDd
7z x flag.zip -p'^&G12BDd'
```

## 变体与关联

- 进程变体：记事本/画图/浏览器等 GUI 进程，界面残留与标题同样可用；记事本内容可 `strings` 直接搜。
- 载体变体：窗口标题、控件文本、状态栏、托盘气泡提示都可能承载口令。
- 编码变体：窗口名可能是 hex、Base64、反转字符串，按字符集特征判断。
- 关联：[[ctf-forensics-volatility-windows-plugin-explorer-memdump-foremost]]（windows 插件定位图片窗口并 carve 图片）、[[ctf-forensics-process-memory-dump-gimp-raw-image]]（GIMP 原始视图恢复画面）、[[ctf-forensics-memdump-notepad-edit-control-plaintext]]（进程内存取明文）。
- 边界：进程已退出、窗口对象被回收或界面用硬件渲染未留在进程内存时可能取不到完整值。

## 检测与防御

- 取证侧：GUI 进程 dump 同时看“像素画面”和“窗口/控件字符串”，两者互相补全被截断的口令。
- 防御侧：口令不应出现在窗口标题/界面等可被内存 dump 恢复的位置；敏感界面使用受保护渲染并及时清理。
- 检测特征：内存窗口名出现长十六进制串；计算器/记事本进程内存含口令形态字符串。
