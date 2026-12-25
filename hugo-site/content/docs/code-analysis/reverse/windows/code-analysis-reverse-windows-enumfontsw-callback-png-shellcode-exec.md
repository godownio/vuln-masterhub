---
id: code-analysis-reverse-windows-enumfontsw-callback-png-shellcode-exec
title: 下载的伪 PNG 载荷经 RWX 分配后用 EnumFontsW 字体回调执行 shellcode：以 API 枚举回调代替 CreateThread 的样本执行方式识别
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: enumfontsw-callback-png-shellcode-execution
tags:
- windows
- reverse
- malware-analysis
- shellcode
- callback-execution
- enumfontsw
- rwx
- downloader
- fileless
- evasion
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1152
  verified_at: '2026-12-13T12:01:21+08:00'
  notes: 已对照原文全文与38张截图核对：注册表gate、URL字符数组拼接、DownloadAgent下载落盘2024.png、VirtualAlloc RWX、GetDC加EnumFontsW回调执行、尾部16字节单独取出与执行长度size-16均与截图一致；尾部16字节解码算法原文未还原，卡内已注明。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-enumfontsw-callback-png-shellcode-exec/
draft: false
kb_aliases:
- EnumFontsW 回调执行 shellcode
- 字体枚举回调执行
- 回调函数执行 shellcode
- 伪 PNG 载荷
- 下载图片当作 shellcode
- dkhzxka.png
- 2024.png 载荷
- DownloadAgent 下载器
- 无 CreateThread 执行
- 枚举 API 回调执行
---

## 一句话结论

样本把真正要执行的 shellcode 伪装成一张"PNG"下载到 `%Downloads%\2024.png`，读回内存后按 `文件大小 - 16` 分配 `PAGE_EXECUTE_READWRITE` 内存并拷贝，然后调用 `EnumFontsW(hdc, 0, (FONTENUMPROC)shellcode, 0)`——把 shellcode 地址当作字体枚举回调交给 USER32 调用，在调用线程内直接执行，全程没有 `CreateThread`/`CreateRemoteThread`/线程池，按"线程创建"建模的检测和沙箱看不到可疑线程。

## 原理

- **回调参数就是函数指针**：`EnumFontsW(HDC, LPCWSTR, FONTENUMPROC, LPARAM)` 的第三个参数是 USER32 会逐个字体调用的函数指针。传入任意可执行地址后，USER32 在**当前线程**里按回调约定 `call` 该地址，代码即被执行；shellcode 不遵循回调签名也无妨，它只需要能被 `call` 进去，自己的第一条指令就接管控制流。
- **绕过的是"线程来源"检测而不是内存分配检测**：`CreateThread`/`CreateRemoteThread`/线程池会留下线程创建事件、异常起始地址、远程注入栈痕迹；回调执行复用既有线程（本例为主线程），EDR 的线程创建建模与 Process Explorer 的 Start Address 异常筛法都看不到。真正留下的痕迹是 RWX 内存和"USER32 调用了一个不在任何映像里的地址"这类调用栈/内存属性证据。
- **载荷落盘与执行分离**：主流程先把 URL 字符数组（`v7[]`，每个 int64 存一个字符）拼成 `https://<隐藏主机>/dkhzxka.png`，`InternetOpenA("DownloadAgent")` + `InternetOpenUrlA` + 循环 `InternetReadFile` 下载，写到 `SHGetKnownFolderPath(FOLDERID_Downloads)` 拼出的 `%Downloads%\2024.png`；随后另起函数读文件内容，进入执行函数。磁盘上只有"图片"，可执行代码只在内存中出现，对按扩展名/文件类型扫描的检测不友好。
- **尾部 16 字节单独处理**：执行函数先 `sub_140005FD0(v12, &buf[size-16], 16)` 把最后 16 字节取出，再以 `(缓冲区, size-16, 尾16字节)` 调用 `sub_140003AF0`，实际拷贝进 RWX 内存的长度是 `size - 16`。尾 16 字节大概率是解码参数/密钥（原文未还原算法），说明"PNG"是"加密载荷 + 16 字节尾部"的容器，而非真实图片。
- **执行链路的可观测点**：`VirtualAlloc` 大小为 `文件大小-16`、保护属性 `0x40`（RWX）、紧接着 `qmemcpy`，再 `GetDC(0)` + `EnumFontsW`；这四步在同一函数内连续出现，是静态定位该手法的稳定特征。

## 触发条件

- 样本为 Windows PE，导入或动态解析出 `InternetOpenA/InternetOpenUrlA/InternetReadFile`、`SHGetKnownFolderPath`、`VirtualAlloc`、`GetDC`、`EnumFontsW` 的组合（`EnumFontsW` 通常来自 gdi32/user32）。
- 能从攻击者主机下载"图片"并落到用户可写目录（本例为 Downloads），且后续有权限读回该文件。
- 执行不依赖新线程即可完成：回调在键盘焦点/桌面存在的会话内执行，`GetDC(0)` 成功即可。
- 分析侧：需要确认样本"下载了什么、如何执行"，且样本可运行在隔离环境；静态分析可直接从导入表和函数簇识别，不一定要动态跑。

## 利用步骤

（以下为样本分析步骤，复原样本行为）

1. 看导入表/字符串：`InternetOpenA("DownloadAgent")`、`InternetOpenUrlA`、`InternetReadFile`、`SHGetKnownFolderPath`、`VirtualAlloc`、`GetDC`、`EnumFontsW`，以及 `%s\2024.png` 格式化串。
2. 定位主函数：环境 gate（本例检查 `SOFTWARE\DingTalk`、`SOFTWARE\Tencent`、`SOFTWARE\WOW6432Node\DingTalk`、`SOFTWARE\WOW6432Node\Tencent` 注册表项，判定未安装 IM 就退出；动态调试时需先装微信客户端才能进入分支）→ 字符数组拼 URL → `Downloads\2024.png` → 下载函数 → `Sleep(0x1F4)` → 读文件 → 执行函数 `sub_140003B90`。
3. 进执行函数：确认 `dwSize = 入参size - 0x10`，尾部 16 字节被单独拷出参与处理；`VirtualAlloc(0, dwSize, 0x3000, 0x40)` 后两次拷贝，最终把解码后的字节写进 RWX 区。
4. 动态断 `VirtualAlloc`：命中时记录返回地址与大小（size-16），执行完 `qmemcpy` 后 dump 该内存区，即为待执行的 shellcode（若尾部 16 字节参与解码，dump 到的是已解码明文）。
5. 继续到 `GetDC`/`EnumFontsW`：确认 `EnumFontsW` 第三个参数等于上一步的 RWX 地址；单步进入回调或直接在 RWX 区下执行断点，dump shellcode 后用 scdbg/IDA/unicorn 分析其 C2 与行为。
6. 网络侧核对：在沙箱中记录下载 URL（本例为 `https://<隐藏主机>/dkhzxka.png`，落盘为 `2024.png`）与 shellcode 上线流量，形成完整证据链。

## PoC

```c
// 按原文反编译片段整理的执行骨架（不可运行，仅说明顺序）
dwSize = fileSize - 16;
tail16 = &payload[fileSize - 16];          // 尾部 16 字节单独取出
decode(buf, dwSize, tail16);               // sub_140003AF0，算法未还原
p = VirtualAlloc(NULL, dwSize, 0x3000 /*MEM_COMMIT|MEM_RESERVE*/, 0x40 /*PAGE_EXECUTE_READWRITE*/);
memcpy(p, buf, dwSize);
HDC hdc = GetDC(NULL);
EnumFontsW(hdc, NULL, (FONTENUMPROC)p, NULL);  // 回调即执行 shellcode
```

```text
# 动态取载荷速查
断点 1: VirtualAlloc  -> 记录 dwSize = 文件大小 - 0x10、prot=0x40
断点 2: qmemcpy 完成后 -> dump [rax, rax+dwSize)
断点 3: EnumFontsW    -> 第三参数应等于上一步 dump 的地址
```

## 变体与关联

- **回调载体换 API**：同一思路可换成任何"参数为函数指针并在当前线程调用"的枚举/遍历 API，如 `EnumWindows`/`EnumChildWindows`/`EnumDesktopWindows`/`EnumThreadWindows`、`EnumSystemCodePagesW`、`EnumTimeFormatsW`/`EnumDateFormatsW`、`EnumMonitorsW`/`EnumPortsW`/`EnumPrintersW`、`CertEnumSystemStore` 等；识别方法相同——看执行点是否把 RWX 地址作为回调参数传入。
- **回调执行的其他形态**：线程池定时器回调（`CreateThreadpoolTimer`）、纤程（`ConvertThreadToFiber`+`SwitchToFiber`）、窗口过程、APC 队列，都是"复用既有线程"的家族成员，见 [[code-analysis-dynamic-debugging-qt-threadpool-timer-virtualalloc-deletefile-backtrack]] 与 [[code-analysis-dynamic-debugging-x64dbg-fiber-loader-shellcode-dump]]。
- **图片/文件承载 shellcode**：本例是"下载后落盘为 png 再读回"，与 [[code-analysis-reverse-windows-silverfox-edge-xml-loader-mz-strip-jpg-shellcode]]（edge.jpg 经 CreateThread 执行）、[[pentest-c2-png-appended-shellcode-fixed-offset-lolbin-staged-injection]]（PNG 尾部附加 shellcode + 注入系统进程）同类；区别在本例执行环节不用新线程，而用字体枚举回调。
- **环境 gate**：执行前的"检测是否安装钉钉/微信"属于安装应用存在性判据，见 [[code-analysis-reverse-anti-debug-installed-app-presence-gate]]；本例给出了具体注册表路径（`SOFTWARE\DingTalk`、`SOFTWARE\Tencent` 及 WOW6432Node 镜像）。
- **边界**：尾部 16 字节的解码算法原文未还原；若回调 API 所在会话无桌面（Session 0/无窗口站），`GetDC`/USER32 调用可能失败，样本通常只在交互式会话执行。

## 检测与防御

- **内存行为检测**：监控"下载/写入图片文件后，同进程立即 `VirtualAlloc` RWX → `memcpy` → 调用 USER32/GDI 枚举 API"的序列；EDR 对 `EnumFontsW` 等枚举 API 的回调地址做模块归属检查（回调不在任何已加载映像内即高危）。
- **调用栈取证**：RWX 区执行时栈上出现 `user32!EnumFontsW`/`gdi32` 帧而目标地址无模块背书，是回调执行的直接证据；内存扫描关注无文件背书的可执行私有区。
- **文件侧检测**：非浏览器/非图片处理进程向 Downloads/桌面写入 `.png/.jpg` 且文件实际非图片（魔数不符、尾部有二进制/高熵数据），随后该进程有网络下载行为。
- **约束执行**：对下载目录启用 WDAC/AppLocker 限制可执行内存；对高风险应用开启 ACG/CIG（禁止动态代码生成）可让 RWX+回调执行失败；沙箱应模拟/记录枚举回调调用点而不是只观察线程创建。
- **响应**：提取 RWX 区 dump 作为 IOC，封禁下载域名与 shellcode C2；检查同主机是否还有下一阶段白加黑文件（本例同一事件中另有 OneDrive cache 目录的 DLL 侧加载链）。
