# 反调试

## 这层是什么

反调试检测与绕过、反反调试。

## 允许放入

- 一个具体场景/技巧的蒸馏卡片（原理、触发条件、利用步骤、PoC、检测与防御）
- 该层技术的总览、术语、前置知识、目录导航
- 经过核对的攻防思路与最小复现片段

## 不允许放入

- CVE 详情与版本清单（统一放 cve/）
- 安全资讯、招聘、活动、纯新闻
- 未提炼的原文转载、长段摘录
- 与主题无关的工具安装教程

## 子目录

- （暂无子目录；新增场景卡直接放在本目录）

## 场景索引

<!-- AUTO-INDEX:START -->
| 卡片 | 状态 | 置信度 | 更新时间 |
|---|---|---|---|
| [API 洪泛绕过反病毒模拟器计时：main 中重复上百次 if (GetLastError() == 10000) clock();，用几乎恒假的守卫包住耗时 API 把模拟器拖到超时判非恶意](code-analysis-reverse-anti-debug-api-flooding-emulator-timeout.md) | verified | medium | 2026-12-19 |
| [AsyncRAT 式启动环境门禁：WMI 虚拟机指纹 + CheckRemoteDebuggerPresent + SbieDll + 系统盘容量 + XP 判定，命中即 Environment.FailFast](code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast.md) | verified | medium | 2026-12-10 |
| [CHAINSHOT 各阶段的安全产品探测：按加载模块名找 emet.dll/emet64.dll、klsihk.dll、avcuf32.dll/avcuf64.dll，SecondStageDropper 命中 AV 进程名单即跳过执行](code-analysis-reverse-anti-debug-chainshot-emet-av-module-process-skip.md) | verified | medium | 2026-12-20 |
| [CLR 环境反调试双检查：Cor_Enable_Profiling 环境变量启用即退出 + 进程已加载 mscorjit/clrjit 即返回](code-analysis-reverse-anti-debug-clr-profiling-env-jit-module-checks.md) | verified | medium | 2026-11-11 |
| [CPUID 反虚拟机：leaf 1 ECX 符号判 hypervisor 位 + GenuineIntel 型号白名单设置全局门控](code-analysis-reverse-anti-debug-cpuid-hypervisor-bit-intel-model-gate.md) | verified | high | 2026-11-09 |
| [DBG_PRINTEXCEPTION_C/W 调试打印异常反调试：RaiseException 触发 0x40010006/0x4001000A，调试器吞掉异常则继续执行](code-analysis-reverse-anti-debug-dbg-printexception-wide-c.md) | verified | high | 2026-11-12 |
| [Defender 模拟器与沙箱综合环境检测：\myapp.exe 进程名、Mpclient 导出 hash、无效句柄返回值与 1GB 堆分配](code-analysis-reverse-anti-debug-defender-emulator-sandbox-checks.md) | verified | high | 2026-11-08 |
| [DXGI 枚举显卡专用显存识别云沙箱：所有适配器 DedicatedVideoMemory 均不超过 1GB 即判定虚拟机](code-analysis-reverse-anti-debug-dxgi-dedicated-video-memory.md) | verified | medium | 2026-12-13 |
| [Festi 驱动反虚拟机：VMware 后门 I/O 端口 0x5658（'VX'/'VMXh'）探测 + Virtual PC vpcext 指令 SEH 检测](code-analysis-reverse-anti-debug-festi-vmware-backdoor-vpcext.md) | verified | high | 2026-11-08 |
| [IDA 附加进程调试绕过启动期反调试：先裸跑再 Attach to process，命中后 F7 步入真实函数](code-analysis-reverse-anti-debug-attach-process-startup-bypass.md) | verified | medium | 2026-11-08 |
| [JS Function.prototype.toString 环境检测的干净 iframe 绕过](code-analysis-reverse-anti-debug-js-tostring-environment-bypass.md) | verified | high | 2026-11-05 |
| [JS 字符串拼接/eval 动态 debugger 的 Hook 拦截绕过](code-analysis-reverse-anti-debug-js-dynamic-debugger-hook.md) | verified | high | 2026-11-05 |
| [JS 定时 debugger 反调试的 DevTools 绕过](code-analysis-reverse-anti-debug-js-infinite-debugger-bypass.md) | verified | high | 2026-11-05 |
| [JS 禁用 F12/右键/选择的前端限制绕过](code-analysis-reverse-anti-debug-js-devtools-shortcut-bypass.md) | verified | high | 2026-11-05 |
| [JS 窗口尺寸检测反调试的 Hook 绕过](code-analysis-reverse-anti-debug-js-window-size-detection-bypass.md) | verified | high | 2026-11-05 |
| [KUSER_SHARED_DATA 0x7FFE02D4 检测内核调试器：读固定共享只读页 +0x2D4 低两位均为 1（0x03）即内核调试器启用且在线，配合 NtQuerySystemInformation(SystemKernelDebuggerInformation)](code-analysis-reverse-anti-debug-kuser-shared-data-7ffe02d4-kernel-debugger.md) | draft | high | 2026-12-25 |
| [Linux 恶意样本反沙箱/反调试：ptrace/TracerPid、LD_PRELOAD、父进程与资源特征组合](code-analysis-reverse-anti-debug-linux-sandbox-environment-probes.md) | verified | medium | 2026-11-06 |
| [Linux 构造函数 alarm 定时 + SIGALRM 退出反调试：限制调试时长，patch alarm 或信号处理即可绕过](code-analysis-reverse-anti-debug-linux-alarm-timer-exit.md) | verified | high | 2026-12-14 |
| [Linux 样本 TracerPid 反调试的自 exec 空转对抗：被 ptrace 附加后毫秒级重复 exec 自身伪造“什么都没做”，换 eBPF tracepoint 观测（TracerPid=0）即失效，exec 频率可作检测](code-analysis-reverse-anti-debug-tracerpid-self-exec-loop-ebpf-observation.md) | verified | high | 2026-12-25 |
| [Linux 虚拟机识别与 QEMU 版本指纹：systemd-detect-virt/dmidecode 与 /proc/scsi/scsi INQUIRY 输出](code-analysis-reverse-anti-debug-linux-vm-detect-scsi-version-fingerprint.md) | verified | high | 2026-11-18 |
| [Load Config GlobalFlagsClear 反调试：IMAGE_LOAD_CONFIG_DIRECTORY.GlobalFlagsClear 非零即判定被隐藏调试器调试，置 0 绕过](code-analysis-reverse-anti-debug-load-config-globalflagsclear.md) | verified | medium | 2026-12-15 |
| [Loader 反沙箱与反调试：时间加速、桌面/主机名与 DebugPort 检测](code-analysis-reverse-anti-debug-sandbox-environment-checks.md) | verified | high | 2026-11-04 |
| [NanoCore 守护进程启动门禁：Mutex 单实例 + 轮询等待 Avast snxhk.dll 卸载 + 自身路径校验失败即复制到 ScreenToGif 目录重启](code-analysis-reverse-anti-debug-nanocore-guardian-startup-gate-copy-relaunch.md) | verified | medium | 2026-12-18 |
| [NtCreateThreadEx 线程隐藏反调试：CreateFlags 置 THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER(0x4) 使新线程对调试器隐身，hook 清标志绕过](code-analysis-reverse-anti-debug-ntcreatethreadex-hide-from-debugger-flag.md) | verified | medium | 2026-12-15 |
| [NtDelayExecution 分 20 次 1 秒延迟：绕过沙箱睡眠跳过并借 hook 开销拖出仿真窗口](code-analysis-reverse-anti-debug-ntdelayexecution-segmented-sleep.md) | verified | high | 2026-11-09 |
| [ntdll!DbgBreakPoint 首字节改 0xC3(ret) 反附加：调试器 Attach 时 DbgUiRemoteBreakin 调 DbgBreakPoint 直接返回、断不下来；检查首字节是否 0xC3 做反补丁检测](code-analysis-reverse-anti-debug-dbgbreakpoint-ret-c3-anti-attach-patch-check.md) | draft | high | 2026-12-25 |
| [NtQuery* 调试信息反调试：DebugPort/DebugObjectHandle/DebugFlags 与参数篡改绕过](code-analysis-reverse-anti-debug-ntquery-debug-info-argument-patch.md) | verified | medium | 2026-11-07 |
| [NtQueryInformationProcess 的 ProcessBasicInformation(0x00) 父进程名检测 + Mhook 绕过：InheritedFromUniqueProcessId 经 Toolhelp32 查父进程名等于 devenv.exe 判调试；注入 DLL 钩 NtQueryInformationProcess 把 ProcessDebugPort 结果写 0（附 CheckRemoteDebuggerPresent 内部走 class 7 的反汇编）](code-analysis-reverse-anti-debug-ntqueryinformationprocess-family-mhook-processbasicinformation.md) | verified | medium | 2026-12-15 |
| [NtQueryObject 调试对象计数反调试：NtCreateDebugObject 自建对象后查 ObjectTypeInformation 的 TotalNumberOfObjects（0=接口被 Hook、>1=还有别的调试器），ObjectTypesInformation 按指针宽度遍历找 DebugObject](code-analysis-reverse-anti-debug-ntqueryobject-debugobject-count-objecttypes.md) | draft | medium | 2026-12-25 |
| [Obsidium 商业壳反调试检查组合：窗口回调内 NtQueryInformationProcess 三连、SystemKernelDebuggerInformation、调试器驱动/窗口类名/设备与 0xCC 断点自检](code-analysis-reverse-anti-debug-obsidium-packer-check-suite.md) | verified | medium | 2026-12-18 |
| [Office 宏反沙箱：WMI ExecQuery("SELECT Name FROM Win32_Process") 把进程名 LCase 比对分析工具名单（IDA/ProcExp/Wireshark/Fiddler 等约 26 项），且运行进程数 < 40 即判沙箱](code-analysis-reverse-anti-debug-macro-wmi-process-enum-tool-list-count-sandbox.md) | verified | medium | 2026-12-19 |
| [OpenEventA 探测虚拟机/沙箱具名事件对象：VMwareUserManagerEvent、UBoxHookNotifyEvent 存在即判定环境异常（svc.dll 反调试/反虚拟机）](code-analysis-reverse-anti-debug-openevent-vmware-sandbox-event-names.md) | verified | medium | 2026-12-22 |
| [Panda Banker 的 NTFS 扩展属性标记自拷贝重启门：NtSetEaFile 写入名为 BEAR 的 1486 字节 EA，原样本退出、副本检测到 BEAR EA 后才创建两个 svchost.exe 并注入](code-analysis-reverse-anti-debug-panda-banker-ea-marker-self-copy-relaunch.md) | verified | medium | 2026-12-20 |
| [PowerShell 阶段反分析：Get-Process 进程名黑名单（28 项调试/抓包/沙箱工具）命中即 shutdown /s /f /t 0 强制关机；部分样本比对进程名校验和，命中用 ntdll NtRaiseHardError 造 BSOD；另一样本查 ProgramData 的 Kasper/Panda/ESET 关键字](code-analysis-reverse-anti-debug-powershell-process-blacklist-shutdown-ntraiseharderror-bsod.md) | verified | medium | 2026-12-20 |
| [ProcessDebugObjectHandle 带 ReturnLength 二次查询反 Hook：第一次 STATUS_PORT_NOT_SET 且句柄 0 通过后，再传 &retLen 查一遍并校验 retLen==sizeof(ULONG_PTR)，防 Hook 假返回 STATUS_PORT_NOT_SET](code-analysis-reverse-anti-debug-processdebugobjecthandle-returnlength-double-check.md) | draft | high | 2026-12-25 |
| [push ss/pop ss 反单步：写 SS 段寄存器后下一条指令不被调试器单步跟踪](code-analysis-reverse-anti-debug-push-ss-pop-ss-step-suppress.md) | verified | medium | 2026-12-15 |
| [Python 加载器五维虚拟机检测：VM 进程枚举 + 驱动/安装目录文件 + VBoxGuest/ACPI 注册表 + MAC OUI + WMI 厂商型号，任一命中不执行载荷](code-analysis-reverse-anti-debug-python-loader-multi-hypervisor-vm-detection.md) | verified | medium | 2026-12-10 |
| [Python 窃密器反沙箱门控：psutil 强杀分析工具进程 + 外部 IP/MAC/硬件 ID/用户名/主机名黑名单，命中即播放 GUI 诱饵动画退出](code-analysis-reverse-anti-debug-python-stealer-blacklist-environment-gate-decoy-animation.md) | verified | high | 2026-12-13 |
| [QEMU TCG 反 VM 检测：TB 原子性竞态与未对齐 SIMD 异常差异（附 Windows API/CPUID/SIDT 检查与绕过）](code-analysis-reverse-anti-debug-qemu-tcg-anti-vm-tb-atomicity-unaligned-simd.md) | verified | low | 2026-11-07 |
| [SEH 反调试：手工挂 fs:[0] 异常链 + int 3h，未调试时自定义 ExceptionRoutine 被调用（g_isDebuggerPresent=FALSE 且 Eip+=1 跳过 int3 返回 ExceptionContinueExecution），被调试时调试器吃掉断点异常不进处理器](code-analysis-reverse-anti-debug-seh-int3-handler-debugger-detection.md) | verified | medium | 2026-12-15 |
| [SEH 检查定位：在 ntdll!ExecuteHandler2 的 call ecx 下断，拦截每次 SEH 处理程序调用](code-analysis-reverse-anti-debug-seh-dispatch-executehandler2-call-ecx-breakpoint.md) | verified | medium | 2026-12-15 |
| [SetUnhandledExceptionFilter 顶层异常过滤器反调试：过滤器的执行与否由 UnhandledExceptionFilter 内部 DebugPort 查询决定](code-analysis-reverse-anti-debug-setunhandledexceptionfilter-toplevel-filter.md) | verified | high | 2026-11-09 |
| [Sunburst 上线前九层环境自检：进程哈希、文件时间延迟、互斥管道、域/IP 与安全产品名单、厂商域名解析](code-analysis-reverse-anti-debug-sunburst-multilayer-environment-gate.md) | verified | high | 2026-11-18 |
| [TLS 回调反调试：PE 加载前执行检测，静态清零 TLS 目录/回调数组绕过](code-analysis-reverse-anti-debug-tls-callback-pe-null-patch.md) | verified | high | 2026-11-07 |
| [TracerPid 反调试下 LD_PRELOAD 钩 memcmp + 差分输入恢复魔改 RC4/仿射校验](code-analysis-reverse-anti-debug-ldpreload-memcmp-hook-differential-transform.md) | verified | high | 2026-11-07 |
| [Trickbot 变种反分析拖延：WinMain 先 Sleep(30000)，资源解密后跑一段无意义窗口消息调用链（SendMessageW(0,0x64,0,0) 共 27 次；CreateWindowExW 假类名、0xFA 消息、InSendMessage/GetLastError 分支走不到），再把 DLL 映射到 0x10000000 后 Sleep(3)×3890 碎片化拖约 11 秒才跳 shellcode_main](code-analysis-reverse-anti-debug-junk-window-api-sleep-3ms-loop-sandbox-delay.md) | verified | medium | 2026-12-20 |
| [VBA 宏反沙箱/反 FakeNet：用 WMI Win32_PingStatus 解析不存在的域（location.microsoft.com）并比对 userdomain 与 computername 判断是否入域，DNS/ICMP 流量由 wmiprvse.exe 发出](code-analysis-reverse-anti-debug-vba-macro-wmi-pingstatus-fakenet-domain-check.md) | verified | high | 2026-12-20 |
| [VBS 用 WMI root\SecurityCenter2 的 AntiVirusProduct 枚举已装杀软 displayName：GetObject("winmgmts:{impersonationLevel=impersonate}") + ExecQuery + WScript.Echo 输出](code-analysis-reverse-anti-debug-vbs-wmi-securitycenter2-antivirus-enum.md) | verified | medium | 2026-12-17 |
| [VEH 反调试与反反调试：自定义异常判断调试器 + 劫持 VEH 双链表移除/抢先保护处理程序](code-analysis-reverse-anti-debug-veh-custom-exception-debugger-detection-hijack.md) | verified | medium | 2026-11-07 |
| [VEH 硬件断点检查反调试与绕过：int 1h 异常里查 CONTEXT.Dr0–Dr3 非零即退出，Mhook 钩 KiUserExceptionDispatcher 清空调试寄存器](code-analysis-reverse-anti-debug-veh-dr-check-ki-user-exception-dispatcher-hook.md) | verified | high | 2026-12-15 |
| [VMware 宿主与虚拟机同名驱动文件的版本号/数字签名差异作为反虚拟机指纹](code-analysis-reverse-anti-debug-vmware-driver-version-signature-differential.md) | verified | medium | 2026-11-12 |
| [Windows Defender 仿真器反仿真：mpengine 的 CreateProcessA 恒把返回值置 1（pe_set_return_value→DTProcessor_32::setreg(0x32,1)），用必然失败的 CreateProcess 调用（不存在的 exe）识别是否在仿真器中](code-analysis-reverse-anti-debug-defender-emulator-createprocessa-return-one-antiemulation.md) | verified | high | 2026-12-20 |
| [Windows PEB 字段反调试：BeingDebugged/Ldr/ProcessHeap/NTGlobalFlag 的识别与内存补丁](code-analysis-reverse-anti-debug-peb-fields-patch.md) | verified | medium | 2026-11-07 |
| [Windows 免杀沙箱指纹组合检测：注册表/VM 进程/MAC OUI/资源/uptime/用户名/调试器与 explorer 父进程校验](code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check.md) | verified | high | 2026-11-06 |
| [WMI 反虚拟机检测绕过：mofcomp 编译 MOF 伪造 Win32_BIOS 的 SMBIOSBIOSVersion/Manufacturer 匹配串，并配足内存/核心数、清理分析进程](code-analysis-reverse-anti-debug-mofcomp-win32-bios-spoof-bypass-wmi-vm-check.md) | verified | high | 2026-12-21 |
| [伴生 XML 文件门控反沙箱：缺 richlist.xml 或读取失败即弹错退出，载荷仅在文件齐全时解密执行](code-analysis-reverse-anti-debug-companion-xml-gate-msedge-chrome-loader.md) | verified | medium | 2026-11-11 |
| [入口字节扫描软件断点/Hook：查核心函数首字节 0xCC 或 CD 03（INT3），遇 0xE9 增量链接跳转桩先跟 rel32 到真实函数体；注意 MSVC 短函数末尾 0xCC 对齐填充与 FF 25 14 字节跳板](code-analysis-reverse-anti-debug-entry-byte-scan-0xcc-cd03-e9-ff25-incremental-link.md) | draft | high | 2026-12-25 |
| [内存断点检测：GetModuleInformation 取主模块基址/大小，初始化时快照所有可执行页基址，后续静态扫主模块 PAGE_GUARD/PAGE_NOACCESS 并对比快照看可执行页权限是否被剥夺](code-analysis-reverse-anti-debug-memory-breakpoint-executable-page-snapshot-page-guard.md) | draft | medium | 2026-12-25 |
| [内核驱动定时对 DR0–DR3 写 0 清除硬件断点：__writedr(0..3,0) 抵消调试器断点](code-analysis-reverse-anti-debug-kernel-writedr-clear-hardware-breakpoints.md) | verified | high | 2026-11-08 |
| [内核驱动读取 KdDebuggerEnabled 检测内核调试器：调试器存在时跳过恶意初始化](code-analysis-reverse-anti-debug-kddebuggerenabled-kernel-debugger-check.md) | verified | high | 2026-11-08 |
| [加壳器反沙箱的用户交互检测三变体：GetForegroundWindow 统计窗口切换（>3 次才继续，否则 Sleep 0x99 循环）、GetCursorPos+Sleep 查鼠标移动、GetLastInputInfo+GetTickCount 查输入空闲](code-analysis-reverse-anti-debug-user-interaction-window-switch-cursor-idle.md) | verified | medium | 2026-12-20 |
| [加载器反调试与环境探测：code.jpg 标记文件 + CheckRemoteDebuggerPresent + Toolhelp32 枚举 360tray.exe](code-analysis-reverse-anti-debug-file-marker-remotedebugger-av-process-enum.md) | verified | high | 2026-11-08 |
| [动态反调试家族：SEH/INT 2D/TF、RDTSC 时序与 0xCC/CRC 校验的识别与绕过](code-analysis-reverse-anti-debug-exception-timing-checksum-bypass.md) | verified | medium | 2026-11-07 |
| [勒索样本 CIS 语言门控：读注册表 Keyboard Layout\Preload 与 00000419 比较，再用 GetUserDefaultUILanguage/GetSystemDefaultUILanguage 匹配 16 个 LANGID，命中即跳过加密并 cmd /c timeout -c 5 & del 自删](code-analysis-reverse-anti-debug-preload-uilanguage-cis-gate-skip-encrypt-selfdelete.md) | verified | high | 2026-12-20 |
| [反分析监控线程：CreateThread 起 processMonitor / windowClassMonitor 两线程，算进程名与窗口类名哈希对比硬编码黑名单，命中即杀进程或关窗口](code-analysis-reverse-anti-debug-process-window-name-hash-monitor-kill.md) | verified | medium | 2026-12-19 |
| [反分析自毁：检测到调试器/分析环境后主动触发内存访问违例并经 RtlExitUserProcess 退出](code-analysis-reverse-anti-debug-access-violation-rtlexituserprocess.md) | verified | low | 2026-11-08 |
| [反分析语言门控：GetUserDefaultLangID 命中俄语/高加索/中亚语言即 ExitProcess](code-analysis-reverse-anti-debug-getuserdefaultlangid-cis-language-gate.md) | verified | high | 2026-11-11 |
| [反分析键盘布局门控：GetKeyboardLayoutList 枚举 HKL 数组低字 LANGID，命中乌克兰语 0x422 / 俄语 0x419 即置 doFindTargetLang](code-analysis-reverse-anti-debug-getkeyboardlayoutlist-cis-language-gate.md) | verified | medium | 2026-12-19 |
| [反沙箱/反 FakeNet：.NET 下载器对随机域名发 HTTP GET（http://<随机>.org/<随机>.html），正常互联网必然 WebException 才算通过，能拿到响应即判定模拟网络](code-analysis-reverse-anti-debug-dotnet-random-domain-http-fakenet-check.md) | verified | medium | 2026-12-21 |
| [反沙箱组合：NetGetJoinInformation 判断是否域加入 + VirtualBox 驱动文件存在即退出](code-analysis-reverse-anti-debug-domain-join-vbox-driver-check.md) | verified | high | 2026-11-08 |
| [反沙箱路径陷阱：GetCurrentDirectoryW 仅在盘符根目录返回尾随反斜杠，%s 直接拼接文件名使子目录中的样本提前退出](code-analysis-reverse-anti-debug-getcurrentdirectoryw-root-trailing-backslash.md) | verified | medium | 2026-11-06 |
| [反沙箱：GetCurrentDirectoryA + regex_match 整串匹配 C:\<单段随机目录> 识别微步沙箱释放路径](code-analysis-reverse-anti-debug-weibu-release-dir-regex-sandbox-check.md) | verified | high | 2026-11-09 |
| [反沙箱：ip-api.com 查询出口 IP 归属地，非目标国家（China）即退出，反制境外云沙箱](code-analysis-reverse-anti-debug-ip-geolocation-country-sandbox-check.md) | verified | medium | 2026-11-09 |
| [反沙箱：ipinfo.io/json 取出口 IP 的 country+org——country 为 ru/ua 才继续，再用 org 字段 Contains 匹配 23 个反厂商/云/托管关键字（cloud/hosting/eset/fireeye/kaspersky/ovh/hetzner 等），命中即中止](code-analysis-reverse-anti-debug-ipinfo-geo-ru-ua-antivendor-org-keyword-check.md) | verified | medium | 2026-12-21 |
| [反沙箱：TCP 关联延迟——首连触发服务端计时，Sleep 后二次连接不到端口即判定睡眠被快进](code-analysis-reverse-anti-debug-tcp-linked-delay-sandbox-check.md) | verified | medium | 2026-12-13 |
| [反沙箱：取当前用户名与沙箱默认账户名单（ANDY/COMPUTERNAME/CUCKOO/SANDBOX/NMSDBOX/WILBERT-SC/JOHN 等）忽略大小写精确比对，命中即中止](code-analysis-reverse-anti-debug-sandbox-username-list-cuckoo-andy-gate.md) | verified | medium | 2026-12-21 |
| [反沙箱：外部时间戳 API 取两次差值 + 300 秒长等待，识破时间加速/睡眠 hook 与短时分析窗口](code-analysis-reverse-anti-debug-external-time-api-delta-sandbox-check.md) | verified | medium | 2026-11-09 |
| [反沙箱：常用软件进程白名单（QQ/微信/钉钉）全部缺失即判定云沙箱并退出](code-analysis-reverse-anti-debug-common-app-process-whitelist.md) | verified | medium | 2026-11-08 |
| [反虚拟机：Delphi Sysutils::DiskSize 取磁盘容量不足 101GB 或 GlobalMemoryStatusEx 取物理内存不足 4GB 即 TerminateProcess 自杀](code-analysis-reverse-anti-debug-disksize-memory-threshold-vm-terminate.md) | verified | medium | 2026-12-19 |
| [反调试：VirtualProtect 把 ntdll!DbgBreakPoint 前 6 字节改为 push ExitProcess; ret（68 xx xx xx xx C3），调试器附加/断点时 DbgBreakPoint 直接跳 ExitProcess 令被调试进程自杀](code-analysis-reverse-anti-debug-ntdll-dbgbreakpoint-patch-exitprocess-virtualprotect.md) | verified | medium | 2026-12-20 |
| [句柄跟踪反调试：SEH 内调用 CloseHandle(无效句柄)，被调试时抛 EXCEPTION_INVALID_HANDLE 即判调试](code-analysis-reverse-anti-debug-handle-tracing-closehandle-invalid-handle.md) | verified | high | 2026-12-15 |
| [命令行参数门禁：要求 --type driver 且参数 MD5 匹配硬编码值才继续](code-analysis-reverse-anti-debug-command-line-argument-md5-gate.md) | verified | high | 2026-11-08 |
| [固定时间戳时间门：localtime64 改写 tm 为 2024-10-15 → _mktime64 → difftime64 与当前时间比较后 ExitProcess](code-analysis-reverse-anti-debug-fixed-timestamp-difftime-exit.md) | verified | medium | 2026-12-13 |
| [恶意样本延迟执行与多信号条件触发：uptime/时间窗/网络/CPU/内存门控与分阶段持久化](code-analysis-reverse-anti-debug-delayed-conditional-trigger.md) | verified | medium | 2026-11-06 |
| [恶意软件反分析：检查 pstorec.dll / vmcheck.dll / wpespy.dll / dbghelp.dll 等分析环境相关模块，发现即中止运行](code-analysis-reverse-anti-debug-sandbox-module-list-pstorec-vmcheck-wpespy-dbghelp.md) | verified | medium | 2026-12-20 |
| [截屏像素统计做视觉环境键控：以桌面壁纸特征识别沙箱而不触发高敏感行为](code-analysis-reverse-anti-debug-visual-environmental-keying-screenshot.md) | verified | high | 2026-11-05 |
| [抓包代理替换 JS/HTML 绕过前端反调试：反调试代码必须经网络下发，用 Fiddler/Burp 改包去掉 disable-devtool、无限 debugger、框架内嵌检测](code-analysis-reverse-anti-debug-proxy-js-replacement-bypass.md) | verified | high | 2026-11-09 |
| [杀父进程反调试：Toolhelp32 快照找到自身 PID 的父进程并 TerminateProcess](code-analysis-reverse-anti-debug-parent-process-terminate.md) | verified | high | 2026-11-09 |
| [查询 Kernel-VMDetection-Private 许可值识别虚拟机：ZwQueryLicenseValue 成功且值为 0 即判定 VM](code-analysis-reverse-anti-debug-license-value-vm-detection.md) | verified | medium | 2026-12-13 |
| [桌面痕迹键控判云沙箱：盘符集合 + 桌面文件数 + 特定 .lnk 名（世界之窗/Microsoft Word 2010）命中即退出](code-analysis-reverse-anti-debug-desktop-artifact-keying-drive-count-shortcut.md) | verified | medium | 2026-11-09 |
| [沙箱指纹采集方法：采集主机名/CPU/进程/驱动/软件并经 DNSLOG/HTTP 外带比对](code-analysis-reverse-anti-debug-sandbox-fingerprint-collect-dnslog.md) | verified | high | 2026-11-12 |
| [沙箱探测：调用 pid.dll!DllGetClassObject 并要求返回 CLASS_E_CLASSNOTAVAILABLE(0x80040111)](code-analysis-reverse-anti-debug-pid-dll-dllgetclassobject-return-check.md) | verified | medium | 2026-11-08 |
| [注册表 SystemProductName 含 "Virtual" 即判定虚拟机：读取 HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation 的轻量反 VM 检查](code-analysis-reverse-anti-debug-registry-systemproductname-virtual-vm-check.md) | verified | high | 2026-12-13 |
| [父子进程私有 syscall 互检反调试：子进程用 12345/67890 收发、父进程 ptrace 翻译成 read/write，patch 回标准 syscall 即失效](code-analysis-reverse-anti-debug-linux-fork-custom-syscall-translator.md) | verified | medium | 2026-12-14 |
| [独立线程循环调用 IsDebuggerPresent 的反调试：检测到调试器即打印并 exit，需先 patch 再动态调试](code-analysis-anti-debug-thread-isdebuggerpresent-loop-exit.md) | verified | high | 2026-11-08 |
| [用“某款常规软件是否安装”当沙箱判据：装了就继续、没装就直接退出，比虚拟机痕迹检测更难被沙箱伪装](code-analysis-reverse-anti-debug-installed-app-presence-gate.md) | verified | low | 2026-11-08 |
| [硬件断点检测与绕过：GetThreadContext(CONTEXT_DEBUG_REGISTERS) 查 DR0–DR3 任一非零即判调试（SetThreadContext 可清零），绕过用 Mhook 钩 NtGetContextThread/NtSetContextThread 在调用原函数前清掉 ContextFlags 的 CONTEXT_DEBUG_REGISTERS 位再恢复](code-analysis-reverse-anti-debug-hardware-breakpoint-getthreadcontext-dr-mhook-ntgetcontextthread.md) | verified | medium | 2026-12-15 |
| [绕过 Unbalance Stack 反沙箱检测：堆上新建私有栈 + 下移 ESP/RSP 到 canary 之下，再恢复原函数字节完成栈迁移 Hook](code-analysis-reverse-anti-debug-unbalance-stack-canary-heap-stack-shift-hook-evasion.md) | verified | medium | 2026-12-14 |
| [绕过 WMI 监控的固件表虚拟机识别：GetSystemFirmwareTable('RSMB') 解析 SMBIOS Type 1 的厂商与序列号判定 VMware](code-analysis-reverse-anti-debug-smbios-firmware-table-vm-identification.md) | verified | high | 2026-12-13 |
| [调试堆尾部 0xABABABAB 反调试：HeapLock+HeapWalk 遍历 BUSY 堆块查 lpData+cbData 处 4 字节魔数，调试器启动时系统自动开调试堆（未初始化 0xBAADF00D、已释放 0xFEEEFEEE）](code-analysis-reverse-anti-debug-debug-heap-tail-abababab-heapwalk.md) | draft | high | 2026-12-25 |
| [调试对象内核机制反调试：TEB+0xF24 调试对象句柄、EPROCESS.DebugPort 关联与 DbgkpSendApiMessage 事件队列](code-analysis-reverse-anti-debug-debug-object-teb-f24-debugport.md) | verified | medium | 2026-11-15 |
| [软件断点(0xCC)检测的函数级校验和：CalcFuncCrc 累加 DebuggeeFunction..DebuggeeFunctionEnd 字节与 g_origCrc 比对，需 #pragma auto_inline(off)、/INCREMENTAL:NO 防跳转桩；绕过是定位校验代码并篡改返回值/预期常量](code-analysis-reverse-anti-debug-software-breakpoint-function-crc-checksum.md) | verified | medium | 2026-12-15 |
| [载荷解密前的目标环境门控：只在与预设 Windows 域（或公网 IP）匹配时才解密 C2 配置，沙箱里只见加密块](code-analysis-reverse-anti-debug-domain-public-ip-gate-encrypted-payload.md) | verified | medium | 2026-12-20 |
| [进程名 SHIFT+XOR 哈希黑名单反分析：逐字符生成 32 位哈希比对 VMware/调试器名单，命中即退出](code-analysis-reverse-anti-debug-process-name-hash-shift-xor.md) | verified | medium | 2026-11-10 |
| [针对调试器的反调试：EnumProcesses+GetModuleBaseNameA 或 FindWindowA 检测 OllyDbg 并 TerminateProcess，改名/re-pair 绕过](code-analysis-reverse-anti-debug-debugger-process-window-detect-rename-bypass.md) | verified | high | 2026-11-09 |
| [银狐变种环境检测组合：VMware Tools 目录 + VMware MAC OUI + 鼠标位置轮询 + C:\ProgramData\1.txt 文件标记](code-analysis-reverse-anti-debug-silverfox-vmtools-mac-mouse-checks.md) | verified | high | 2026-11-08 |
| [银狐安装器反虚拟机三件套：vmGuestLib、WMI 热区与 PhysicalDrive0 磁盘容量](code-analysis-reverse-anti-debug-silverfox-installer-vm-detection.md) | verified | high | 2026-11-05 |
| [银狐远控反分析组合：进程关键化防杀、轮询挂起与窗口标题/杀软名单探测](code-analysis-reverse-anti-debug-critical-process-window-title-av-detection.md) | verified | high | 2026-11-06 |
| [陷阱标志 TF 反调试：pushfd/or [esp],0x100/popfd 置位 EFLAGS.TF 后 nop 触发单步异常，被调试时调试器接管异常不进 __except 判为调试；绕过靠不在 pushfd 上单步、在其后下断点继续](code-analysis-reverse-anti-debug-trap-flag-pushfd-single-step-check-bypass.md) | verified | medium | 2026-12-15 |
| [驱动 altitude 指纹识别被重命名的安全产品：Sysmon 改名后仍暴露 385201](code-analysis-reverse-anti-debug-driver-altitude-renamed-security-product.md) | verified | high | 2026-11-18 |
| [驱动用 ObReferenceObjectByName 探测 \Driver\npf 判断 WinPcap/Npcap 抓包监控环境](code-analysis-reverse-anti-debug-npf-driver-presence-sniffer-check.md) | verified | high | 2026-11-08 |
| [黑产样本反虚拟机三查：物理内存容量、%TEMP% 文件数与系统时间种子阈值](code-analysis-reverse-anti-debug-memory-temp-file-time-seeded-vm-checks.md) | verified | medium | 2026-11-11 |
<!-- AUTO-INDEX:END -->

## 新增规范

- 一张卡只描述一个场景/技巧，文件名使用英文 kebab-case。
- frontmatter 必填字段见 `PLAN.md` 第 6 节。
- 新增前必须运行 `python tools/kb.py dedup --draft <file>`。
- 写完后运行 `python tools/kb.py validate`。
