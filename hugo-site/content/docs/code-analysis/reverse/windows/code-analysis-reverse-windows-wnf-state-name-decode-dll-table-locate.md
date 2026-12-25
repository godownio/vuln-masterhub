---
id: code-analysis-reverse-windows-wnf-state-name-decode-dll-table-locate
title: Windows WNF 状态名解码与已知名称表定位：StateName ^ 0x41C64E6DA3BC0074 还原 Version/Lifetime/DataScope/IsPermanent/Unique 位域，在 contentDeliveryManager_Utilities.dll 的 .rdata 表 xref dump 全量状态名与描述
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: windows-wnf-state-name-decode-well-known-table
tags:
- windows
- kernel
- wnf
- state-name
- xor
- reverse-engineering
- ida
- rdata
- dll
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1408
  verified_at: '2026-12-20T06:13:00+08:00'
  notes: 已对照原文与图片核对：WNF_XOR_KEY 与位域公式、WNF_DATA_SCOPE 枚举、0x18 字节三 qword 表结构（.rdata 截图）、WNF_AUDC_CAPTURE=0x2821B2CA3BC4075 异或得 0x4344554100004001 及位域（Ver1/Life0/Scope0/Perm0）、StateNamediffer 用法均一致；未实际加载 DLL 复现。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-wnf-state-name-decode-dll-table-locate/
draft: false
kb_aliases:
- WNF 状态名解码
- WNF_XOR_KEY
- 4739561890659434612
- WNF_STATE_NAME
- WNF_STATE_NAME_INTERNAL
- WNF 已知状态名表
- GetWellKnownWnfStateByName
- contentDeliveryManager_Utilities.dll
- perf_nt_c.dll
- StateNamediffer
---

## 一句话结论

Windows 通知功能（WNF）的 64 位状态名是混淆存储的：与 `WNF_XOR_KEY = 0x41C64E6DA3BC0074` 异或即得明文位域（Version 4 位、Lifetime 2 位、DataScope 4 位、IsPermanent 1 位、Unique 53 位）。要找「哪些 WNF 事件可订阅」，在 `contentDeliveryManager_Utilities.dll`（或 `perf_nt_c.dll`）里对任一已知 WNF 名称串（如 `WNF_SEB_GEOLOCATION`）取交叉引用即可落到 `.rdata` 的已知状态名表：每条 0x18 字节 = 状态名（`dq offset WNF_xxx`）+ 名称串指针 + 描述串指针，按此结构前后展开即可 dump 全量 `{名称, 状态名值, 描述}`，例如 `WNF_AUDC_CAPTURE = 0x2821B2CA3BC4075`（描述：报告当前正在采集音频的全部应用数量与 PID，返回 `WNF_CAPTURE_STREAM_EVENT_HEADER`）。

## 原理

- **状态名混淆与位域**：`ExSubscribeWnfStateChange` 等 WNF 入口收到 `WNF_STATE_NAME` 后先做 `ClearStateName = StateName ^ 0x41C64E6DA3BC0074`，再按位域解释：

  ```c
  #define WNF_XOR_KEY 0x41C64E6DA3BC0074

  ClearStateName = StateName ^ WNF_XOR_KEY;
  Version        = ClearStateName & 0xf;          // 4 bits
  LifeTime       = (ClearStateName >> 4) & 0x3;   // 2 bits
  DataScope      = (ClearStateName >> 6) & 0xf;   // 4 bits
  IsPermanent    = (ClearStateName >> 0xa) & 0x1; // 1 bit
  Unique         = ClearStateName >> 0xb;         // 53 bits
  ```

  - 结构定义即 `WNF_STATE_NAME_INTERNAL { ULONG64 Version:4; Lifetime:2; DataScope:4; IsPermanent:1; Unique:53; }`。
  - `DataScope` 取值即 `WNF_DATA_SCOPE`：`WnfDataScopeSystem=0`、`Session=1`、`User=2`、`Process=3`、`Machine=4`，决定该状态实例的作用范围（谁能看到、谁会收到通知）。
  - `IsPermanent` 标记让状态数据与 ChangeStamp 通过辅助存储跨重启保留。
- **为什么能从 DLL 里挖出事件清单**：`contentDeliveryManager_Utilities.dll` 里有一张「已知 WNF 状态名」表（`GetWellKnownWnfStateByName` 按名字查它）；`perf_nt_c.dll`（Windows 性能分析器）也有同样的表。表项在 `.rdata` 中是定长 0x18 字节的三个 qword：
  - `[+0]` 状态名（IDA 显示为 `dq offset WNF_SEB_GEOLOCATION` 之类带 `WNF_` 名字的符号/常量，对应 64 位 WNF 状态名值）
  - `[+8]` 名称字符串指针（`dq offset aWnf_seb_geoloc ; "WNF_SEB_GEOLOCATION"`）
  - `[+0x10]` 描述字符串指针（`dq offset aGeolocationSer ; "Geolocation service should be started"`）
- **定位方法**：在 IDA 中对任一已知 WNF 名称字符串搜字符串并取其 xref，落到表里的名称指针；沿 0x18 步长向高/低地址展开就是整张表，每条描述串说明该事件含义（如 `WNF_AUDC_CAPTURE` 后紧跟 `"Reports the number of, and process ids of all applications currently capturing audio. Returns a WNF_CAPTURE_STREAM_EVENT_HEADER data structure"`）。
- **名称值样例**（原文表格输出）：
  - `WNF_AUDC_CAPTURE = 0x2821B2CA3BC4075`
  - `WNF_A2A_APPURIHANDLER_INSTALLED = 0x41877c2ca3bc0875`
  - `WNF_AAD_DEVICE_REGISTRATION_STATUS_CHANGE = 0x41820f2ca3bc0875`
  - `WNF_AA_CURATED_TILE_COLLECTION_STATUS = 0x41c60f2ca3bc1075`
  - `WNF_AA_LOCKDOWN_CHANGED = 0x41c60f2ca3bc0875`
  - 按公式异或可校验：`WNF_AUDC_CAPTURE` 明文为 `0x4344554100004001`，即 Version=1、Lifetime=0、DataScope=0（System）、IsPermanent=0。
- **StateNamediffer.py 的作用**：把表解析自动化——`-dump` 导出单个 DLL 的表（`-py` 输出 Python 结构 `WNF_NAME { PCHAR Name; ULONG64 Value; }` 及描述注释），`-diff` 对比两个 DLL/两个版本的表差异（新增、删除、改值），用于跟踪系统升级后 WNF 名称的变化；`-v` 打印描述。

## 触发条件

- 手上有目标 Windows 版本的 `contentDeliveryManager_Utilities.dll`（系统 DLL）或 `perf_nt_c.dll`（Windows 性能分析器），以及 IDA、x64dbg 等反汇编工具。
- 需要从 64 位 WNF 状态名反推其位域语义（DataScope/IsPermanent 等），或需要为内核/用户态 WNF 订阅挑选事件名。
- 已知至少一个该 DLL 中的 WNF 名称（用于字符串搜索并取 xref 锚定表位置）；表地址与条目随 DLL 版本变化。
- 不同 Windows 版本/语言版本的 DLL 表内容与条目数量可能不同，需针对目标版本重新 dump。

## 利用步骤

1. 用 IDA 加载目标 DLL；在 Strings 窗口搜任一已知 WNF 状态名（或直接搜 `WNF_` 前缀），选中名称字符串并查看 xref。
2. 在 xref 落点确认表结构：连续三个 qword 分别是状态名（`dq offset WNF_xxx`）、名称串指针、描述串指针，条目间隔 0x18。
3. 以该条目为锚点向高/低地址按 0x18 步长展开，逐条解析（遇到不属表的数据/空指针即停），收集 `(Name, Value, Description)`。
4. 按描述串筛出目标事件——例如 `WNF_AUDC_CAPTURE` 的 "applications currently capturing audio"、`WNF_SEB_GEOLOCATION` 的 "Geolocation service should be started"——取对应 64 位状态名值供后续订阅使用。
5. 若要确认某个 64 位值的属性：`clear = value ^ 0x41C64E6DA3BC0074`，按位域拆出 Version / Lifetime / DataScope / IsPermanent / Unique。
6. 若要跟踪版本差异：对两个版本的 DLL 各 dump 一次表并按 Name 对齐 diff（原文脚本 `StateNamediffer.py -diff file1 file2`，`-o` 指定输出、`-py` 输出 Python、`-v` 打印描述），`-dump` 导出单表。

## PoC

```python
WNF_XOR_KEY = 0x41C64E6DA3BC0074

def decode_wnf_state_name(value: int) -> dict:
    clear = value ^ WNF_XOR_KEY
    return {
        "Version":     clear & 0xF,
        "Lifetime":    (clear >> 4) & 0x3,
        "DataScope":   (clear >> 6) & 0xF,   # 0=System 1=Session 2=User 3=Process 4=Machine
        "IsPermanent": (clear >> 0xA) & 0x1,
        "Unique":      clear >> 0xB,
    }

# WNF_AUDC_CAPTURE：Reports the number of, and process ids of all
# applications currently capturing audio. Returns a WNF_CAPTURE_STREAM_EVENT_HEADER
print(hex(0x2821B2CA3BC4075 ^ WNF_XOR_KEY))          # 0x4344554100004001
print(decode_wnf_state_name(0x2821B2CA3BC4075))
# {'Version': 1, 'Lifetime': 0, 'DataScope': 0, 'IsPermanent': 0, 'Unique': 0x8688aa8200008}
```

DLL 表扫描思路（伪代码）：以名称串 xref 指向的表项为锚点，按 0x18 步长遍历，每条读出三 qword 并解析名称/描述字符串。

```python
# entry = { StateNameValue, PCSTR Name, PCSTR Description }  (0x18 bytes)
def dump_table(anchor, lo=-64, hi=64):
    for off in range(lo * 0x18, hi * 0x18, 0x18):
        e = anchor + off
        name = cstr(qword(e + 8))
        if not name.startswith("WNF_"):
            continue
        yield name, hex(qword(e)), cstr(qword(e + 0x10))
```

## 变体与关联

- **表来源变体**：`perf_nt_c.dll`（Windows 性能分析器）自带同一张已知状态名表，可与 `contentDeliveryManager_Utilities.dll` 交叉验证；`StateNamediffer.py -diff` 即对比两个 DLL/版本的表差异。
- **输出格式**：脚本可导出 C 数组 `WNF_NAME g_WellKnownWnfNames[] = { {"WNF_...", 0x...}, ... }`（注释为描述）或 `-py` 输出 Python 结构，供驱动/脚本直接引用。
- **关联**：[[code-analysis-reverse-windows-wnf-state-change-subscribe-driver-monitor]]（拿到状态名后由内核驱动 `ExSubscribeWnfStateChange` 订阅）；[[binary-pwn-kernel-windows-wnf-paged-pool-spray-hole-digging]]（WNF 另一面：用户态 `NtCreateWnfStateName/NtUpdateWnfStateData` 分页池喷射）；[[binary-pwn-kernel-cve-2021-31956-ntfs-ea-underflow-wnf-token-steal]]（WNF_STATE_DATA 作为池喷对象）。
- **边界**：表地址与条目随 DLL 版本变化；`StateNamediffer.py` 原文只给命令与输出示例（未附源码），实现需自行解析表；状态名解码得到的 DataScope/IsPermanent 只是属性，具体事件能否订阅还取决于调用方（内核/用户态）与系统策略。

## 检测与防御

- 本卡是静态逆向/名称发现手法，本身不产生可检测的运行时行为；WNF 名称表是 Windows 自带 DLL 的数据，无法也不必封堵。
- 防守关注点在下游：非系统/未签名内核驱动调用 `ExSubscribeWnfStateChange` 订阅敏感事件（如 `WNF_AUDC_CAPTURE` 麦克风采集、`WNF_SHEL_DESKTOP_APPLICATION_STARTED` 桌面应用启动），或用户态程序滥用 WNF API 做池喷射——见关联卡的检测项。
- 加固：驱动签名强制、HVCI、Secure Boot、驱动黑名单/ELAM；对 WNF API 的异常批量调用与非白名单驱动的 WNF 订阅做审计/告警。
