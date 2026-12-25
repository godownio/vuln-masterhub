---
id: code-analysis-reverse-windows-netsh-disable-nic-window-drop-evade-cloud-av
title: 投放前用 netsh 逐一禁用全部网络接口、落盘完成后恢复：制造断网窗口规避依赖联网的云端查杀与在线鉴定
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: enumerate-nics-netsh-disable-drop-window-enable
tags:
- windows
- evasion
- netsh
- network-interface
- anti-cloud-av
- malware-analysis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1151
  verified_at: '2026-12-13T11:48:41+08:00'
  notes: 已对照原文全文与 34 张图片逐张核对；GetAdaptersAddresses 枚举 FriendlyName、netsh admin=disable/disable 成对调用、Temp 数字文件名落盘再复制改名等行为与截图一致；规避在线鉴定的动机为合理推断且卡片已注明；验证时按图 24 将投放文件名 illuminati.exe 更正为 luminati.exe
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-netsh-disable-nic-window-drop-evade-cloud-av/
draft: false
kb_aliases:
- netsh 断网投放
- 禁用全部网卡防云查杀
- admin=disable 断网窗口
- GetAdaptersAddresses 枚举网卡
- 落盘窗口规避云查
---

## 一句话结论

恶意加载器在落盘/加载下一阶段前，先用 `GetAdaptersAddresses` 枚举本机全部网络适配器名称，对每个接口执行 `cmd /c netsh interface set interface "<名称>" admin=disable` 逐一断开网络，完成恶意文件投放后再以 `admin=enable` 全部恢复——用系统自带 netsh 制造一个短暂断网窗口，使依赖联网上报/云端信誉查询的安全产品在关键动作发生时无法完成在线鉴定。

## 原理

- **为什么断网能提高存活率**：很多安全产品/沙箱依赖联网把可疑文件上传云端或查询信誉库、上报行为；在样本落盘与下一阶段加载的窗口期断网，会使这些在线鉴定失败或延迟，而样本自身此阶段不需要网络，故不受影响。
- **为什么用 netsh 而不是改注册表/驱动**：`netsh interface set interface <name> admin=disable` 是系统自带命令，对指定接口做管理性禁用，等价于设备管理器里禁用网卡；无需额外工具或驱动、兼容性最好，一条命令即可对每个枚举到的接口生效。
- **枚举接口**：`GetAdaptersAddresses`（AF_UNSPEC 等family，GAA_FLAG_* 标志）返回 `IP_ADAPTER_ADDRESSES` 链表，样本取其 `FriendlyName`（如“以太网”“WLAN”）作为 netsh 的参数；恢复阶段再遍历同一列表执行 `admin=enable`。
- **权限前提**：禁用/启用网络适配器需要管理员权限；因此该手法通常出现在已提权或已尝试提权的加载器中（本例首阶段 `run` 先做 IsUserAnAdmin 检查，非管理员先重拉自身）。
- **顺序设计**：先断网 → 再释放（`C:\Windows\Temp` 数字文件名 → 复制为真实名）并加载下一阶段 → 最后恢复网络，保证恢复后远控/窃密阶段的网络通信正常。断网与恢复成对出现，是行为检测的清晰特征。
- **代价与边界**：全量断网会影响用户（网络短暂中断可被发现）；若安全产品使用本地离线引擎/EDR 内核回调，断网无效；系统管理员可审计 netsh 调用与其父进程链。

## 触发条件

- Windows 主机，恶意进程具备管理员权限（或已通过提权拿到）。
- 样本在投放/加载关键阶段不需要联网，且后续阶段需要网络恢复。
- 攻击者以牺牲短暂网络可用性换取规避在线鉴定（本卡动机为对样本行为的合理推断，原文仅记录“禁用主机网络接口/重新启动网络接口”行为）。

## 利用步骤

1. `GetAdaptersAddresses` 取 `IP_ADAPTER_ADDRESSES` 链表，提取每个适配器的 `FriendlyName`。
2. 对每个名称构造并执行 `cmd /c netsh interface set interface "<名称>" admin=disable`。
3. 在断网窗口内完成恶意文件释放（如写入 `C:\Windows\Temp` 后复制为 `lum_sdk32.dll` 等真实文件名）与下一阶段模块加载准备。
4. 再次遍历接口执行 `cmd /c netsh interface set interface "<名称>" admin=enable` 恢复网络。
5. 首阶段进程退出，由已投放的二阶段继续（远控/窃密）。

## PoC

无 PoC（文章为样本分析，未提供可执行载荷）。可复核的关键行为：

```text
枚举：GetAdaptersAddresses 获取 FriendlyName
断网：cmd /c netsh interface set interface "%ls" admin=disable   （逐接口）
落盘：C:\Windows\Temp\11819312 / 11836750 / 11845906 → luminati.exe / lum_sdk32.dll / lum_sdk32.dll.dat
恢复：cmd /c netsh interface set interface "%ls" admin=enable    （逐接口）
```

## 变体与关联

- 同类规避在线鉴定的手法还有：延时休眠/时间检查、关闭或卸载安全产品服务、先释放到白名单目录再执行等；本卡只覆盖“断网窗口”这一种。
- 与 `pentest-lateral-movement-netsh-portproxy-*` 系列不同：那些卡是 netsh 端口代理做流量转发，本卡是 admin=disable 禁用接口做规避。
- 与本批 `code-analysis-reverse-windows-fake-telegram-installer-python36-sideload-xor3a-pe-export-run` 配套：该手法即出现在其首阶段导出函数 `run` 中。

## 检测与防御

- 行为检测：监控 `netsh interface set interface ... admin=disable` / `admin=enable` 的成对调用，重点是父进程为非常规程序、随后伴随文件落盘/服务创建的时刻相关性。
- 系统层：限制普通用户网络配置权限；启用 EDR 对网络接口配置变更与后续文件写行为的关联规则；对全量接口被脚本瞬间禁用的主机告警。
- 防御侧依赖：安全产品尽量使用本地/离线检测与内核回调，降低对联网信誉查询的依赖；断网期间的文件写与内存执行行为仍应被本地引擎拦截。
