---
id: defense-detection-memory-yara-meterpreter-metsrv-reflectiveloader-stdapi
title: 内存检测/取证 Meterpreter：Volatility yarascan 加载 YARA 规则，以 metsrv.dll 后接 00 00 与 ReflectiveLoader 的字节串 + stdapi_ 字符串（ascii nocase）命中注入进程
type: scenario
domain: defense
path: defense/detection
technique: memory-yara-meterpreter-metsrv-reflectiveloader-stdapi
tags:
- yara
- yarascan
- volatility
- memory-forensics
- meterpreter
- metsrv
- reflective-loader
- stdapi
- detection
- threat-hunting
- windows
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1448
  verified_at: '2026-12-21T01:43:40+08:00'
  notes: 已对照原文全文与关键图（06 fm.yara 规则、07 yarascan 命中 svchost.exe pid 620）核对：YARA 规则 $a={6D 65 74 73 72 76 2E 64 6C 6C 00 00 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72}、$b="stdapi_" ascii nocase、condition $a and $b、yarascan -y/-Y/-p 用法、VirusTotal 620.dmp 1/58 Ikarus Gen.HackTool.MeterPreter 均与原文一致（截图 meta 字段确为 desrciption 拼写）；未含作者/IP 等真实 IOC；dedup 候选非同链。未本地复跑。
url: /docs/defense/detection/defense-detection-memory-yara-meterpreter-metsrv-reflectiveloader-stdapi/
draft: false
kb_aliases:
- Meterpreter 内存 YARA 规则
- yarascan 检测 Meterpreter
- metsrv.dll ReflectiveLoader 特征
- stdapi_ 字符串
- Find_Meterpreter 规则
- 内存 YARA 找注入进程
---

## 一句话结论

Meterpreter 以反射 DLL 方式把 metsrv.dll 加载进宿主进程，内存里会同时残留「`metsrv.dll` + `\0\0` + `ReflectiveLoader`」字节串和大量 `stdapi_` 前缀字符串；用 Volatility 的 `yarascan -y <rule>` 加载同时要求这两者的 YARA 规则扫内存镜像，可直接在注入进程（原文 svchost.exe，pid 620）里命中 Meterpreter，不必先定位可疑进程。

## 原理

- **反射加载残留**：Meterpreter 核心 metsrv.dll 通过导出函数 `ReflectiveLoader` 反射加载进宿主进程；内存中的 metsrv 映像保留了 DLL 名与导出名相邻的字节序列，原文规则的 `$a` 就是 `{ 6D 65 74 73 72 76 2E 64 6C 6C 00 00 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }`（即 `metsrv.dll\0\0ReflectiveLoader`）。
- **stdapi 字符串**：Meterpreter 的 stdapi 扩展把 `stdapi_sys_config_*`、`stdapi_std_*` 等一批 `stdapi_` 开头的命令/函数名字符串留在内存里，`$b = "stdapi_" ascii nocase` 作为第二特征；规则 `condition: $a and $b` 要求两条同时出现（同一扫描块）才命中，降低单字符串误报。
- **yarascan 用法**：Volatility 的 `yarascan` 把 YARA 规则应用到内存镜像——`-y <file>` 加载规则文件、`-Y "<rule>"` 直接给行内规则、`-p <pid,...>` 限定进程；命中时输出规则名、进程名/PID、命中地址与十六进制转储。
- **交叉验证**：原文先由 netscan 看到可疑外联、malfind 发现 svchost.exe（pid 620）有 `PAGE_EXECUTE_READWRITE` 的异常 VAD，`procdump`/`memdump` 提取后送 VirusTotal，Ikarus 报 `Gen.HackTool.MeterPreter`；随后 `yarascan -y fm.yara` 的输出直接显示 `Rule: Find_Meterpreter`、`Owner: Process svchost.exe Pid 620`，转储里是 `stdapi_...` 字符串。
- **局限**：字符串/YARA 规则可被改造（改名、去字符串、换自定义加载器）绕过；命中后仍需结合进程行为、注入区与外联判断。

## 触发条件

- 有 Windows 内存镜像（或进程 dump）及匹配的 Volatility profile/符号；
- 目标进程内有 Meterpreter（反射加载的 metsrv.dll 与 stdapi 字符串仍在内存）；
- 能编写并加载自定义 YARA 规则（`-y` 规则文件或 `-Y` 行内规则）。

## 利用步骤

1. 写规则文件 `fm.yara`（内容见 PoC）。
2. 对内存镜像执行 `python vol.py -f <image> --profile=<profile> yarascan -y fm.yara`（可用 `-p <pid,...>` 缩小范围）。
3. 读命中：原文为 `Rule: Find_Meterpreter`、`Owner: Process svchost.exe Pid 620`，命中块转储可见 `stdapi_sys_config_...` 等字符串。
4. 交叉验证：`malfind -p 620` 看 RWX 注入区；`procdump -p 620 -D dump` / `memdump -p 620 -D dump` 后送 VirusTotal 或 strings 复核；`netscan` 看该进程/主机的可疑外联。
5. 按命中的进程与句柄、外联继续排查持久化与横向痕迹。

## PoC

```yara
rule Find_Meterpreter
{
    meta:
        description = "it's the Meterpreter!"
    strings:
        $a = { 6D 65 74 73 72 76 2E 64 6C 6C 00 00 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }
        $b = "stdapi_" ascii nocase

    condition:
        $a and $b
}
```

```bash
python vol.py -f image.raw --profile=Win7SP1x86 yarascan -y fm.yara
# 命中输出示例：Rule: Find_Meterpreter / Owner: Process svchost.exe Pid 620
# 转储片段：stdapi_sys_config_... 、stdapi_... 字符串
```

说明：原文截图里 meta 字段名拼作 `desrciption`，不影响规则匹配。

## 变体与关联

- 关联（攻击视角）：[[pentest-c2-msf-migrate-metsrv-payload-reflective-loader]]（metsrv.dll 反射加载载荷构造）、[[pentest-c2-reflective-dll-remote-injection-marker-loader]]、[[pentest-c2-cs-stage-strrep-yara-string-evasion]]（同类 YARA 字符串特征被替换绕过）。
- 关联（检测视角）：[[defense-detection-yara-memory-hunt-feature-authoring-batch-scan]]（YARA 内存狩猎/规则编写）、[[defense-detection-asyncrat-loki-yara-file-memory-scan]]（自建 RAT YARA 字符串）、[[pentest-c2-beacon-memory-signature-hunt-patch-evasion]]（Beacon 内存特征定位与消除）。
- 关联（取证流程）：[[defense-forensics-memory-netscan-malfind-dump-injected-process]]（netscan→malfind→dump 定位注入进程）、[[defense-forensics-volatility2-cmdline-hashdump-netscan-triage]]。
- 变体：Volatility3 用 `windows.yarascan` 插件（`--yara-file`/`--yara-rules`）；也可对 procdump 得到的进程 dump 直接用 YARA 工具扫；字符串特征被拆/加密时可换行为或流量特征。
- 边界：Meterpreter 载荷被去字符串/换加载器（不保留 `metsrv.dll\0\0ReflectiveLoader`、`stdapi_`）时该规则失效。

## 检测与防御

- 检测：内存镜像/进程 dump 全量 YARA 扫描加入该类规则；系统进程（svchost.exe 等）出现 RWX 注入区 + 可疑外联 + `stdapi_` 字符串组合时告警。
- 防御：EDR 内存扫描与反射加载防护（CFG/ACG 等缓解）、及时取证隔离；规则持续回归测试，控制误报。
- 取证注意：进程 dump 送多引擎时常见单引擎误报，结果需结合来源进程与行为判断。
