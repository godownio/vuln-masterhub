---
id: defense-detection-bisonal-sample-persistence-codepage-fingerprint
title: Bisonal 样本驻留与行为指纹：HKCU Run 的 rundll32 pvcu.dll Qszdez / %Temp% 随机 .tmp 自建启动项、%Temp% 两个 4 位随机数字 VBS 诱饵自删、RC4 34123412 dropper、bisonal 标记串与代码页 866 西里尔检查
type: scenario
domain: defense
path: defense/detection
technique: bisonal-dropper-persistence-codepage-866-fingerprint
tags:
- detection
- windows
- malware-analysis
- bisonal
- persistence
- registry-run
- dropper
- codepage
- ioc
- threat-hunting
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1449
  verified_at: '2026-12-21T02:20:57+08:00'
  notes: 已对照原文与图 03/08/09/11/12 核对：俄罗斯链路 dropper RC4 key 34123412、落 C:\Windows\Temp\pvcu.dll 与俄文诱饵 PDF（图03 表1 哈希一致）、Run 键 vert = rundll32.exe c:\windows\temp\pvcu.dll , Qszdez；韩国链路不加密 EXE 落 %Temp%\[random].tmp、派生名诱饵 PDF、%Temp% 2 个 4 位随机数字 VBS、Run 键 mismyou；代码页 866 检查（cmp CodePage,866；wcscmp ipconfig；MultiByteToWideChar，图08）、bisonal 标记串与 uzqqqvyzm&&,27h,1spptvq1~k（图09）、诱饵 PDF 元数据（PsScript5.dll 5.2.2 / Acrobat Distiller 8.0.0 / Title 20180305170052.hwp / Creator C1B6BFB5C2&，图12）、表3 韩国哈希与路径均一致；IOC 去活/匿名化：域名/IP 均 [.] 形式（含 V1449 补去活的 www.hosting.temprors[.]com），俄方集团/韩国机构与截图真实人名均匿名化，无厂商/来源/作者名；SHA256 作为 triage IOC 原样保留；原文无版本区间，未设 affected_versions；dedup 除自身外 top 候选（xagent 0.8426、proram 0.8389、Ryuk、temp-hidden-dll 0.827 等同篇姐妹卡 new）均非 Bisonal 家族，dedup_review 成立；未本地复跑。
url: /docs/defense/detection/defense-detection-bisonal-sample-persistence-codepage-fingerprint/
draft: false
kb_aliases:
- Bisonal 样本指纹
- pvcu.dll Qszdez
- Run 键 vert
- Run 键 mismyou
- Bisonal 代码页 866
- bisonal marker 字符串
- 西里尔 UTF-16 转换
- Bisonal dropper
---

## 一句话结论

2018 年 Bisonal 变种的两条落盘链可用一组稳定指纹做主机/样本 triage：俄罗斯链路 dropper 用 RC4 key `34123412` 解出 Bisonal DLL 与俄文诱饵 PDF 写到 `C:\Windows\Temp\`（`pvcu.dll`）并建 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 值 `vert` = `rundll32.exe c:\windows\temp\pvcu.dll , Qszdez`；韩国链路 dropper 代码不同，把未加密的 Bisonal EXE 与「dropper 文件名去 .exe 再补 .pdf」派生的诱饵 PDF 放到 `%Temp%\[random].tmp` 等路径，并在 `%Temp%` 生成 2 个 4 位随机数字名 VBS（一个打开诱饵 PDF、一个删除 dropper 与 VBS），EXE 自建 Run 值 `mismyou` = `%Temp%[random].tmp`。主模块在 shell access 命令后检查系统代码页是否 866（Cyrillic）且命令不是 `ipconfig`，是则经 `MultiByteToWideChar` 把结果转 UTF-16；旧样本 `.data` 中有 `bisonal` 标记串（恶意软件名来源）。

## 原理

- **俄罗斯投放链**：伪装成某俄方大型高科技集团（发信与签名均为俄文、主题为国防企业保障房建设项目）的鱼叉邮件带 `.exe` 附件（邮件客户端里不显示为 PDF，保存到本地后显示为 PDF）；打开后 dropper 在自身主体尾部藏有加密的 Bisonal DLL 和恶意诱饵文件（诱饵为该集团官网 2018-01-30 的文章，内容与邮件正文一致）。dropper 用 RC4 与 key `34123412` 解密，写到 `C:\Windows\Temp\pvcu.dll` 与 `C:\Windows\Temp\` 下俄文文件名诱饵 PDF 并执行。
- **Run 键驻留（DLL 版）**：dropper 创建 `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` 值 `vert` = `rundll32.exe c:\windows\temp\pvcu.dll , Qszdez`，重启后由 rundll32 以导出名 `Qszdez` 加载 DLL；DLL 版自己不写注册表。
- **韩国投放链**：同样伪装 PDF 投放；dropper 功能与俄罗斯版相似但代码完全不同：安装**不加密**的 Bisonal EXE 到 `%Temp%\[random].tmp` 与诱饵 PDF（同目录；文件名由 dropper 文件名去掉 `.exe` 再补 `.pdf` 派生，原文示例 `ABCDEFG.pdf.exe` → `ABCDEFG.pdf.pdf`）；俄罗斯样本把 exe/pdf 偏移量硬编码在代码里，韩国样本则把偏移量附加在 dropper 文件末尾。诱饵 PDF 内容为韩国海上执法机构招聘信息（与官网一致）；PDF 元数据显示由官网 HWP 附件直接转换（Title `20180305170052.hwp`、Creator `C1B6BFB5C2&`、CreatorTool `PsScript5.dll Version 5.2.2`、Producer `Acrobat Distiller 8.0.0 (Windows)`、CreateDate 2018-03-06）。
- **VBS 辅助**：韩国 dropper 在 `%Temp%` 下创建 2 个随机 4 位数字名的 VBS 脚本，一个打开诱饵 PDF，另一个删除 dropper 自身与这些 VBS，实现「先展示诱饵、再抹掉投递物」。
- **EXE 版自建驻留**：韩国 EXE 变体与 DLL 版几乎相同，三点不同：自己创建注册表 Run 值 `mismyou` = `%Temp%[random].tmp`；C2 域名不同（`games.my-homeip[.]com:443`）；活动代号不同（`pmo`）。相同点：RC4 key `78563412` 解密 C2 域名、缺右括号 UA、初始信标 `81b2a8977ea31b91`、同一套后门命令（0xC8 起）与代码页检查。
- **Cyrillic 代码页检查**：后门收到 shell access 命令后检查系统代码页；若为西里尔（Cyrillic，866）且命令不是 `ipconfig`，就把命令结果文本从 Cyrillic 代码页转成 UTF-16（反汇编可见 `cmp CodePage, 866` → `wcscmp(command, "ipconfig")` → `MultiByteToWideChar` 调用）；其他 ANSI 代码页同样转 UTF-16。目的是避免在俄语系统上回传结果乱码。该检查也存在于旧样本（2012 样本、2014 样本）中。
- **`bisonal` 标记串**：2012 年样本 `43459f5117bee7b49f2cee7ce934471e01fb2aa2856f230943460e14e19183a6` 含 maker 字符串 `bisonal`（恶意软件名字的来源），也是把新样本归为 Bisonal 同族的标识；`.data` 中可见 `'bisonal',0` 与 `'uzqqqvyzm&&',27h,'1spptvq1~k',0`。注意 2014/2018 样本不再带此 marker。
- **样本 SHA256（2018 两起活动）**：俄罗斯——Dropper `b1da7e1963dc09c325ba3ea2442a54afea02929ec26477a1b120ae44368082f8`、Bisonal DLL `1128D10347DD602ECD3228FAA389ADD11415BF6936E2328101311264547AFA75`、俄文诱饵 PDF `F431E0BED6B4B7FFEF5E40B1B4B7078F2538F2B2DB2869D831DE5D7DF26EE6CD`；韩国——Dropper `0641fe04713fbdad272a6f8e9b44631b7554dfd1e1332a8afa767d845a90b3fa`、Bisonal EXE `359835C4A9DBE2D95E483464659744409E877CB6F5D791DAA33FD601A01376FC`、诱饵 PDF `B2B764597D097FCB93C5B11CBD864AB1BCB894A2A1E2D2DE1C469880F612431C`。
- **C2 基础设施**：2018 俄罗斯 `kted56erhg.dynssl[.]com`、`euiro8966.organiccrap[.]com`（解析到 `116.193.155[.]38`），2018 韩国 `games.my-homeip[.]com`；均使用免费 DDNS。

## 触发条件

- Windows 主机出现 `C:\Windows\Temp\pvcu.dll`、`C:\Windows\Temp\*.pdf` 俄文诱饵、`%Temp%\[随机].tmp`、`%Temp%` 下 4 位数字名 `.vbs` 等文件；
- `HKCU\...\CurrentVersion\Run` 出现 `vert`（rundll32 加载 Temp 目录 DLL）或 `mismyou`（指向 `%Temp%\*.tmp`）；
- 可疑样本：`.exe` 尾部内嵌 PDF（诱饵）与加密 DLL/EXE；PDF 元数据呈现 `PsScript5.dll` + `Acrobat Distiller` 组合且 Title 为 `.hwp`；
- 主机编码为俄语（代码页 866）且 shell 命令输出被转成 UTF-16，可作为该家族的旁证。

## 利用步骤

1. **查注册表 Run 键**：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 中搜索值 `vert`（数据形如 `rundll32.exe c:\windows\temp\pvcu.dll , Qszdez`）与 `mismyou`（指向 `%Temp%\*.tmp`）。
2. **查落盘**：`C:\Windows\Temp\pvcu.dll` 与同目录俄文 `.pdf`；`%Temp%` 下随机名 `.tmp` 与 4 位数字名 `.vbs`（`^\d{4}\.vbs$`），以及同目录与 dropper 同名派生的诱饵 PDF。
3. **样本静态 triage**：比对上述 SHA256；用 RC4 key `34123412` 尝试解密俄罗斯样本尾部数据；搜字符串 `ks8d`/`akspbu.txt`、`bisonal`（旧样本）、`78563412`/`34123412`、`pvcu.dll`。
4. **行为/反汇编确认**：检查 `CodePage == 866`、`wcscmp("ipconfig")`、`MultiByteToWideChar` 的调用组合；检查 rundll32 导出名 `Qszdez` 这类无意义随机导出。
5. **诱饵 PDF 印证**：看 PDF 元数据（CreatorTool `PsScript5.dll Version 5.2.2`、Producer `Acrobat Distiller 8.0.0`、Title 为 `.hwp`）与文件名派生规律（`.pdf.exe` → `.pdf.pdf`），判断其为 dropper 释放的诱饵。

## PoC

只读排查命令（hunting 用，不执行样本）：

```powershell
# Run 键
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' | Format-List

# 典型落盘与诱饵
Get-ChildItem C:\Windows\Temp -Include pvcu.dll,*.pdf -Recurse -ErrorAction SilentlyContinue
Get-ChildItem $env:TEMP -Include *.vbs,*.tmp -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -match '^\d{4}\.(vbs|tmp)$' }
```

```yara
rule Bisonal_2018_strings {
  strings:
    $a = "ks8d" ascii
    $b = "akspbu.txt" ascii
    $c = "pvcu.dll" ascii nocase
    $d = "Qszdez" ascii
    $e = "bisonal" ascii   // 仅旧样本
  condition: 2 of them
}
```

## 变体与关联

- **DLL 版（俄罗斯 2018）**：dropper RC4 key `34123412`；落 `C:\Windows\Temp\pvcu.dll` + 俄文诱饵 PDF；Run `vert` → rundll32 `Qszdez`；活动代号 `0425god`。
- **EXE 版（韩国 2018）**：dropper 不加密载荷、偏移量附在文件末尾；落 `%Temp%\[random].tmp` + 派生名诱饵 PDF + 两个 4 位随机数字 VBS；Run `mismyou`；活动代号 `pmo`。
- **旧样本**：2012 代 `1031`（XOR，含 `bisonal` 标记串，C2 `jennifer998.lookin[.]at` / `196.44.49[.]154`）；2014 韩国 `0919-1`（RC4，C2 `www.hosting.temprors[.]com`，无 marker）。
- 关联：[[defense-detection-bisonal-http-c2-rc4-beacon-protocol]]（同一变种的 C2 协议与流量识别/解密）。

## 检测与防御

- **检测**：Registry 监控 `CurrentVersion\Run` 新增指向 `rundll32.exe` + `Temp` 目录 DLL 或 `%Temp%\*.tmp` 的值；文件监控 `C:\Windows\Temp` 下 DLL/PDF、`%Temp%` 下 4 位数字名 VBS；进程血缘 `wscript.exe` 拉起 PDF 后自删；邮件/附件沙箱对 `.pdf.exe`/双扩展名 `.exe` 拦截。
- **防御**：限制普通用户写 `Run` 键与 `Windows\Temp`/`%Temp%` 执行；对 rundll32 从 Temp 目录加载 DLL 做规则阻断；封禁 C2 域名/IP 与 DDNS；样本哈希与上述字符串入库为 YARA/IOC；对俄语系统（代码页 866）下的 UTF-16 转换输出保持关注。
