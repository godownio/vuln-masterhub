---
id: defense-hardening-windows-ransomware-mutex-disk-serial-immunization
title: 勒索样本互斥量免疫：样本以「m+硬盘序列号」建单实例互斥量，预先创建同名互斥量使其启动即退出
type: scenario
domain: defense
path: defense/hardening
technique: ransomware-mutex-preexisting-immunization
tags:
- windows
- ransomware
- mutex
- immunization
- hardening
- defense
- disk-serial
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1532
  verified_at: '2026-12-22T13:40:43+08:00'
  notes: 已对照原文第 3 节免疫方案核对：样本取硬盘序列号前加 m 创建互斥量、已存在则退出，预先创建同名互斥量可免疫，与原文一致；互斥量名具体格式与 API 原文未给出，PoC 为最小示意并已注明；affected_versions 原文未标注，不设置。
url: /docs/defense/hardening/defense-hardening-windows-ransomware-mutex-disk-serial-immunization/
draft: false
kb_aliases:
- 互斥量免疫
- 勒索软件免疫
- 预创建互斥量
- m+硬盘序列号 互斥量
- Spore 免疫方案
- 单实例互斥量 防护
---

## 一句话结论

针对把“单实例互斥量”当作运行开关的勒索样本（Spore 以硬盘序列号前加 `m` 命名互斥量，已存在则直接退出），受害者可在样本运行前用同名互斥量预先占位，使样本每次启动都判定“已有实例在运行”而退出，达到免疫效果；这是原文分析者给出的免费预防措施，与勒索站点售卖的付费“免疫”服务不是同一机制。

## 原理

- **样本的单实例互斥量**：样本取硬盘序列号，在前面加 `m` 组成互斥量名并创建；若该互斥量已存在则直接退出（原文：获取硬盘序列号之后，前面加上m，创建互斥量，并且已经创建则退出）。这是防多开（也避免重复加密）的常见设计。
- **免疫原理**：在样本运行前，由防护程序/脚本用同一规则算出互斥量名并创建（持有句柄不释放）；样本启动时创建同名互斥量会得到“已存在”的结果，从而走退出分支，不进入加密流程。
- **为什么可行**：该检查位于加密之前（在读取 `ntdll.dll` 版本、判断 `/u` 参数、解密公钥与 HTML、生成密钥、加密文件之前），提前占位可阻断后续全部动作。
- **依赖与限制**：互斥量名依赖本机硬盘序列号，需在目标机上计算；互斥量在进程退出/重启后消失，需持久化（开机脚本、计划任务或常驻程序）；若样本版本更换命名规则（加前后缀、改用 GUID 等）则失效；原文样本还检查 `/u` 参数（原文未说明该分支行为，疑似解密/卸载）。

## 触发条件

- 目标为 Windows 主机，样本按“`m` + 硬盘序列号”命名单实例互斥量并在已存在时退出（Spore 家族样本）。
- 需要在样本运行前创建并持有同名互斥量（可在开机脚本、计划任务或常驻程序中创建）。
- 已知本机硬盘序列号（或由 `GetVolumeInformation` 读取）用于计算互斥量名。

## 利用步骤

1. 分析样本：定位硬盘序列号读取与互斥量创建逻辑，确认命名规则（`m` + 序列号）与“已存在则退出”的分支。
2. 在目标机读取硬盘序列号，按同一规则计算互斥量名。
3. 用 `CreateMutex` 创建并持有该互斥量（示例见 PoC）。
4. 保持进程运行（或定期重复创建），再运行样本验证其直接退出、不加密文件。
5. 持久化：开机脚本/计划任务在用户登录时创建互斥量并常驻。

## PoC

```c
// 伪代码：按原文命名规则预创建互斥量（仅示意，原文未给出具体格式）
DWORD serial = GetVolumeSerialNumber("C:\\");   // 与样本取同一块盘的序列号
char name[64];
snprintf(name, sizeof(name), "m%lu", serial);    // 原文：硬盘序列号前加 m
HANDLE h = CreateMutexA(NULL, FALSE, name);
if (GetLastError() == ERROR_ALREADY_EXISTS) {
    // 已有实例（可能是免疫占位或样本已在运行）
}
// 保持进程存活并持有句柄；样本启动时 CreateMutex 得到 ERROR_ALREADY_EXISTS 后退出
```

说明：原文未给出互斥量名的具体格式（`m` 与序列号的进制表示）与所用 API，上例为按原文描述的最小示意；原文未执行验证。

## 变体与关联

- 同篇其他卡：[[code-analysis-reverse-windows-spore-ransomware-rsa-aes-keyfile-crc32]]（密钥模型）、[[code-analysis-reverse-windows-spore-ransomware-folder-shortcut-lnk-cmd-type-tmp-reexec]]（快捷方式感染复发）、[[code-analysis-reverse-windows-spore-ransomware-one-byte-docx-crash-decoy]]（崩溃诱饵）。
- 同类“样本自带开关”的免疫思路：部分勒索样本检测特定文件是否存在则退出（如 [[code-analysis-reverse-windows-sage-ransomware-three-party-curve25519-chacha20]] 提到创建 `C:\Temp\lol.txt` 可使其退出），或检测语言/区域后退出；均属样本自身开关，非通用防御，且只对该样本/版本有效。
- 与勒索站点的付费“免疫”服务的区别：后者是运营方在解密站点售卖的商业选项，原文未说明其机制；本卡是分析者基于互斥量行为给出的本地预防措施。

## 检测与防御

- 检测：进程创建名为 `m<数字>` 的互斥量；样本启动前是否已存在同名互斥量。
- 防御：上述互斥量占位免疫；离线/不可变备份；限制普通用户执行未知样本；EDR 监控互斥量创建与批量文件加密行为。
- 边界：免疫依赖样本仍使用同一互斥量命名规则；重启后需重新占位；不能替代备份与补丁等通用措施。
