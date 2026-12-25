---
id: code-analysis-reverse-anti-debug-getkeyboardlayoutlist-cis-language-gate
title: 反分析键盘布局门控：GetKeyboardLayoutList 枚举 HKL 数组低字 LANGID，命中乌克兰语 0x422 / 俄语 0x419 即置 doFindTargetLang
type: scenario
domain: code-analysis
path: code-analysis/reverse/anti-debug
technique: getkeyboardlayoutlist-cis-language-gate
tags:
- anti-debug
- anti-analysis
- windows
- language
- keyboard-layout
- evasion
- malware-analysis
- cis
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-18'
updated: '2026-12-19'
verification:
  verified_by: V1385
  verified_at: '2026-12-19T12:41:48+08:00'
  notes: 已对照反汇编截图核对 GetKeyboardLayoutList/repne scasw/0x422/0x419 与 doFindTargetLang 置位条件一致，并修正 add esi,esi 为 nBuff x2 的表述；dedup 仅自身 duplicate，related 为 GetUserDefaultLangID 等不同 API 门控；未实机复现
url: /docs/code-analysis/reverse/anti-debug/code-analysis-reverse-anti-debug-getkeyboardlayoutlist-cis-language-gate/
draft: false
kb_aliases:
- GetKeyboardLayoutList 语言门控
- 键盘布局检测反沙箱
- LANG_Russian 0x419
- LANG_Ukrainian 0x422
- 键盘布局 CIS 排除
- repne scasw 扫描 HKL
---

## 一句话结论

Smoke Loader 在运行前调用 `GetKeyboardLayoutList` 取系统已装键盘布局的 HKL 数组，再用 `repne scasw` 按字（WORD）扫描数组中的 `LANG_Ukrainian`（0x422）与 `LANG_Russian`（0x419），据此置 `doFindTargetLang`，是按「装了哪些键盘布局」判定的 CIS 语言门控（原文解读为避开俄/乌用户的分析/感染）。

## 原理

- `GetKeyboardLayoutList(nBuff, lpList)` 返回已装 HKL（键盘布局句柄）的数量；每个 HKL 是 32 位值，低 16 位是 LANGID（俄语 0x0419、乌克兰语 0x0422）。把 HKL 数组按 WORD 扫描即可命中「俄语/乌克兰语键盘布局已安装」。
- 样本反汇编（截图）：`call GetKeyboardLayoutList` → `test eax,eax; jz ...` → `add esi,esi`（把传入的 nBuff 容量×2 换成 WORD 数作扫描长度）→ `mov ecx,esi; mov eax,LANG_Ukrainian(0x422); repne scasw; jz loc_402028` → `mov edi,buffer; mov ecx,esi; mov eax,LANG_Russian(0x419); repne scasw; jnz loc_402028` → `mov [ebp+doFindTargetLang],1`。
- 即：先找乌克兰语 0x422，命中则跳到 loc_402028；否则再找俄语 0x419，未命中同样跳 loc_402028；只有当「乌克兰语没找到而俄语找到」时落到 `doFindTargetLang = 1`。原文把该检查解读为「让俄罗斯和乌克兰的用户不会感染木马」的语言门控。
- 与 `GetUserDefaultLangID` 不同：这里看的是「装了哪些键盘/输入法布局」，不依赖当前 UI 语言，系统语言为英文但装了俄语键盘的 CIS 用户也会被命中。
- 为什么用键盘布局：调用普通 API、不产生明显行为；比读注册表/判断语言更隐。

## 触发条件

- Windows 目标，样本在解密/连接 C2 之前执行环境检查。
- 目标机装了俄语/乌克兰语键盘布局（默认或手动添加）。
- 攻击者用它做地域/语言排除（避免感染 CIS 用户或在 CIS 分析环境中执行）。

## 利用步骤

1. 在样本入口附近找 `GetKeyboardLayoutList` 调用，确认后面跟着 `repne scasw` 扫描与 LANGID 常量。
2. 看扫描的常量（0x419 = LANG_Russian，0x422 = LANG_Ukrainian）及命中后的跳转目标。
3. 若做动态分析：不加俄/乌键盘布局即可通过门控；反过来要触发门控就装上对应键盘布局。
4. 记录分支语义（命中后是退出还是跳过感染）需跟进 loc_402028 之后的代码确认。

## PoC

```c
// 与样本同义的判定示意
HKL list[64];
int n = GetKeyboardLayoutList(64, list);
BOOL hasRU = FALSE, hasUA = FALSE;
for (int i = 0; i < n; i++) {
    WORD lang = LOWORD((DWORD_PTR)list[i]);
    if (lang == 0x0422) hasUA = TRUE;   // LANG_Ukrainian
    if (lang == 0x0419) hasRU = TRUE;   // LANG_Russian
}
BOOL doFindTargetLang = hasRU && !hasUA;   // 样本置位条件（据截图反汇编）
```

## 变体与关联

- 关联：[[code-analysis-reverse-anti-debug-getuserdefaultlangid-cis-language-gate]]（同属 CIS 语言门控家族，用 GetUserDefaultLangID 比对 LANGID 后 ExitProcess；本卡是 GetKeyboardLayoutList 扫 HKL 数组的变体）。
- 其他反分析门控：[[code-analysis-reverse-anti-debug-asyncrat-environment-gate-failfast]]、[[code-analysis-reverse-anti-debug-windows-sandbox-fingerprint-parent-check]]。
- 边界：原文只给出这一张反汇编截图，`loc_402028` 之后的分支未展示，命中后的具体行为（退出/跳过）未能完全确认，故 confidence: medium。

## 检测与防御

- 检测：样本启动阶段调用 `GetKeyboardLayoutList` 后紧跟 `repne scasw` 与 0x419/0x422 常量，是语言门控特征。
- 沙箱分析：默认不装俄/乌键盘布局可绕开；也可装上对比行为。
- 防御：这是样本的规避手段，不是真正的安全控制。
