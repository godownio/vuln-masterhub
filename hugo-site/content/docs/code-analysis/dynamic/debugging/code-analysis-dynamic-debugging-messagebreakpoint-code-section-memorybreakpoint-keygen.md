---
id: code-analysis-dynamic-debugging-messagebreakpoint-code-section-memorybreakpoint-keygen
title: OllyDbg 消息断点 + 代码段内存访问断点定位按钮序列号校验并写 keygen：GetWindowTextA 取 Name/Serial，((name[i]%10)^i+2)%10 与 serial[i]%10 逐位比较
type: scenario
domain: code-analysis
path: code-analysis/dynamic/debugging
technique: ollydbg-messagebreakpoint-code-memorybreakpoint-serial-keygen
tags:
- reverse
- ollydbg
- dynamic-analysis
- message-breakpoint
- memory-breakpoint
- keygen
- crackme
- windows
- getwindowtexta
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-15'
updated: '2026-12-15'
verification:
  verified_by: V1299
  verified_at: '2026-12-15T08:43:45+08:00'
  notes: 已对照原文全文与全部 30 张图核对：GetWindowTextA 取 Serial(0x403242)/Name(0x403236)、HardCoded 逐字节比较、按钮消息断点 WM_LBUTTONUP(0x202) 与 .text 内存访问断点一步一断、((name[i]%10)^i+2)%10 与 serial[i]%10 逐位比较、keygen HELLO→JFBCA 与 while(j<'A') j+=10 修正均与图 06-28 一致；与 ollydbg-memory-breakpoint-registration-keygen 的入口/算法/PoC 均不同，并列保留；未实测
url: /docs/code-analysis/dynamic/debugging/code-analysis-dynamic-debugging-messagebreakpoint-code-section-memorybreakpoint-keygen/
draft: false
kb_aliases:
- 对话框按钮消息断点
- 代码段内存访问断点单步定位
- WM_LBUTTONUP 定位校验代码
- GetWindowTextA 断点
- name serial keygen
- 可见字符 keygen 修正
---

## 一句话结论

对一个“硬编码序列 + Name/Serial 注册”对话框 crackme：硬编码值用 `GetWindowTextA` 断点加 `Ctrl+F9`/`F7` 回主模块读出（逐字节比较，值为 `"HardCoded"`）；Name/Serial 校验先在 OllyDbg 窗口列表对按钮设消息断点（`WM_LBUTTONUP`=0x202）断在点击回调，再对 `.text` 代码段设内存访问断点让 `F9` 变成一步一断直达处理代码；逻辑为 `s[i]=((name[i]%10)^i+2)%10` 与 `s2[i]=serial[i]%10` 前 5 位逐位相等，据此写 keygen（结果加 10 直到可见字符 >= 'A'），`HELLO` → `JFBCA` 验证通过。

## 原理

- **输入读取 API**：原文先给 `GetDlgItemTextA` 下断点没断下，改 `GetWindowTextA` 才断下；两次 `GetWindowTextA` 把 Serial 读到 `0x403242`（Count 0x20）、Name 读到 `0x403236`（Count 0x8），`hWnd=Edit` 控件。
- **Hardcoded 校验**：`GetWindowTextA` 把输入写到 `0x403215` 后，与 `0x401353` 处字符串逐字节比较（`mov cl,[eax]; mov dl,[ebx]; cmp cl,dl; jnz fail; inc eax; inc ebx` 直到 `[eax]==0`），相等弹 “Congratulations, you got the hard coded serial”，对应字符串为 `"HardCoded"`。
- **消息断点定位按钮回调**：对话框的点击由系统对话框消息分发处理，直接在按钮代码上下断不方便；OllyDbg 工具栏 W 打开窗口列表，对 `Name/Serial Check` Button 设**消息断点**（消息 202 `WM_LBUTTONUP`，中断在任意窗口），点 CHECK 后断在 WinProc 内（栈上可见 `hWnd=Button`、`Message=WM_LBUTTONUP`）。
- **代码段内存访问断点当“单步”用**：从消息回调断下后，在内存窗口对 `code`/`.text` 段设内存访问断点——代码段每条指令执行都会触发（页级异常），`F9` 就变成“一步一断”，很快落到处理序列号的代码；到位后删除该内存断点再正常调试。
- **Name→s 算法**（`[403463]`=5 为循环上限）：对 name 前 5 字节逐字节做 `edx = name[i] % 0xa; edx = (edx ^ i) + 2; if (edx % 0xa >= 0xa) edx -= 0xa; s[i] = edx;`（汇编：`movsx eax,[esi+ebx]; cdq; idiv 0xa; xor eax,ebx; add edx,2; cmp dl,0xa; jl; sub dl,0xa; mov [edi+ebx],dl`）。
- **Serial→s2 算法**（`[403467]`=5）：`s2[i] = serial[i] % 0xa;`（`movsx eax,[esi+ebx]; cdq; idiv 0xa; mov [edi+ebx],dl`）。
- **比较**：`for (i=0; i<5; i++) if (s[i] != s2[i]) fail;`，5 个数字逐位相等才成功。
- **Keygen 的可见字符修正**：s[i] 是 0..9 不可见；输入框要可见字符，故 `j = s[i]; while (j < 'A') j += 10;` 把每位加 10 抬到 ASCII >= 0x41。原文算法输入 `HELLO` 输出 `JFBCA`，程序弹窗 “Good job, now keygen it.” 验证通过。
- **为什么能还原**：校验只在局部做 `%10`、`^i`、`+2`、`%10` 的可逆小算术，无加密/签名；输入来自明文 Edit 控件，硬编码字符串也在 `.rdata`。

## 触发条件

- 原生 Win32 对话框程序，按钮点击触发注册校验、Edit 控件取输入，无壳/无强反调试。
- 调试器支持消息断点与内存断点（OllyDbg）；消息断点要在窗口创建后设置。
- 校验在本地完成、算法为简单算术/按位运算，可直接逆推。

## 利用步骤

1. **硬编码序列**：OllyDbg 运行后在 `GetWindowTextA` 下断（`GetDlgItemTextA` 不断），输入任意值点 “check hardcoded” 断下；`Ctrl+F9` 执行到返回，`F7` 回主模块；看逐字节比较循环，读出 `"HardCoded"`，回填验证成功。
2. **消息断点**：程序运行至主界面，点工具栏 W 打开窗口列表并刷新，找到 `Name/Serial Check` Button，右键“在 ClassProc 上设消息断点”，消息 `202 WM_LBUTTONUP`、中断在任意窗口；点按钮，程序断在消息分发内部。
3. **代码段内存断点**：点工具栏 M 打开内存窗口，选 `.text(code)` 段右键“设置内存访问断点”；`F9` 运行（一步一断）直到进入处理 Serial 的代码，随后删除该断点。
4. **跟读逻辑**：`GetWindowTextA` 两次分别读 Serial→`0x403242`、Name→`0x403236`；Name 循环算 s[5]、Serial 循环取 `%10` 得 s2[5]；比较 5 位相同否则失败。
5. **写 keygen**：按 `s[i]=((name[i]%10)^i+2)%10` 求 5 个数字，再 `while(j<'A') j+=10` 转可见字符；输入 Name 得到 Serial 验证。

## PoC

原文校验逻辑（据 IDA 注释整理）：

```c
GetWindowTextA(hWnd_Edit, serial_buf = 0x403242, 0x20);
GetWindowTextA(hWnd_Edit, name_buf   = 0x403236, 0x8);
for (i = 0; i != 5; i++) {           /* [0x403463] = 5 */
    edx = name_buf[i] % 0xa;
    edx = (edx ^ i) + 2;
    if (edx % 0xa >= 0xa) edx -= 0xa;  /* 等价 edx %= 10 */
    s[i] = edx;
}
for (i = 0; i != 5; i++) {           /* [0x403467] = 5 */
    s2[i] = serial_buf[i] % 0xa;
}
for (i = 0; i < 5; i++)
    if (s[i] != s2[i]) fail();
```

```c
/* 原文 keygen（Input: HELLO -> Output: JFBCA） */
#include <stdio.h>
int main(void)
{
    int i, j;
    char name[10], s[10];
    printf("please input five chars : ");
    scanf("%s", name);
    for (i = 0; i < 5; i++) {
        s[i] = (name[i] % 10) ^ i;
        s[i] = (s[i] + 2) % 10;
    }
    for (i = 0; i < 5; i++) {
        j = s[i];
        while (j < 'A') { j += 10; }
        printf("%c", j);
    }
    printf("\n");
    return 0;
}
```

```asm
; 关键指令（原文 IDA 注释）
; Name:  movsx eax,byte ptr ds:[esi+ebx]
;        cdq / idiv ecx(0xa)  ; edx = name[i] % 0xa
;        xor eax,ebx / add edx,2 / cmp dl,0xa / jl / sub dl,0xa
;        mov byte ptr ds:[edi+ebx],dl
; Serial: movsx eax,byte ptr ds:[esi+ebx]
;        cdq / idiv ecx(0xa) ; mov byte ptr ds:[edi+ebx],dl
```

## 变体与关联

- 关联：[[code-analysis-dynamic-debugging-ollydbg-memory-breakpoint-registration-keygen]]（另一种写法：`GetDlgItemTextA` 取缓冲 + 对输入缓冲设数据内存断点，Name 大写 ASCII 累加 ^0x5678 vs Serial 十进制转整数 ^0x1234）；[[code-analysis-dynamic-debugging-windows-message-breakpoint-wndproc-locate]]（消息断点按 [ESP+8] 过滤消息号的一般方法）；[[code-analysis-dynamic-debugging-memory-breakpoint-virtualprotectex-page-protection]]（代码段内存断点 = VirtualProtectEx 页保护异常的原理）；[[code-analysis-dynamic-debugging-ollydbg-messagebox-return-address-jcc-patch]]（MessageBoxA 返回地址定位跳转爆破）。
- 变体：输入读取 API 可能是 `GetDlgItemTextA` / `GetWindowTextA` / `GetDlgItemInt`（先试一个不断就换另一个）；按钮消息号随控件（`WM_LBUTTONUP`=0x202、`BN_CLICKED` 等）；序列号要求可见字符时 keygen 需加 10 平移。
- 边界：有壳/反调试需先处理；对话框消息经过对话框管理器分发，断下后需继续跟踪到校验函数。

## 检测与防御

- 检测：二进制里对 `"HardCoded"` 等字符串的直接比较、按钮 click 到校验的弱逻辑；运行期文件补丁。
- 防御：本地校验易被动态调试打穿，授权改服务端/签名校验；关键字符串不硬编码在 `.rdata`；加反调试与完整性校验。
