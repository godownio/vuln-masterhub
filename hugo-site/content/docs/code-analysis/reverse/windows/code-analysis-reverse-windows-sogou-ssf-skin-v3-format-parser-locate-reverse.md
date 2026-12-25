---
id: code-analysis-reverse-windows-sogou-ssf-skin-v3-format-parser-locate-reverse
title: 搜狗输入法 .ssf 皮肤包解析逆向：命令行监控定位 SGTool 皮肤安装入口，报错字符串 xref 与 drcov 还原 Skin v3 私有格式（自定义解码→zlib→偏移表归档）
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: sogou-ssf-skin-v3-format-parser-reverse
tags:
- windows
- reverse-engineering
- file-format
- sogou
- input-method
- skin
- ssf
- ida
- drcov
- procmon
- api-monitor
cve: []
severity: low
confidence: medium
status: verified
created: '2026-12-17'
updated: '2026-12-17'
verification:
  verified_by: V1353
  verified_at: '2026-12-17T09:14:58+08:00'
  notes: 已对照原文全文与26张图片核对：命令行与appid分发（skinreg→sub_780260、scdreg→sub_75F070）、报错字符串xref→0x7A72D0、sub_7A84F0选项解析、0x914980首4字节判Skin、deal_skin/0x63E3F0、decompress_skinv3→handle_skinv3、0x0639610解码→zlib→0x53bf50、十六进制样例（Skin+03 00 00 00、B总长E8 23 03 00、表长0x38、首项0x40、条目32 00 00 00+UTF-16名+6A 00 00 00+PNG）均与原文/图片一致；未设affected_versions（原文只给分析版本2018-10-9/9.1.0.2657，属环境版本）正确。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-sogou-ssf-skin-v3-format-parser-locate-reverse/
draft: false
kb_aliases:
- 搜狗输入法皮肤包逆向
- ssf 皮肤文件格式
- Skin v3 皮肤格式
- SGTool skinreg
- decompress_skinv3
- handle_skinv3
- 输入法皮肤解析入口定位
---

## 一句话结论

对一个闭源的 Windows 客户端（搜狗输入法），要定位并还原其私有「皮肤包 `.ssf`」的解析逻辑，可以按这条链走：双击 `.ssf` 后用 API Monitor/Procmon 抓实际命令行（`SGTool.exe -line 0 -border --appid=skinreg -install -c xxx.ssf -q -ef`）→ IDA 中交叉引用命令行参数找到 `appid=skinreg` 的分发分支 → 发现断点打不中后用 `drrun.exe -t drcov` 看覆盖，意识到真正解析发生在 `SGTool.exe -daemon` 守护进程（本地 IPC 的 C/S 架构）→ 故意用非皮肤文件触发报错，用报错字符串（如「皮肤解压失败:skin.ini不存在」）的 xref 回溯到处理函数 `0x7A72D0` → 去掉 `-q` 让「确定要安装皮肤」确认框弹出，把入口缩到处理函数附近 → 最终还原出 Skin v3 格式（`Skin`+version 头 → 偏移 8 起自定义解码 → zlib → 4B 总长 + 4B 偏移表 + 4B 偏移项的文件归档；旧版就是 zip）。

## 原理

- **攻击面定位**：先看功能面——输入法支持安装用户自定义皮肤（`.ssf`），即可被恶意文件触达的文件解析入口。官网皮肤用 010 Editor/binwalk 看不出格式，但官方皮肤编辑器产出的皮肤是 zip（内含 `skin.ini` 与 bmp），说明输入法同时兼容「旧 zip」与「新私有」两种皮肤格式。
- **拿到真实命令行**：双击 `.ssf` 不一定会用你猜测的参数调用解析程序。用 API Monitor 抓进程创建通知看到 `SogouExe.exe` 拉起 `SGTool.exe`，Procmon 继续追踪到最终命令行是 `SGTool.exe -line 0 -border --appid=skinreg -install -c "xxx.ssf" -q -ef`。把 `SGTool.exe` 拖进 IDA，对命令行参数（如 `--appid`）做字符串交叉引用，在 `0x07A04D0` 附近可见按 `appid` 值分发处理函数的分支：`skinreg` → `sub_780260`（另有 `scdreg` → `sub_75F070`）。
- **drcov 揭示守护进程**：直接双击 `.ssf` 时断在 `appid=skinreg` 分支一直打不中。用 DynamoRIO 跑覆盖率 `drrun.exe -t drcov -- SGTool.exe ... -install ...`，确认该分支没有被执行。继续监控发现：在所有搜狗相关进程都关闭的情况下双击 `.ssf`，会先启动一个 `SGTool.exe -daemon`（类似服务器进程），再另起一个 `SGTool.exe` 通过本地通信（原文猜测是 Windows 本地 IPC 的 C/S 架构）把安装请求发给守护进程，真正的皮肤处理在守护进程里做——所以要在 `-daemon` 进程上分析或让它走 CLI 路径。
- **报错字符串定位解析函数**：把一个非皮肤文件改名成 `.ssf` 再双击，弹出「搜狗输入法错误报告」窗口，含「压缩失败」「皮肤解压失败:skin.ini不存在」「皮肤解压失败： 从 ... 到 ...」「安装皮肤失败」等字符串。在 IDA 中对「皮肤解压失败:skin.ini不存在」做交叉引用并逐层回溯，找到处理函数 `0x07A72D0`；它先调用 `0x7A84F0` 解析 `-q/-b/-d/-c/-h/-hr/-nf/-nonotify/-ef/-active` 等选项（`compare_skinreg_option`）。
- **去掉 `-q` 逼近入口**：`-q` 是安静模式；删掉 `-q` 重跑后弹出「确定要安装皮肤 "test" 吗？」对话框，其字符串 xref 位于 `0x007A75DC`，与解析代码在同一函数附近；点「确定」后会调用 `0x914980`（对象指针内含皮肤文件路径）做第一次校验：打开文件读开头 4 字节作为 type，等于 `Skin` 判为新格式，否则按旧格式（zip）进入 `decompress_skin_ini 0x063F340`，调用 `ziplib.dll` 的解压函数提取 `skin.ini` 并解析。
- **解析链**：`0x7A72D0` 把皮肤文件复制到用户皮肤目录（`AllSkin`），`deal_skin 0x7A6230` 是解析入口，调用 `0x63E3F0`：文件头为 `Skin` → `decompress_skinv3 0x053B320`（否则 zip 解压）。`decompress_skinv3` 把整个皮肤包读入内存，交给 `handle_skinv3 0x0053A8C0`。
- **handle_skinv3 的格式校验与解码**：`size < 8` 返回 -1；`header = *content` 必须等于 `Skin`（反编译显示 `'nikS'`，DWORD `0x6E696B53`）；`version = HIDWORD(header)`；`version == 1` 走 LABEL_18，`version == 2 || version < 3 || version > 0xBE2C2C` 直接返回 -1（该路径只处理 v3）。随后用程序自实现的解码（`decode_data_to_zlib`，对应 `0x0639610`：把文件偏移 8 开始的数据解码成 zlib 格式存到 `buf`），解码结果前 4 字节是 `decoded_data_size`，`buf+4` 是 zlib 压缩流；再 `zlib_decompress` 解压得到数据 `B`（解压长度写回 `decoded_data_size`），把 `B` 及其长度传入 `0x53BF50`。
- **B 的归档结构**：`skin_v3_step2`（`0x53BF50`）先取 `B` 前 4 字节为数据总长度（`*buf > size` 则返回 -1），`new_size = size - 4`，`0x53C110` 把 `B+4` 起的数据复制进对象；随后遍历「文件映射表」：`offset = *(v12 + 4 * v9)`，满足 `offset < data_len` 才继续；`0x923F70` 提取文件名、`0x53C1C0` 提取文件内容。
- **实测格式**（十六进制确认）：新皮肤 `.ssf` 偏移 0 为 4 字节 `Skin`（`53 6B 69 6E`）+ 4 字节 version（样例 `03 00 00 00`）；偏移 8 起是自定义解码数据，解码后前 4B 为大小、其后为 zlib 流；zlib 解压出的 `B` 开头 4B 为总长度（样例 `E8 23 03 00`），紧接 4B 为映射表长度（样例 `0x38`，即 14 个 4B 表项），表项为各文件在 `B` 中的偏移（首项 `0x40` → 第一个文件在 `0x40` 处）；每个文件条目 = 4B 文件名长度 + UTF-16LE 文件名 + 4B 数据长度 + 文件数据（样例文件名 `2.1.5.3.6.8.8.4.1.7.0.6.8.5.4.1._.former.png`，数据以 PNG 头 `89 50 4E 47` 开始）。旧版皮肤就是一个 zip 包（`skin.ini` + 若干 `.bmp`）。

## 触发条件

- 目标为闭源 Windows 客户端，存在「导入/安装用户自定义文件」的功能面（本例为输入法皮肤安装 `.ssf`），且该功能可能由命令行工具 + 守护进程等非直观进程实现。
- 能拿到程序本体（如 `SGTool.exe`）与 IDA 等反编译工具，愿意结合动态监控（API Monitor/Procmon）与覆盖率工具（DynamoRIO drcov）确认真正执行的代码路径。
- 用于安全审计（还原格式后找解析漏洞），或做文件格式兼容/取证分析。

## 利用步骤

1. **找攻击面**：梳理功能面中接受外部文件/数据的入口（皮肤安装）；对比官方文件格式（旧版 zip、新版私有 `.ssf`）。
2. **抓命令行**：API Monitor 勾选进程创建通知，或 Procmon 过滤进程启动，双击 `.ssf` 记录完整命令行与进程链（`SogouExe.exe` → `SGTool.exe`）。
3. **静态定位分发**：在 IDA 中交叉引用命令行参数/`appid` 字符串，找到按 `appid` 值分发的分支（`skinreg` → `sub_780260`）。
4. **验证路径是否命中**：断点打不中时用 `drrun.exe -t drcov -- SGTool.exe ...` 看实际覆盖；结合进程观察发现实际解析在 `SGTool.exe -daemon` 守护进程（本地 IPC 的 C/S），需改在守护进程或走 CLI 路径断点。
5. **报错字符串回溯**：构造畸形/非皮肤文件触发错误提示框，对提示字符串做 xref 回溯到解析函数（`0x7A72D0`）；去掉 `-q` 触发确认框（字符串 xref `0x007A75DC`）进一步靠近皮肤处理入口。
6. **顺调用链还原格式**：`0x914980`（读前 4 字节判 `Skin`/zip）→ `deal_skin 0x7A6230` / `0x63E3F0` → `decompress_skinv3 0x053B320` → `handle_skinv3 0x0053A8C0` → 自定义解码 `0x0639610` → zlib → `0x53BF50`（`skin_v3_step2`）→ `0x53C110`/`0x923F70`/`0x53C1C0`；用 010 Editor/HxD 对照各字段确认偏移、长度与大小端。

## PoC

无漏洞 PoC（这是逆向定位/格式还原方法）。`.ssf`（Skin v3）格式实测结构：

```text
偏移 0x00 : "Skin"               4B   hex 53 6B 69 6E
偏移 0x04 : version              4B   样例 03 00 00 00（仅 v3 进入该解析路径）
偏移 0x08 : 自定义解码数据（decode_data_to_zlib / 0x0639610）
            └ 解码结果 A: [4B decoded_data_size][A+4 起为 zlib 压缩流]
              zlib 解压 A+4 → B（解压结果长度 = decoded_data_size）
B:
  0x00    : 数据总长度            4B   样例 E8 23 03 00
  0x04    : 偏移表长度            4B   样例 38 00 00 00（0x38 = 14 项 × 4B）
  0x08    : 偏移表项 × N          每项 4B，文件条目在 B 中的偏移（首项 40 00 00 00 → 0x40）
文件条目（从表项给出的偏移开始）:
  4B 文件名长度 | UTF-16LE 文件名 | 4B 文件数据长度 | 文件数据
  （样例：32 00 00 00 + "2.1.5.3.6.8.8.4.1.7.0.6.8.5.4.1._.former.png" + 6A 00 00 00 + PNG 数据）
旧版皮肤: zip（skin.ini + *.bmp）
```

关键代码（反编译片段，函数名/地址为原文标注）：

```c
// handle_skinv3 (0x0053A8C0) 内
if ( size < 8 ) return -1;
header = *content;              // 必须 == "Skin"
if ( header != 'nikS' ) return -1;
version = HIDWORD(header);
if ( version == 2 || version < 3 || version > dword_BE2C2C ) return -1;
// decode_data_to_zlib(obj_, buf, &new_size, content_off_8, fsize_sub_8)
//   → 把文件内容 +8 开始的数据解码为 zlib 格式存到 buf
decoded_data_size = *buf_;
v6 = decoded_data_size + 8;
v4 = get_mem_by_obj(&lpMem, 0, decoded_data_size + 8);
*(v4 + 1) = HIDWORD(header);
*v4 = header;                    // 写回 8 字节 Skin+version 头
zlib_decompress((v4 + 1), &decoded_data_size, buf__ + 4, size_4);
```

## 变体与关联

- 同文发现的解析缺陷（长度字段 +8 整数溢出导致分配过小后堆溢出）另成一卡：[[code-analysis-vuln-discovery-pattern-ssf-skin-decoded-size-plus8-int-overflow-heap-overflow]]。
- 方法上的同类：对闭源 Windows 程序自定义文件格式的解析入口定位，可复用「进程监控抓命令行 → 覆盖率验证 → 报错字符串 xref → 动态调试」这一套；比对本库 [[code-analysis-reverse-windows-com-activation-child-process-createprocessinternalw-capture]]（用断点抓子进程命令行）与 [[code-analysis-dynamic-fuzzing-viewer-exit-instrumentation-last-basic-block-patch]]（DynamoRIO drcov 覆盖率用法）。
- 变体：守护进程/本地 IPC 架构下，也可直接向 `-daemon` 进程发对应消息或复制其命令行参数复现。

## 检测与防御

- **防御方（软件厂商）**：对私有格式做长度/偏移/大小关系校验（分配前检查 `size + header` 是否溢出、解压输出长度不超过分配容量、表项 `offset < data_len`、解压后长度与声明一致）；对文件解析做 fuzz；限制解析进程权限（低权限守护进程 + 沙箱）。
- **检测（文件扫描/取证）**：`.ssf` 头 `53 6B 69 6E` + version，旧格式为 zip；关注皮肤解析相关进程（`SGTool.exe`、`SogouExe.exe`）在打开未知 `.ssf` 后的行为。
- **审计视角**：有 `--appid=xxx` 一类命令行分发/本地 IPC 的程序，要用覆盖率工具确认实际执行路径，勿只按命令行参数推断代码路径（本例解析在守护进程里）。
