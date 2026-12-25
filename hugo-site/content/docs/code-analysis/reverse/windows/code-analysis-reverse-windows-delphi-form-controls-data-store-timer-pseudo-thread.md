---
id: code-analysis-reverse-windows-delphi-form-controls-data-store-timer-pseudo-thread
title: Delphi 恶意模块把代码/数据藏进 VCL 窗体控件属性（Edit.Text、Memo.Lines、内嵌位图），主窗体缩成几乎不可见的小窗口，并用 TTimer 的 OnTimer 事件实现「多线程」式周期调度
type: scenario
domain: code-analysis
path: code-analysis/reverse/windows
technique: delphi-vcl-form-control-data-container-timer-pseudo-thread
tags:
- windows
- reverse
- delphi
- vcl
- dfm
- malware-analysis
- banking-trojan
- timer
- data-container
- form-controls
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1500
  verified_at: '2026-12-22T02:36:48+08:00'
  notes: 已对照原文核对：VCL 表单控件（Edit/Memo 等对象属性）藏代码与数据、内嵌表单多位图、主窗体缩为几乎不可见小窗口、Timer 对象实现多线程式调度、TAUXILIO_TURCO 表单示例，均与原文一致；已修正加壳归属：原文商业壳加壳仅述及第二阶段模块，注为对窗体模块未述加壳。厂商/作者名未入卡。
url: /docs/code-analysis/reverse/windows/code-analysis-reverse-windows-delphi-form-controls-data-store-timer-pseudo-thread/
draft: false
kb_aliases:
- Delphi 窗体 藏数据
- VCL 控件属性 配置 位图
- TTimer 伪多线程
- DFM 窗体资源 提取
- Delphi Form as Data Container
- 极小主窗体 隐藏
- OnTimer 周期任务
- TEdit TMemo 存配置
---

## 一句话结论

某 Delphi 网银木马模块把大部分代码与数据（提示文案、银行 URL 清单、位图、开关等）不另设格式，而是塞进 VCL 窗体上各个控件（Edit、Memo 等 GUI 部件）的属性里，运行时主窗体只作为几乎看不见的极小窗口显示；同时用 TTimer 对象（其 OnTimer 事件在消息循环里周期回调）实现「多线程」式的定时调度。逆向/取证时不能只扫数据段和导入表，应反编译 PE 的 DFM 窗体资源（或内存中的 Delphi 窗体对象）枚举所有窗体、控件属性与事件表，才能拿到配置、位图和周期逻辑。

## 原理

- **VCL 窗体与控件是持久化对象**：Delphi 的 TForm 及其上的 TEdit / TMemo / TLabel / 图片等控件属性（Text、Lines、Caption、Picture 等）都会序列化进 PE 的窗体资源（DFM）。恶意样本不必设计单独的配置格式，把数据放控件属性即可——原文：「大部分这个恶意软件的代码和数据都是存储在这个模块的表单中」。
- **表单当数据容器**：原文称这些表单「基本上是一些 Delphi 对象，它们包含很多属性，例如 Edit，Memo 和其他 GUI 部件，这些都是用来存储重要信息的」；内嵌表单里还存着多个位图（对应不同银行的钓鱼图，用于 overlay 提示，如「无法与【银行网站】的安全模块同步」）。
- **隐藏：主窗体极小**：原文称一旦恶意软件开始运行，主表单就在屏幕上作为一个非常小的窗口显示出来，几乎看不见；放大后（例如在窗体设计视图里）才看到摆满控件。
- **TTimer 伪多线程**：VCL 是单线程消息循环，TTimer 的 OnTimer 在消息循环中周期触发；样本把键盘记录、屏幕截图、替换屏幕、改鼠标、窗口/URL 监控等周期任务都挂到 Timer 对象上——原文：「在 Timer 对象的帮助下，可以实现多线程功能，在这个表单中处处都有体现」（并举一个表单为例：存了很多信息与设计功能）。
- **事件表定位**：DFM 中每个控件的事件（OnTimer、OnClick、FormCreate 等）都绑定到具体事件处理函数；解析 DFM 的事件绑定与控件（含隐藏控件）即可定位周期任务与核心逻辑。
- **加壳背景（原文限于第二阶段模块）**：原文称第二阶段 `gbs.png`（overlay 模块）使用了商业加壳器（原文点名一款商业壳），整个恶意软件的深层逻辑也是研究团队脱壳后才揭示；对本文举例的窗体控件数据容器模块（`prs.png`，注入 explorer/notepad）原文未述加壳。若遇到被加壳的样本模块，磁盘 DFM/代码可能不可见或被加密，需要先脱壳/内存 dump。

## 触发条件

- 目标为 Delphi（VCL）编译的 Windows 样本（本文为注入 explorer/notepad 的恶意 DLL 及后续模块）。
- 样本保留 DFM 窗体资源（未剥离），或能在运行时从宿主进程内存中找到 Delphi 窗体对象。
- 有 DFM 解析/反编译能力（IDA 的 Delphi/DFM 加载器、DEDE、IDR 等），或调试器可附加运行样本的宿主进程。
- 若样本模块被加壳（原文称第二阶段模块用商业壳加壳），需先脱壳/内存 dump 得到原始模块。

## 利用步骤

1. 判型：用 PE 工具确认 Delphi/VCL 编译特征（窗体资源、VCL RTTI、窗体类名等），并确认注入宿主进程（如 explorer/notepad）。
2. 定位窗体资源：在 PE 资源里找窗体（`RCDATA`/`TFORM`，DFM 文本或二进制以 `TPF0` 开头）。
3. 反编译/解析 DFM：逐个 TForm 列控件树与属性——
   - `TEdit.Text`、`TMemo.Lines`、`TLabel.Caption` 等取字符串（提示文案、URL 清单、配置）；
   - 图片/位图属性（`TPicture`/`TBitmap` 等）dump 出银行位图；
   - `TTimer` 的 `Interval`/`Enabled`/`OnTimer` 记录周期任务及回调；
   - 主窗体的 Width/Height/Position/Visible 看是否被缩到几乎不可见。
4. 事件定位：把 DFM 事件绑定映射到事件处理函数 RVA，在逆向器里跳到 OnTimer/FormCreate 等处理函数阅读逻辑。
5. 动态验证：附加宿主进程（若加壳先内存 dump/脱壳），在 OnTimer 等事件处下断，读取内存中控件对象字段，确认配置/位图/周期。
6. 将提取出的位图、URL 清单、注册表键、C2 配置等转为 IoC 与检测规则。

## PoC

原文未给出代码。按上述流程整理的伪代码：

```text
# 从 Delphi 窗体资源枚举「藏在控件属性里」的数据
for dfm in pe_resources.find_form_resources():   # 魔数 TPF0 / TFORM
    form = dfm_parse(dfm)
    print(form.name, form.width, form.height)    # 极小主窗体 = 可疑信号
    for c in form.controls:
        if c.type in ('TEdit', 'TLabel'): read(c.text)
        if c.type == 'TMemo': read(c.lines)      # 多行文案 / URL 清单
        if c.has_picture: dump(c.picture)        # 银行 overlay 位图
        if c.type == 'TTimer':
            print(c.name, c.interval, c.on_timer)  # 周期任务回调
```

## 变体与关联

- `code-analysis-reverse-windows-delphi-darde-form-event-map-symbols`：同一路线——用 DarkDe4 解析 Delphi 窗体/控件/事件表 + IDA map 恢复 RTL 符号来定位逻辑。
- `code-analysis-reverse-unpacking-delphi-packer-resource-chunks-rolling-xor-core-file-info`：Delphi 加壳器把载荷放进 PE 资源（不同于本卡的「窗体控件属性当数据容器」，属加壳载荷层）。
- `code-analysis-reverse-windows-cybergate-rat-config-resource-xor-extract`：Delphi 木马把配置放 `RCDATA` 资源并 XOR（非窗体控件属性）。
- `code-analysis-reverse-windows-danabot-delphi-junk-api-hash-string-dword`：Delphi 木马的反分析（垃圾代码、API 哈希、DWORD 数组字符串）。
- `code-analysis-reverse-themida-unlicense-oep-rc4-tea`：遇到商业壳时的脱壳/还原 OEP 相关手法。
- `pentest-initial-access-word-userform-caption-strings-cscript-jscript`：同一「GUI 控件属性当数据容器」思路的 Office 宏版——把路径/命令字符串分散存在 UserForm 控件 Caption 里运行时拼接。
- `pentest-c2-banking-malware-overlay-url-monitor-fullscreen-bitmap-keyboard-hook`：这些窗体位图/覆盖文案的最终用途（overlay 钓鱼）。
- 边界：新版 Delphi/壳或裁剪过的 DFM 可能剥离/加密窗体资源；原文只举例个别表单，未说明是否存在运行时动态生成的窗体对象（不在 PE 资源里，需内存取证）。

## 检测与防御

- **静态**：扫描 PE 的 Delphi 窗体资源（`TPF0`/`TFORM`），关注 `TMemo.Lines`/`TEdit.Text` 里的 URL 清单与提示文案、内嵌位图、`TTimer` 组件，以及「主窗体极小却控件/图片很多」的组合特征。
- **动态**：EDR 监控非 GUI 进程（explorer/notepad）注入后创建 VCL 窗体、启动 TTimer 周期任务（窗口枚举、截屏、键盘钩子等，对应 overlay 卡的行为）。
- **防御**：应用白名单/禁止未知 DLL 注入 explorer/notepad；对含可疑 DFM 的 DLL 隔离做沙箱分析；逆向人员用 DFM 解析工具把控件属性全量 dump 后再下结论，避免只 `strings` 数据段漏掉藏在窗体资源里的配置与位图。
