---
id: code-analysis-reverse-go-rtype-struct-itab-method-table
title: Go 类型元数据与接口方法表逆向：rtype/structType/structField、uncommonType 方法表与 itab 偏移定位
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: go-rtype-struct-uncommon-itab-method-table
tags:
- go
- golang
- reverse
- rtype
- structType
- structField
- uncommonType
- itab
- method-table
- interface
- ida
cve: []
severity: low
confidence: high
status: verified
created: '2026-11-18'
updated: '2026-11-18'
verification:
  verified_by: verifier-V952
  verified_at: '2026-11-18T04:51:59+08:00'
  notes: 已对照原文与 30 张图核对：图 10 rtype/structType/uncommonType 偏移与 size=0x90/kind=0x19/fields len=cap=0x0b/mcount=47/xcount=44/moff=0x118 一致；图 11 显示 structField 首字段是 8 字节指针（dq offset unk_xxx），verifier 已把原稿误写的 nameOff(4字节) 修正为 name *byte，并同步 step3/C 结构体；图 12 [rax+0x30]→第4个方法，图 13 方法序 4=GetUser；图 25 func rtype kind=33h。另补充 0x33=0x13|kindDirectIface 说明。dedup 仅与 layout 卡 related，非同链。未复现。
url: /docs/code-analysis/reverse/code-analysis-reverse-go-rtype-struct-itab-method-table/
draft: false
kb_aliases:
- Go rtype
- Go structType
- Go structField
- Go uncommonType
- Go itab 方法表
- Go 方法序号
- Go 类型信息恢复
---

## 一句话结论

Go 二进制即使去符号，仍为反射与接口保留类型元数据：`rtype` 头给出 size/kind/名称，`structType` 在其后追加 `pkgPath` 与 `fields` 切片，`structField` 的 `offsetEmbed` 右移一位就是字段偏移；`uncommonType` 给出方法数与方法表偏移，方法按"先导出后未导出、各自按名称升序"排列；接口 `itab` 的 `fun` 数组同样按方法名排序，新版从 +0x18 开始，用调用偏移反推第几个方法即可在源码接口定义中定位实际被调用的函数。

## 原理

- **rtype 头**（64 位，共 0x30 字节）：`size`(+0x00)、`ptrdata`(+0x08)、`hash`(+0x10)、`tflag`(+0x14)、`align`(+0x15)、`fieldAlign`(+0x16)、`kind`(+0x17)、`alg`(+0x18)、`gcdata`(+0x20)、`str`(+0x28, nameOff)、`ptrToThis`(+0x2c, typeOff)。`kind` 原始字节示例：struct 为 `0x19`、func 为 `0x33`（`0x33` = reflect.Kind Func `0x13` | kindDirectIface 标志 `0x20`，与 reflect.Kind 比较时需先按 `0x1f` 掩码）；`str` 是类型名的 nameOff，`ptrToThis` 指向 `*T` 类型。
- **structType**：在 rtype 之后追加 `pkgPath name` 与 `fields []structField`（data/len/cap 三字）。例如某 `Context` 结构体 rtype 显示 size=0x90、kind=0x19、fields 指向 `Context_struct_fields`、len=cap=0x0b，与实例占 0x90 字节一致。
- **structField**（每条 24 字节）：`name *byte`（8 字节，指向字段名编码字节串，IDA 中显示为 `dq offset unk_xxx`；不要按 rtype.str 的 4 字节 nameOff 解析）、`typ *rtype`（8）、`offsetEmbed uintptr`（8）。`offset = offsetEmbed >> 1` 是字段在对象内的偏移；最低位是嵌入类型标记（embedded）。例如 `handlers` 的 `offsetEmbed=0x20` → 偏移 0x10；`action` 的 `0x50` → 0x28；嵌入字段 `Injector` 的 `offsetEmbed=1` → 偏移 0、embedded=1。
- **uncommonType**：`pkgPath nameOff`(4)、`mcount`(2, 方法总数)、`xcount`(2, 导出方法数)、`moff`(4, 方法表相对偏移)、`_`(4, 未用)。方法表每项含 `name nameOff`、`mtyp typeOff`、`ifn textOff`、`tfn textOff`；导出方法先排、未导出后排，各自按方法名字符串升序。因此符号名常被工具还原为 `类型名__方法名` 或 `类型名_方法名`，且序号不是源码声明顺序。
- **itab**（非空接口的虚表）：旧实现 `{ityp, typ, link, bad, unused, fun[...]}`，`fun` 从 +0x20 开始；新实现 `{ityp, typ, hash(4), _[4], fun[...]}`，`fun` 从 +0x18 开始。`fun` 内函数指针按接口方法名字符串排序，而不是接口定义顺序。汇编里 `call qword ptr [rax+0x30]` 且 `rax` 是 itab 时，方法序号 = `(0x30 - 0x18) / 8 = 3`（第 4 个），据此到接口定义中按名称排序后的第 4 个方法确认目标。
- **接口转换函数**：`convT2E`（转空接口）、`convT2I`（转非空接口）、`convI2I`（非空接口间转换）、`assertE2I`/`assertI2I`（类型断言）；看到它们即可定位 itab 的来源与目标接口类型。
- **为什么成立**：Go 的反射、接口动态派发和 GC 都需要在运行时知道类型大小、字段指针布局、方法表；这些信息无法被 `-ldflags="-w -s"` 完全剥离，否则反射/接口会失效。因此类型元数据是 Go 逆向最稳定的锚点。

## 触发条件

- 目标是 Go 编译的二进制，类型信息未被 garble 等工具完全破坏。
- 反汇编器（IDA/Ghidra）能看到 `RTYPE_*`/`go_itab_*` 符号，或能从运行时函数（`runtime.newobject`、`makeslice`、`makemap`、`convT2I`）的参数反查 rtype 指针。
- 需要恢复结构体字段名/偏移/类型、方法符号，或理解接口虚调用的真实目标。

## 利用步骤

1. 定位 rtype：优先用 `RTYPE_*` 符号；没有符号时，从 `runtime.newobject(type)`、`makeslice(et,...)`、`convT2I`/`convT2E` 的参数取类型指针，或从 `go_itab_*` 的第一个字段取接口类型。
2. 读 rtype 头：用 `size` 验证结构体实例大小，用 `kind` 判断是 struct(0x19)/func(0x33)/其他；`str` 给出类型名。
3. 若是 struct：按 structType 找到 `fields` 切片，逐条解析 24 字节的 structField：读 name 指针得字段名、读 typ 得字段类型、`offsetEmbed>>1` 得偏移、`offsetEmbed&1` 判断嵌入。
4. 解析 uncommonType：读 mcount/xcount/moff，定位方法表；按"导出在前、未导出在后、各自名称升序"的规则把每个表项映射回方法名与函数地址，在 IDA 中重命名。
5. 遇到接口调用：找到 itab（`go_itab_*` 或 `convI2I` 的返回值），以 `fun` 基址 +0x18（新版）或 +0x20（旧版）计算调用偏移对应的序号；把接口方法按名称排序后取第 N 个，确认实际调用。
6. 把恢复出的结构体字段、方法与接口方法回填到 IDA 的本地类型/函数名中，再继续分析业务逻辑。

## PoC

```c
/* 64 位 Go 类型元数据（按 IDA 本地类型套用） */
struct rtype {
    unsigned long long size;        // +0x00
    unsigned long long ptrdata;     // +0x08
    unsigned int       hash;        // +0x10
    unsigned char      tflag;       // +0x14
    unsigned char      align;       // +0x15
    unsigned char      fieldAlign;  // +0x16
    unsigned char      kind;        // +0x17: 0x19 struct, 0x33 func
    void              *alg;         // +0x18
    void              *gcdata;      // +0x20
    int                str;         // +0x28 nameOff
    int                ptrToThis;   // +0x2c typeOff
};

struct structField {                // 24 字节
    void              *name;        // 指向字段名编码字节串（8 字节，非 nameOff）
    void              *typ;         // *rtype
    unsigned long long offsetEmbed; // offset = >>1, embedded = &1
};

struct structType {
    struct rtype       rtype;       // 0x30
    int                pkgPath;     // nameOff
    void              *fields;      // []structField.data
    unsigned long long fieldsLen;
    unsigned long long fieldsCap;
};

struct uncommonType {
    int                pkgPath;
    unsigned short     mcount;
    unsigned short     xcount;
    unsigned int       moff;
    unsigned int       _unused;
};

struct itab_new {                   // 新实现：fun 从 +0x18 开始
    void              *ityp;        // 接口类型
    void              *typ;         // 动态具体类型
    unsigned int       hash;
    unsigned int       _pad;
    void              *fun[];       // 按方法名字符串排序
};
```

```text
# 接口调用序号计算（新 itab）
call qword ptr [rax+0x30]  ->  (0x30 - 0x18) / 8 = 3  -> 名称排序后的第 4 个接口方法
# 旧 itab 的 fun 从 +0x20 开始，需按版本调整
```

## 变体与关联

- 变体：Go 版本差异——旧 itab 的 `fun` 在 +0x20；不同版本 rtype 字段偏移可能微调，先用已知类型的 size/kind/str 校验再套用。
- 变体：garble 会重命名包/函数/类型名，但字段偏移、方法表顺序与 itab 结构仍在；可用偏移和调用关系恢复语义。
- 关联：[[code-analysis-reverse-go-binary-layout-symbol-recovery]]——string/slice/map 基础布局、调用约定与符号恢复（本卡补充结构体/方法元数据）。
- 关联：[[code-analysis-reverse-go-interface-swissmap-disassembly]]——eface/iface 基础与 SwissMap（本卡补充 rtype/structField 与方法序号计算）。
- 关联：[[code-analysis-reverse-go-variadic-closure-reflect-cgo-disassembly]]——函数反射签名、变参/闭包/cgo 的汇编形态。
- 边界：Go 版本/架构变化导致偏移不同；强混淆去掉类型名后仍需结合运行时调用与数据流；接口方法表排序规则在极端版本可能变化，需用已知接口校验。

## 检测与防御

- 检测（逆向方视角）：优先找 `RTYPE_*`、`go_itab_*`、`runtime.convT2I/convI2I` 与 structType/fields 结构；用 size/kind 校验偏移。
- 防御（开发方视角）：发布时使用 `-ldflags="-w -s"`，必要时用 garble 做标识符与字符串混淆；不要依赖类型名隐藏敏感语义；敏感逻辑放服务端或运行时解密。
- 注意：完全删除类型信息会破坏反射/接口，防御目标是提高分析成本而非追求不可逆。
