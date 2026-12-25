---
id: code-analysis-reverse-record-file-pattern-interval-kaitai-struct-field-inference
title: 记录型私有数据文件格式逆向：按语义重复模式间距定记录大小 → Kaitai Struct/ksv 描述 → 按字符串边界切字段 → 用值域与跨字段引用反推字段语义
type: scenario
domain: code-analysis
path: code-analysis/reverse
technique: record-file-pattern-interval-kaitai-struct-field-semantics
tags:
- reverse
- file-format
- kaitai
- ksv
- struct-inference
- record-format
- database
- field-inference
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1393
  verified_at: '2026-12-19T20:31:48+08:00'
  notes: 已对照原文及图01-15核对：grpinc.dat 4条0x3A记录+文本表定2表；FNAc.dat 车名间距0x800定记录大小；Kaitai Struct 初版(repeat:eos,size:0x800)与字段细分版(vehicle_name_1 0x64、vehicle_id u2le、vl_code/cat_code 0x16、unk_2 0x15*0xA、unk_3 9*0xC、year_from 0x7C2=1986/year_to 0x7CB=1995、zero 0x28、unk_4 size-eos)均与原文一致；0x0026→vehicle_id=38跨字段引用推断与原文一致；无来源URL/文章ID泄漏；无受影响版本；未实测
url: /docs/code-analysis/reverse/code-analysis-reverse-record-file-pattern-interval-kaitai-struct-field-inference/
draft: false
kb_aliases:
- Kaitai Struct 逆向文件格式
- ksv 可视化记录格式
- 语义重复模式间距
- 私有记录文件 记录大小
- 记录大小 间距 定位
- 字段语义推断
- catalogue 0x800 记录
---

## 一句话结论

逆向私有记录型数据文件时，先看相邻记录格式差异定表数量，再找“语义重复”的字段（如每辆车的名称）取相邻两次出现的偏移差得到记录大小（示例 `0x800`），用 Kaitai Struct YAML（`repeat: eos` + `size: 0x800`）描述并由 ksv 树形可视化逐条验证；随后把大块字段按字符串边界（空格 `0x20` 结尾）拆成子字段，对未知字节先标 `unk_`，再用值域与跨字段交叉引用反推语义：`0x7C2=1986`、`0x7CB=1995` 对应名称里的年份区间 → `year_from/year_to`，`unk_1` 的数字值以字符形式出现在 `vl_code`/`cat_code` 里 → 是车辆标识 `vehicle_id`。

## 原理

- **第一步：定表数量**——一个记录文件常由多个表组成，不同表的记录格式不同。先粗看相邻记录的数据格式是否明显不同（示例 `grpinc.dat` 里 4 条彩色记录与后面一大段纯文本 → 2 张表；表 1 每条记录 `0x3A` 字节）；高熵文件则看字节模式的消失/出现判断表切换。
- **第二步：定记录大小**——找“信息的重复”而不是字节的重复：如车辆名称（`!CAT` 开头与 `VL` 开头的字符串），量出第一条与第二条名称的偏移差（`0x800-0x0=0x800`）即记录大小。不必用最前面/最后两条，也不要求事先知道记录起始字节：任意相邻两条同类模式的间距都是记录大小（可交叉验证是否整除）。
- **第三步：用 Kaitai Struct 固化格式**——Kaitai Struct 是声明式二进制格式描述语言，可编译成多种语言代码；`seq` 写顶层记录循环（`repeat: eos` 读到文件尾），`types` 里写 `vehicle` 的字段序列。其可视化工具 ksv 把文件按定义树形展开（每个字段一段 hex、右侧文本），能快速确认字段偏移/长度是否正确（如 `vehicle_name_1 = "Aerostar A 1986-1995"`、`year_from = 1986`）。
- **第四步：按字符串边界切字段**——记录里几乎全是可打印字符时，把“一个字符串开头到下一个字符串开头”划成一个字段；先以 `size: 0x800` 的单个 `unk_1` 占位，再逐步细分。
- **第五步：假设并跨记录验证**——如第一个 `0x64` 字节字段 `vehicle_name_1` 之后的两字节（`0x0026`）单独标 `unk_1`：它不可能是下一字符串的长度（第二个字符串也是 `0x64` 长，说不通），于是跨多条记录检查该假设；`vehicle_name_2` 与 `vehicle_name_1` 内容相同；`vl_code_1`、`cat_code`、`vl_code_2` 均为 `0x16`；`vl_code_2 + 0x16` 到下一个 `MX` 之前在所有记录都是 `0x20` 个空格 → 单独划成 `empty_1`（不草率把 `vl_code_2` 扩成 `0x1A2`）。
- **第六步：数组与整数语义**——一段 `0xD2` 字节若元素定长 `0xA`，`0xD2 / 0xA = 0x15` 即 21 个元素（内容像 `US`/`CA`/`MX`/`WDMO` 的代码 → `unk_2`）；同理 `0x9` 个 `0xC` 元素（`unk_3`）。非字符串区按小端 `u2le` 读：`0x7C2=1986`、`0x7CB=1995` 对上名称 `Aerostar A 1986–1995` → `year_from/year_to`；两者之间及之后各 `0x28` 字节全零 → `zero_1/zero_2`，剩余 `size-eos: true` 归 `unk_4`。
- **第七步：交叉引用命名**——`unk_1` 的十进制数值（如 `38`）以字符形式出现在 `vl_code_1`（`VL38!`）与 `cat_code`（`!CAT38!`）中 → 推断它是车辆 ID，改名为 `vehicle_id`。字段间存在可交叉验证的冗余（名称里的年份/编号）是判定语义的关键依据。
- **边界**：这套流程依赖于文件记录大致定长、可读字符串多、字段有可交叉验证的冗余；对压缩/加密/高熵或变长记录文件需要先解密或改从索引结构入手；Kaitai 的 `endian: le`、`encoding: ascii` 等需与实际一致。

## 触发条件

- 拿到未公开格式的数据文件（如数据库表文件、目录文件）以及能展示其内容的程序或样本；文件至少部分可读、记录基本定长。
- 有十六进制编辑器（配文本/字符列）与 Kaitai Struct（含 ksv 可视化）可用。
- 已大致确定入口文件（或从程序访问行为定位到候选文件）；本方法用记录/字段的语义冗余验证假设。

## 利用步骤

1. 先判断表数量：浏览文件，按相邻记录格式差异区分表；高熵文件观察字节模式切换（示例 `grpinc.dat` 表 1 记录 `0x3A` 字节，后接文本表）。
2. 找语义重复（如 `!CAT`/`VL` 开头的车名），用十六进制视图量相邻两次出现的偏移差（`0x0` → `0x800`）得记录大小 `0x800`。
3. 写 Kaitai Struct 初版：`meta: {id: catalogue, file-extension: dat, endian: le, encoding: ascii}`，`seq: - id: vehicle, type: vehicle, repeat: eos`，`types.vehicle.seq: - id: unk_1, size: 0x800`；用 ksv 打开确认每条记录被正确切成一棵 `vehicle` 子树。
4. 按字符串边界把 `0x800` 拆成子字段（`vehicle_name_1` `0x64`、两字节 `unk_1`、`vehicle_name_2` `0x64`、`vl_code_1` `0x16`、`cat_code` `0x16`、`vl_code_2` `0x16`、`empty_1` `0x18C`、`unk_2` 21×`0xA`、`unk_3` 9×`0xC`、`year_from` u2le、`zero_1` `0x28`、`year_to` u2le、`zero_2` `0x28`、`unk_4` `size-eos`），逐项假设并跨记录验证。
5. 用值域与交叉引用定名：`0x7C2/0x7CB` ↔ 名称年份 → `year_from/year_to`；`unk_1` 的数值出现在 `VL<id>!`/`!CAT<id>!` → `vehicle_id`。
6. 把确定后的字段与表间引用（如 `vehicle_id` 去别的文件/索引里搜）用于后续结构分析。

## PoC

Kaitai Struct 初版（先只定记录大小）：

```yaml
meta:
  id: catalogue
  file-extension: dat
  endian: le
  encoding: ascii
seq:
  - id: vehicle
    type: vehicle
    repeat: eos
types:
  vehicle:
    seq:
      - id: unk_1
        size: 0x800
```

字段细分后的结构（精简写法）：

```yaml
types:
  vehicle:
    seq:
      - {id: vehicle_name_1, type: str, size: 0x64}
      - {id: vehicle_id,     type: u2le}
      - {id: vehicle_name_2, type: str, size: 0x64}
      - {id: vl_code_1,      type: str, size: 0x16}
      - {id: cat_code,       type: str, size: 0x16}
      - {id: vl_code_2,      type: str, size: 0x16}
      - {id: empty_1,        type: str, size: 0x18C}
      - {id: unk_2, type: str, size: 0xA, repeat: expr, repeat-expr: 0x15}
      - {id: unk_3, type: str, size: 0xC, repeat: expr, repeat-expr: 9}
      - {id: year_from,      type: u2le}
      - {id: zero_1,         size: 0x28}
      - {id: year_to,        type: u2le}
      - {id: zero_2,         size: 0x28}
      - {id: unk_4,          size-eos: true}
```

```text
验证观察点：
  0x00000000 "Aerostar A 1986-1995"   / 0x00000800 "Aerostar A 1986-1997"  -> 间距 0x800
  记录中 0x07C2=1986、0x07CB=1995 与名称年份区间一致
  vehicle_id=38 对应 vl_code_1 "VL38!"、cat_code "!CAT38!"
  ksv 树：vehicle -> vehicle_name_1/vehicle_id/.../year_from=1986/year_to=1995/unk_4
```

## 变体与关联

- 变体：记录变长时改看每条记录开头的定长头（长度字段/魔数），或用一条已知记录的字节特征做锚点；高熵/加密文件先脱壳解密或从解密后的内存镜像入手。
- 变体：Kaitai 也支持 `switch-on`/`if`/计算字段，可直接把“类型字段决定负载结构”等写法固化；无 Kaitai 时同样思路可用于 010 Editor 模板或 Python struct 脚本。
- 关联：[[code-analysis-reverse-windows-procmon-readfile-block-offset-size-order-database-reverse]]（同篇的另一半方法：用 ProcMon 的 ReadFile 偏移/大小/顺序先定位承载数据的文件并提示记录大小）、[[ctf-reverse-unknown-packed-binary-edge-dot-struct-inference-plot]]（无格式二进制按重复 ID 字符串与长度字段推断 packed 结构的实例）、[[code-analysis-reverse-windows-16bit-watcom-reuse-getcompressedimage-hbitmap-bmp]]（同系列后续：定位到 16 位 DLL 导出函数后直接复用它解压图像）。
- 边界：字段语义来自假设与交叉验证，未覆盖的 `unk_` 字段需结合程序逻辑（断点/反汇编）确认；记录尾部 `size-eos` 在长度不足时可能解析失败。

## 检测与防御

- 该手法面向私有文件格式/数据库的逆向分析，没有针对在线系统的攻击面；对防护方而言：数据格式不公开不能当作安全边界，敏感数据应依赖加密与访问控制而非格式隐蔽。
- 若需提高逆向成本：对数据文件加密或压缩、打乱字段顺序/混淆字符串；但这只拖延分析，不能替代加密与鉴权。
