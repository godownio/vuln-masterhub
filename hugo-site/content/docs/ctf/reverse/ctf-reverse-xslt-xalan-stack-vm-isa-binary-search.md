---
id: ctf-reverse-xslt-xalan-stack-vm-isa-binary-search
title: XSLT 写成的栈式 VM 逆向：xsl:when 按元素名分派指令、drinks 当栈、æblegrød 跳 block，再把二分查找翻译成 XML 指令
type: scenario
domain: ctf
path: ctf/reverse
technique: xslt-stack-vm-isa-reverse-binary-search
tags:
- ctf
- reverse
- xslt
- xalan
- vm
- stack-machine
- binary-search
- xml
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-18'
updated: '2026-12-18'
verification:
  verified_by: V1377
  verified_at: '2026-12-18T19:59:43+08:00'
  notes: 已对照原文核对：consume-meal 递归/参数（chef-drinks、food-eaten>30000、course、drinks）、c=course[1]/r=course[position()>1]、count($c/菜名)=1 分派、drinks[1] 栈顶与 position()>1 弹栈、æblegrød 跳 block、14 条指令语义列表、दाल 分支 document('/flag') 条件、二分查找思路与最终解 XML 结构均与原文一致。已修正一处悬空 wikilink（原指向已被 reject 的 XXE 卡，改指 web-generic-xxe-inband-file-read-default-insecure）并同步草稿。dedup 复查仅 related，无同一 sink 重复。domain==path 首段（ctf）；无受影响版本；无 CVE；未执行 PoC。
url: /docs/ctf/reverse/ctf-reverse-xslt-xalan-stack-vm-isa-binary-search/
draft: false
kb_aliases:
- XSLT VM 逆向
- Xalan XSLT 栈式虚拟机
- consume-meal 递归指令
- 菜名 opcode
- XSLT 汇编二分查找
---

## 一句话结论

当题目只给一个 XSLT 样式表（Xalan 执行）时，要认出它其实是「用 XSLT 模板递归 + `xsl:when` 分支写成的栈式 VM」：`consume-meal` 模板递归消费 `course` 里的 `<plate>` 序列，每个 plate 的元素名（菜名）对应一条 opcode，`drinks` 参数就是栈（`$drinks[1]` 栈顶、传 `$drinks[position()>1]` 即 pop），`æblegrød` 用 `course[pop+1]` 重置指令流（按 block 跳转）；还原全部指令语义后，用 VM 指令手写二分查找，逐个猜出 5 个只能比较不能读的 32bit 秘密 `chef-drinks[1]`，全部删光即触发 `document('/flag')` 输出 flag。

## 原理

- **入口**：`<xsl:template match="/meal">` 先限制 `count(//plate) ≤ 300`（指令条数上限），再用 `math:random()` 生成 5 个 `chef-drinks`（秘密），把输入 `state/drinks` 初始化成栈 `drinks`、`course[position()=1]/plate` 作为指令序列，调用 `consume-meal`。
- **解释器骨架**：`consume-meal` 模板参数为 `chef-drinks`、`food-eaten`（步数，>30000 终止）、`course`、`drinks`。模板里 `c = $course[1]`、`r = $course[position()>1]`；`<xsl:choose>` 中每个 `<xsl:when test="count($c/<菜名>)=1">` 就是一条 opcode 分支；分支末尾递归调用自己处理 `r` → “取指-执行- 前进” 的循环。
- **栈**：`drinks` 是节点集，每个 `<value>` 是一个数；`$drinks[1]` 是栈顶（栈向头部增长），递归时传 `$drinks[position()>1]` 即 pop；用 `exsl:node-set($newdrinks)//value` 在头部插入新值即 push。
- **控制流**：`æblegrød` 分支在 `pop(drinks)` 为真时把 `course` 设为 `course[pop(drinks)+1]`（即跳到第 N 个 `<course>` block 的 plate 列表）；`course` 里每个 `<course>` 分组 = 一个 block。
- **还原出来的指令集**：
  - `宫保鸡丁`：log，打印 drinks 与 chef-drinks（调试）
  - `paella`：push(const)
  - `불고기`：push(drinks[pop(drinks)+2])（按索引取栈内值）
  - `Борщ`：if drinks[1] == chef-drinks[1] → pop(chef-drinks)（猜中删掉一个秘密）
  - `दाल`：if count(chef-drinks)==0 → `xsl:copy-of select="document('/flag')"`（读 flag）
  - `ラーメン`：push(pop(drinks) > chef-drinks[1])（比较 1/0）
  - `stroopwafels`：push(pop(drinks) < pop(drinks))
  - `köttbullar`：insert_val_into_pos(pop, pop)
  - `γύρος`：remove(pop(drinks)+2)
  - `rösti` / `poutine` / `حُمُّص`：push(pop + pop)
  - `לאַטקעס`：push(pop - pop)
  - `æblegrød`：if pop(drinks) → goto block[pop(drinks)+1]
- **为什么二分查找可行**：VM 对秘密只提供「比较」类接触——`ラーメン` 拿 drink 与 `chef-drinks[1]` 比大小（> 输出 1，否则 0），`Борщ` 判等并在相等时删掉它；不能直接读或算。32bit 秘密取值 0..2^32，用 32 次比较二分即可定值；猜中后用 `Борщ` pop 掉，然后对下一个 `chef-drinks[1]` 重复；5 个全 pop 完即满足读 flag 条件。
- **调试提示**：多用 `宫保鸡丁` log 观察栈；XML 里每 `<plate>` 一条指令；VS 调试会栈溢出，直接用 xalan 跑。

## 触发条件

- 题目只给 XSLT（+ 引擎容器），逻辑存在于 `xsl:template` 递归 / `xsl:choose`-`xsl:when` 分支中。
- 分支条件按元素名（`count($c/某标签)`）分派——每个标签名就是一个 opcode。
- 状态存放在模板参数（`drinks` 节点集作栈）中，目标秘密只暴露比较接口。
- 有跳转语义的指令（重置 `course`）以实现控制流。

## 利用步骤

1. 通读 XSLT，定位读 flag 分支：`count($c/दाल)=1` 且 `count($chef-drinks)=0` 时 `document('/flag')`。
2. 把 `consume-meal` 当解释器：枚举 `xsl:when` 的分支条件 → opcode 名字；读每个分支对 `drinks` / `chef-drinks` / `course` 的修改 → 指令语义（见上）。
3. 设计算法：维护栈 [st, ed, 0, MAX]（MAX=4294967296），每轮 mid=(st+ed)/2 用 `ラーメン` 比较 mid 与 `chef-drinks[1]`：mid > secret 则改 st，否则改 ed；区间收敛后用 `Борщ` 判等并 pop 掉该秘密（`köttbullar` 插入 / `γύρος` 删除用来管理栈上辅助值）。
4. 把二分查找翻译成 XML `<plate>` 指令序列；`<state><drinks>` 初始化栈（如 `0, 4294967296, 0, 4294967296`）；`æblegrød` 用 course 分组做 block 跳转实现循环。
5. 用 xalan 运行（或本地逐条仿真）验证：5 个 `chef-drinks` 全部 pop 后触发 `दाल` 分支读出 flag。

## PoC

原题最终解是一份数百行的 `<meal>` XML（plate 序列即程序）。最小骨架（摘自原文的入口与栈初始化）：

```xml
<meal>
  <course>
    <!-- stack [st, ed, 0, MAX] -->
    <plate><paella>0</paella></plate>          <!-- push const -->
    <plate><불고기></불고기></plate>             <!-- push drinks[pop+2] (取栈内值) -->
    <plate><rösti></rösti></plate>              <!-- push pop+pop (mid=(st+ed)/2) -->
    <plate><ラーメン></ラーメン></plate>          <!-- push (pop > chef-drinks[1]) -->
    <plate><æblegrød></æblegrød></plate>        <!-- if pop(drinks) goto block -->
    <plate><Борщ></Борщ></plate>                <!-- if drinks[1]==chef-drinks[1] pop chef -->
  </course>
  <state>
    <drinks><value>0</value></drinks>
    <drinks><value>4294967296</value></drinks>
    <drinks><value>0</value></drinks>
    <drinks><value>4294967296</value></drinks>
  </state>
</meal>
```

（原文给出完整解：①比较 mid 与 cd[1]、②分支调整区间并 `köttbullar`/`γύρος` 维护栈、③命中后 `Борщ` 清秘密并重置 st/ed，循环 5 轮。）

## 变体与关联

- 关联：[[ctf-reverse-custom-stack-vm-bytecode-constraint-recovery]]（自定义栈式 VM 字节码逆向，跳转表还原指令）。
- 关联：[[ctf-reverse-custom-python-vm-bytecode-disassembler]]、[[ctf-reverse-basic-vm-triplet-opcode-invert-or-z3-forward]]（其它“非通用语言/自定义 ISA”VM 逆向）。
- 关联：[[web-generic-xxe-inband-file-read-default-insecure]]（本题非预期解 1：输入 XML 的 DTD 外部实体直接读 /flag，绕过 VM；与 XXE 带内读文件同一利用链）。
- 关联：[[ctf-crypto-xalan-math-random-time-seed-predict]]（本题非预期解 2：`math:random()` 时间种子可预测，直接算出 / pop 秘密）。
- 变体：用 XSLT/SQL/Excel 等非通用语言写的 VM，逆向关键都是识别「递归 = 循环、when 分支 = opcode、参数/节点集 = 栈」。
- 边界：此类 VM 的“读 flag”条件常被设计成必须猜中秘密；但若存在 XXE 或预测随机数等旁路，则直接绕过 VM。

## 检测与防御

- 若需避免非预期解：XSLT 处理器禁用 DTD/外部实体（不影响 VM 本身，但封死 XXE）；随机值不要用 `math:random()`（改 CSPRNG 或一次性真随机）。
- 分析/审计信号：XSLT 中 `xsl:when test="count($x/名字)=1"` 的块内出现 `exsl:node-set(...)//value` 拼栈；模板递归参数含 `$course[position()>1]`（链表式取尾）；分支名是菜品/符号等非关键字。
- 对逆向者：先找出 log 类分支（如打印栈/秘密的指令）用于观察内部状态、辅助调试。
