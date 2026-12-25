---
id: code-analysis-vuln-discovery-pattern-source-engine-bsp-displacement-numdisplacements-heap-overflow
title: Source 引擎 BSP 地形位移 lump 解析堆溢出：CVirtualTerrain::LevelInit 按文件内 numDisplacements 循环写 m_dispHullOffset（容量为 g_DispCollTreeCount），release 版 Assert 被去掉
type: scenario
domain: code-analysis
path: code-analysis/vuln-discovery/pattern
technique: source-engine-bsp-displacement-numdisplacements-heap-overflow
tags:
- windows
- bsp
- heap-overflow
- file-parser
- game-engine
- source-engine
- vulnerability-analysis
- pattern
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-20'
updated: '2026-12-20'
verification:
  verified_by: verifier-V1434
  verified_at: '2026-12-20T18:22:06+08:00'
  notes: 已对照原文核对：CVirtualTerrain::LevelInit 源码、Assert(numDisplacements==g_DispCollTreeCount) 在 release 被去掉、m_dispHullOffset.SetCount(g_DispCollTreeCount) 与按文件 numDisplacements 循环写越界、numDisplacements=0xffff / g_DispCollTreeCount=2 崩溃 PoC、WONTFIX 与 Windows 7 未开 ASLR 的利用评论均与原文一致；原文只有崩溃级样本、无完整利用，卡内第 5 步以『理论推演部分』表述（上一轮已改，保持现状），按根因/模式卡记录而非利用链卡；未复现
url: /docs/code-analysis/vuln-discovery/pattern/code-analysis-vuln-discovery-pattern-source-engine-bsp-displacement-numdisplacements-heap-overflow/
draft: false
kb_aliases:
- CVirtualTerrain::LevelInit 堆溢出
- numDisplacements 溢出
- BSP 位移 lump 溢出
- dphysdisp_t 堆溢出
- g_DispCollTreeCount
- CModeLoader::Map_LoadModel
- 游戏地图解析堆溢出
---

## 一句话结论

Source 引擎的地图加载器在 `CVirtualTerrain::LevelInit(dphysdisp_t *pLump, int lumpSize)` 解析 BSP 的位移（displacement）lump 时，先按全局计数 `g_DispCollTreeCount` 调 `m_dispHullOffset.SetCount(...)` 分配，再用 BSP 文件给出的 `pLump->numDisplacements` 当循环上界写 `m_dispHullOffset[i]`；两者本应相等，代码里只有 `Assert(pLump->numDisplacements == g_DispCollTreeCount)`，release 构建 Assert 被编译掉，构造 `numDisplacements = 0xffff` 而 `g_DispCollTreeCount = 2` 的 BSP 即可写穿 `m_dispHullOffset` 缓冲区（原文 PoC 可稳定令 `csgo.exe` 崩溃，作者称已上报但被厂商 WONTFIX、未给完整利用）。

## 原理

- **漏洞代码（原文贴出的较老版本源码）**：

```cpp
void LevelInit( dphysdisp_t *pLump, int lumpSize )
{
        if ( !pLump ) { m_pDispHullData = NULL; return; }
        int totalHullData = 0;
        m_dispHullOffset.SetCount(g_DispCollTreeCount);
        // [[ 1 ]]
        Assert(pLump->numDisplacements==g_DispCollTreeCount);
        // 计算 lump 的大小
        unsigned short *pDataSize = (unsigned short *)(pLump+1);
        for ( int i = 0; i < pLump->numDisplacements; i++ )
        {
                if ( pDataSize[i] == (unsigned short)-1 )
                { m_dispHullOffset[i] = -1; continue; }
                // [[ 2 ]]
                m_dispHullOffset[i] = totalHullData;
                totalHullData += pDataSize[i];
        }
```

- **两个数据来源不同**：`g_DispCollTreeCount` 是引擎在地图碰撞/位移树初始化时维护的全局计数（决定 `SetCount` 分配的容量），`pLump->numDisplacements` 是 BSP 位移 lump 头里由文件内容决定的字段——正常地图导出器让二者相等；攻击者改 BSP 文件即可让它们不一致。紧跟在 `dphysdisp_t` 头后的 `pDataSize[]`（每位移数据大小，u16）同样来自文件。
- **为什么越界**：`m_dispHullOffset` 按 `g_DispCollTreeCount` 分配（`SetCount`），循环次数却是 `pLump->numDisplacements`。当 `numDisplacements > g_DispCollTreeCount` 时，`m_dispHullOffset[i] = ...` 写到分配区之外，形成堆越界写；同时 `pDataSize[i]` 的读也会越界。写入值要么是 `-1`（`(unsigned short)-1` 分支），要么是累加值 `totalHullData`（由文件里的 `pDataSize[]` 逐项累加，部分可控）。
- **为什么 release 有洞**：`Assert` 只在调试构建生效，release 构建里被编译为空操作（`[[1]]` 位置等于没有检查），生产客户端/服务器直接走到 `[[2]]` 的越界写。
- **可达性（攻击面）**：BSP 文件在服务器与客户端都会被解析（两端都需要地图信息）；客户端切换地图时会从服务器下载地图文件，所以这是远程可达的攻击面；解析入口为 `CModeLoader::Map_LoadModel`（原文写法）。2007 年泄露的 Source 引擎源码与本目标相近，可作为逆向参照（原文用的就是这份较老版本代码）。
- **影响与边界**：这是一个由文件字段驱动的堆越界写原语（计入 `totalHullData` 的 u16 累加值可控）；原文只给出可稳定使 `csgo.exe` 崩溃的 BSP（`numDisplacements = 0xffff`、`g_DispCollTreeCount = 2`），没有给出完整利用；作者认为在 Windows 7 等很多模块未开 ASLR 的环境下利用“很有可能”，并称该报告被厂商判为 WONTFIX（“只要没人拿出 exp，这个就一直是个 0day”）。本卡按根因/模式记录，confidence 取 medium。

## 触发条件

- 目标为使用该 BSP 解析代码的 Source 引擎游戏客户端或服务器（原文为 CS:GO；当前版本代码与 2007 泄露版大体一致，但未逐版本确认）。
- 攻击者能让目标解析构造出的 BSP：客户端切换到该地图（服务器下发/玩家本地加载）或服务器加载该地图。
- 构造的 BSP 中位移 lump 头 `numDisplacements` 远大于引擎实际 `g_DispCollTreeCount`，并准备相应 `pDataSize[]` 数据；目标为 release 构建。

## 利用步骤

1. 取 BSP 种子（可用结构裁剪后的合法地图，见关联的 fuzz 卡），定位位移 lump（lump 目录里的 displacement lump，头部为 `dphysdisp_t`）。
2. 在调试器中于 `CVirtualTerrain::LevelInit` 下断，确认 `pLump->numDisplacements` 与 `g_DispCollTreeCount` 两个值及 `m_dispHullOffset` 的分配容量。
3. 把 `numDisplacements` 改成大于 `g_DispCollTreeCount` 的值（原文 PoC：`numDisplacements = 0xffff`、`g_DispCollTreeCount = 2`），补足 `pDataSize[]` 数据让循环能跑满。
4. 让目标加载该 BSP：可稳定观察到堆越界写导致的崩溃。
5. 若要进一步利用，需分析 `m_dispHullOffset` 相邻堆块布局与 `totalHullData` 写入值的可控性（原文未给出，属理论推演部分）。

## PoC

原文未给出 BSP 样本或构造脚本（称“附上了 …BSP 文件”）；触发配置与核心代码如上。最小化示意：

```text
BSP 位移 lump:
  dphysdisp_t.numDisplacements = 0xffff   # 文件字段，循环上界
  g_DispCollTreeCount          = 2        # 引擎全局计数 → m_dispHullOffset.SetCount(2)
  -> for i in 0..0xffff: m_dispHullOffset[i] = ...   # 越过 2 元素容量，堆越界写
```

```text
前置条件：目标加载该 BSP（CModeLoader::Map_LoadModel → CVirtualTerrain::LevelInit），release 构建无 Assert。
```

## 变体与关联

- 发现该 bug 的 fuzzing 方法：[[code-analysis-dynamic-fuzzing-afl-qemu-wrapper-source-bsp-map-loader-forkserver-entrypoint]]（wrapper + AFL QEMU + BSP 瘦身）；crash 分流：[[code-analysis-dynamic-fuzzing-afl-qemu-crash-triage-valgrind-invalid-write-aslr-off]]。
- 同类“文件字段当长度/计数、release 去掉检查 → 堆写越界”模式：[[code-analysis-vuln-discovery-pattern-ssf-skin-decoded-size-plus8-int-overflow-heap-overflow]]、[[code-analysis-vuln-discovery-fortigate-cve-2018-13381-html-entity-encode-mismatch-heap-overflow]]。
- 变体：同族解析器中任何“按全局计数分配、按文件计数循环写 `CUtlVector`”的代码都可套用此模式审计；对应的修复应是运行时校验——`numDisplacements` 与 `g_DispCollTreeCount` 不一致时拒绝，并校验 lump 大小足以容纳 `numDisplacements * 2` 字节的 `pDataSize`。

## 检测与防御

- **研发/审计**：在 release 构建中把 `Assert` 换成运行时边界检查；对 `dphysdisp_t` 的 `numDisplacements`、`pDataSize[]` 与 `lumpSize` 做一致性/上界校验；用 ASan + fuzz harness 对地图解析器做回归；所有模块启用 ASLR/CFG 以抬高利用门槛。
- **检测**：对畸形 BSP（位移 lump 计数与数据量不匹配、lump 越界）做沙箱预解析；对游戏客户端的崩溃上报做聚类可提前发现同类解析崩溃。
- **边界**：原文只有崩溃级 PoC，未证明代码执行；厂商是否已静默修复未可知（文章发于 2018 年，称 WONTFIX）。
