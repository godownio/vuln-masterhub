---
id: mobile-harmony-hap-runtime-artifact-emulator-dump
title: HAP 校验门后的运行时产物获取：静态还原口令后在官方模拟器运行触发沙箱文件写入，用设备文件浏览器 dump 并离线解析
type: scenario
domain: mobile
path: mobile/harmony
technique: hap-emulator-runtime-artifact-dump
tags:
- harmonyos
- hap
- mobile
- reverse
- emulator
- deveco
- sandbox
- file-dump
- runtime
cve: []
severity: low
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1124
  verified_at: '2026-12-13T06:21:09+08:00'
  notes: 已对照原文与11张图核对：图02 validateAndCreateMaze 中 encode(输入)与 _secretKey 比较、getContext.filesDir+/What、fs.openSync(READ_WRITE|CREATE)+writeSync；图03 仿射公式；图05 模拟器口令正确后提示 /data/storage/el2/base/haps/entry/files/What；图06 Device File Browser 中 /data/app/el2/100/base/com.welcome.shctf/haps/entry/files/What 14.1KB；图09 maze[71][1]与[3][83]两个S；图11 DFS输出flag。原文以另存/拖拽dump到本地，卡内 hdc file recv 为等价通道已注明。无比赛名与flag落入卡，未设版本。
url: /docs/mobile/harmony/mobile-harmony-hap-runtime-artifact-emulator-dump/
draft: false
kb_aliases:
- 模拟器运行触发产物
- 设备文件浏览器 dump 沙箱文件
- filesDir 产物提取
- 校验通过后生成文件
- HAP 运行时文件导出
- hdc file recv
---

## 一句话结论

当 HAP 应用在“口令校验通过”后才把最终数据（如含 flag 的字符地图）写入应用沙箱文件时，不必复刻产物生成算法：先用 abc 反编译还原出的口令在 DevEco Studio 官方模拟器里安装、运行并输入，让应用自己写出产物文件，再通过 IDE 的 Device File Browser（或 `hdc file recv`）把沙箱文件 dump 到主机，离线解析剩余层即可拿到最终结果。

## 原理

- **校验方法在 ArkTS 里**：`modules.abc` 反编译后可见校验逻辑——把用户输入逐字符变换后与硬编码 `_secretKey` 比较，不等则弹出“口令错误”；相等则用 `getContext(this).filesDir + "/What"` 拼出沙箱路径，`fs.openSync(..., CREATE|READ_WRITE)` + `fs.writeSync` 把地图生成函数产出的字符矩阵写入该文件。
- **产物是可离线解析的纯数据**：文件内容不是加密后的答案，而是整张地图（墙 `#`、路、`S`/`E` 标记与散落的 flag 字符）。校验只决定是否执行“生成+写文件”，因此让真实应用当生成器，比在本地复刻迷宫生成算法更省事且不会因细节偏差出错。
- **路径换算**：应用视角提示的路径形如 `/data/storage/el2/base/haps/entry/files/What`；设备/IDE 视角对应 `/data/app/el2/100/base/<bundleName>/haps/entry/files/What`。知道这一对应关系才能在 Device File Browser 里直接定位。
- **dump 通道**：DevEco Studio 的 Device File Browser 经模拟器调试通道列目录并 `Save As` 导出；等价方式是 `hdc file recv`。这是“无 hook、无 root”的取产物手段。
- **离线收尾**：把产物按行切分为二维网格，墙/路映射为 1/0；注意地图里可能有多于一个 `S`，正确入口需结合反编译出的坐标（如地图生成函数里写死的 `maze[3][83]='S'`）判断；DFS 得到 S→E 路径后沿路径读取非空格字符拼接即可。
- **边界**：HAP 必须能在模拟器安装运行（API 版本匹配、调试签名可用）；产物必须落在可访问的沙箱路径且调试通道未被禁用；若产物由服务端下发、用设备密钥加密或依赖真实设备能力，模拟器可能生成不了或解不开，需要转 hook 路线。

## 触发条件

- 已完成 HAP 解包与 `modules.abc` 反编译，能定位校验方法与写文件路径（`filesDir` + 固定文件名）。
- 校验条件静态可逆或可爆破（逐字符独立变换可直接枚举字符集还原口令）。
- 有与目标 API 版本匹配的 DevEco Studio 模拟器，HAP 可安装运行。
- 产物写入应用沙箱，且能通过 IDE 设备文件浏览器或 `hdc` 访问。

## 利用步骤

1. `.app` 解压得到 `.hap`（内层再解压得到 `ets/modules.abc`、`resources` 等），用带 ABC 插件的 jadx 反编译。
2. 定位校验方法：`_secretKey` 与输入变换结果的比较、成功/失败 toast；定位产物写入：`getContext(this).filesDir` + 文件名、`fs.writeSync` 的数据来自地图生成函数。
3. 还原口令：逐字符独立变换直接在本地对可打印字符集逐个计算并反查密文。
4. 在 DevEco Studio 启动模拟器，安装 hap 并输入口令；成功提示会打印应用视角的产物路径，设备文件浏览器中确认文件大小与修改时间。
5. 在 `/data/app/el2/100/base/<bundle>/haps/entry/files/` 下找到产物，`Save As` 导出到主机（或 `hdc file recv`）。
6. 离线解析：地图切分为网格，按反编译确认的入口坐标 DFS 到终点，沿路径读取非空格字符即得结果。

## PoC

```bash
unzip target.app -d app_out          # .app 本身也是 zip，内含 .hap 与 pack.info
unzip app_out/entry-default.hap -d hap_out
# 用带 ABC 插件的 jadx 打开 hap_out/ets/modules.abc，定位校验与 filesDir 写入
# 在 DevEco 模拟器安装并输入还原出的口令，触发应用写出 files/What
hdc file recv /data/app/el2/100/base/<bundle>/haps/entry/files/What ./What
```

```python
# 离线：产物为字符地图，按 DFS 得到的路径逐格取字符
lines = open('What', encoding='utf-8').read().splitlines()
maze = [list(line) for line in lines]
# 结合反编译确认正确入口坐标，DFS 到 E，得到 step 序列后：
flag = ''.join(maze[x][y] for x, y in walk(step) if maze[x][y] != ' ')
```

## 变体与关联

- HAP 解包、sourceMaps 源码树与 ABC 反编译的完整流程见 [[mobile-harmony-hap-abc-reverse-sourcemaps-workflow]]。
- 逐字符变换口令的枚举还原见 [[ctf-reverse-per-char-transform-lookup-table-brute]]（本例为模 95 仿射式，直接枚举可打印字符逐位匹配密文）。
- 同类“运行应用取产物”思路：Android 侧本地 SQLite/SharedPreferences 改档与运行期解密产物，见 [[mobile-android-sqlite-local-save-file-patch]]、[[mobile-android-runtime-ciphertext-frida-dexdump-java-char-rc4-aes]]。
- 边界：产物若只存在内存或依赖设备密钥，需要动态 hook 而非文件 dump；模拟器被反调试/检测时换真机或改打开关。

## 检测与防御

- **检测**：客户端校验通过后在沙箱一次性生成包含完整答案的数据文件；发布包中出现硬编码密文/密钥、明文地图或答案数据。
- **防御**：敏感产物的生成与解密放服务端，客户端只接收当前步骤所需的最小结果；不要在校验通过后把完整答案写入本地文件；发布包启用完整性校验、反调试与调试通道管控。
- **审计**：搜索 ArkTS 中 `getContext(...).filesDir` 后跟 `fs.writeSync` 且内容来自校验成功分支的代码模式；对模拟器可运行的调试签名包做发布隔离。
