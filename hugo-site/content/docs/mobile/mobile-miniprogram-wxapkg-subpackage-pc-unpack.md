---
id: mobile-miniprogram-wxapkg-subpackage-pc-unpack
title: PC 微信小程序分包 wxapkg 提取解密与 wxappUnpacker 分包报错修复
type: scenario
domain: mobile
path: mobile
technique: miniprogram-wxapkg-subpackage-unpack
tags:
- mobile
- miniprogram
- wechat
- wxapkg
- subpackage
- reverse
- unpack
- nodejs
cve: []
severity: medium
confidence: high
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1178
  verified_at: '2026-12-13T17:59:58+08:00'
  notes: 已对照原文与全部28张图片核对 卡片环境为PC微信Applet缓存与分包流程 与既有Android解包卡环境PoC不同 报错修复细节与截图一致 原文未标注受影响版本 未设置version
url: /docs/mobile/mobile-miniprogram-wxapkg-subpackage-pc-unpack/
draft: false
kb_aliases:
- PC 微信小程序解包
- 小程序分包解包
- subPackage.pages is not iterable
- wuWxapkg.js -s 参数
- bingo.bat 引号
- UnpackMiniApp 分包重命名
- __subPackages_.wxapkg
- Applet 缓存目录
---

## 一句话结论

PC 微信把用过的小程序包缓存到 `WeChat Files\Applet\<账号hash>\<编号>\` 下的 `__APP__.wxapkg`（主包）与 `__subPackages_*.wxapkg`（分包）；分包小程序的解包要点是：每个包解密输出同名、需先重命名再解下一个，wxappUnpacker 的 `wuConfig.js` 需给 `subPackage.pages` 加数组校验才能跑完主包，子包必须用 `-s=<主包输出目录>` 解包（经 `bingo.bat` 调用时整个参数加双引号，防止 `=` 被拆散），最后把子包产物中的 `subPackages/` 合并进主包目录，用微信开发者工具全局搜索 `secret`、`secret_access_key` 等敏感信息。

## 原理

- PC 微信下载并缓存小程序包：微信“文件管理”设置里可见默认保存目录（如 `D:\Users\<用户>\Documents\WeChat Files\`），小程序包位于其下 `Applet\<账号hash>\<编号>\`；`__APP__.wxapkg` 为主包（MB 级），`__subPackages_*.wxapkg` 为分包（百 KB 级）。同一账号下会有多个小程序/历史版本，按修改时间与大小定位目标。
- 分包机制：小程序受主包体积限制，把部分页面拆成子包下发，因此磁盘上会出现多个 wxapkg；主包 `app.json` 的 subPackages 字段声明各子包的 root 与 pages。
- UnpackMiniApp 按包结构判断是否加密并解密输出；同一小程序各分包的包名相近，解密产物按原包名命名，若逐个解密前不重命名，后一次输出会覆盖前一次结果，因此原文要求先重命名（如主包解为 `解密完成包.wxapkg`、子包解为 `解密完成包_分包1.wxapkg`）。
- 为什么主包解包会报错：`wuConfig.js` 组装子包配置时直接 `for (let page of subPackage.pages)`，假设 subPackages 项一定带 pages 数组；遇到声明不规范的分包（`pages` 为 undefined）即抛 `TypeError: subPackage.pages is not iterable`。加 `Array.isArray(subPackage.pages)` 判断并跳过非数组项后，解包继续并提示“这个小程序采用了分包 子包个数为 N”。
- 为什么子包必须带 `-s`：`wuWxapkg.js` 检测到传入的是分包后会主动抛错，要求用 `-s` 指定主包解包输出目录，以便把子包内容挂到同一个工程下。经 `bingo.bat`（`node ...wuWxapkg.js %2 %1`）传参时，未加引号的 `-s=../解密完成包` 会被拆坏（表现为 `=` 后内容不再作为 `-s=` 的值被识别），`wuWxapkg.js` 解析不到 `-s=` 继续抛“检测到此包是分包后的子包”；把整个参数写成 `"-s=../解密完成包"` 后恢复正常。
- 子包解包产物是 `<输出目录>/subPackages/<子包名>/...`，与主包目录下已有的 `subPackages/` 结构一致，复制合并后微信开发者工具才能补齐分包页面；即便模拟器因 wxml 等文件不全启动失败，编辑器仍可 Ctrl+Shift+F 全局检索源码。

## 触发条件

- Windows 上安装并登录 PC 微信，完整使用过目标小程序（各分包页面都打开过，对应包才会下载落盘）。
- 无需 root；能读取微信“文件管理”默认保存目录即可。
- 本地有 Node.js 环境与 wxappUnpacker 依赖（esprima、css-tree、cssbeautify、vm2、uglify-es、js-beautify）。
- 目标小程序未做代码虚拟化/强化加密；解包出的 wxml/wxss 可能不完整，开发者工具编译可能报缺文件，但全局搜索不受影响。

## 利用步骤

1. 微信左下角“设置”→“文件管理”，记下文件保存位置；在资源管理器对其搜索 `wxapkg` 或 `__APP__.wxapkg`，按修改时间、大小找到目标小程序的包目录。
2. 目标目录形如 `WeChat Files\Applet\<hash>\<编号>\`，若同时存在 `__APP__.wxapkg` 与多个 `__subPackages_*.wxapkg`，说明该小程序存在分包。
3. 在 UnpackMiniApp 目录创建 `wxpack` 文件夹；用 UnpackMiniApp 逐个选择包解密，每解出主包或某个子包后先重命名（如 `解密完成包.wxapkg`、`解密完成包_分包1.wxapkg`），防止同名输出覆盖。
4. 在 wxappUnpacker 目录安装依赖：`npm install`，再补装 `esprima css-tree cssbeautify vm2 uglify-es js-beautify`。
5. 解主包：`node wuWxapkg.js testpkg/解密完成包.wxapkg`。若报 `TypeError: subPackage.pages is not iterable`（定位到 `wuConfig.js` 的 `for (let page of subPackage.pages)` 一行），改为数组校验后再遍历：
   ```js
   if (Array.isArray(subPackage.pages)) {
       for (let page of subPackage.pages) {
           let items = page.replace(root, '');
           newPages.push(items);
           let subIndex = pages.indexOf(root + items);
           if (subIndex !== -1) { pages.splice(subIndex, 1); }
       }
   } else {
       console.log('subPackage.pages is not an array:', subPackage.pages);
   }
   ```
   删除上次生成的输出目录后重跑；正常结束时输出 `app.js/app.json/app.wxss/pages/components/subPackages` 等，并提示“这个小程序采用了分包，子包个数为 N”。
6. 解子包：`node wuWxapkg.js "-s=testpkg/解密完成包" testpkg/解密完成包_分包1.wxapkg`；若通过 `bingo.bat` 调用，写成 `bingo.bat testpkg/解密完成包_分包1.wxapkg "-s=../解密完成包"`，引号必须保留。解出的 `subPackages/` 目录复制合并进主包输出目录。
7. 全部子包按上一步处理后，用微信开发者工具“导入”主包目录，Ctrl+Shift+F 全局搜索 `secret`、`secret_access_key`、`password`、`key` 等关键词，命中后评估泄露凭据（如云存储 AK/SK）的实际影响。

## PoC

```bash
# 1) 缓存定位（Windows；目录以微信“文件管理”设置为准）
dir /s /b "%USERPROFILE%\Documents\WeChat Files\*.wxapkg"
# 典型结果：
#   ...\WeChat Files\Applet\<hash>\<编号>\__APP__.wxapkg            (主包, MB 级)
#   ...\WeChat Files\Applet\<hash>\<编号>\__subPackages_statistics_.wxapkg (分包, 百 KB 级)

# 2) UnpackMiniApp.exe 逐个选择包解密，每个产物先重命名，避免同名覆盖

# 3) 主包解包（先 npm install 及补装依赖；报 subPackage.pages 不可迭代时按上文补丁改 wuConfig.js）
node wuWxapkg.js testpkg/解密完成包.wxapkg

# 4) 子包解包：-s 指向主包输出目录，经 bat 调用时整个参数加双引号
bingo.bat testpkg/解密完成包_分包1.wxapkg "-s=../解密完成包"
# 等价直调：node wuWxapkg.js "-s=testpkg/解密完成包" testpkg/解密完成包_分包1.wxapkg
# 解出的 subPackages/ 合并进主包目录

# 5) 微信开发者工具导入主包目录 -> Ctrl+Shift+F 搜索 secret_access_key 等
```

实测环境（PC 微信）：主包 Header `firstMark 0xbe, infoListLength 7050, dataLength 2227232, fileCount 174`；分包1 `infoListLength 490, dataLength 194893, fileCount 9`；补丁后提示“这个小程序采用了分包，子包个数为 6”；在 `vendor.js`/`main.js` 的 common 代码中检索到 `secret_access_key` 字段。未见工具版本标注，依赖以实际 npm 安装为准。

## 变体与关联

- 关联：[[mobile-miniprogram-wxapkg-extract-unpack-toolchain]]（Android 设备 `/data/data/com.tencent.mm/MicroMsg/<hash>/appbrand/pkg/` 落盘提取 + UnpackMiniApp 解密 + wuWxapkg.js 解包；本卡是其 PC 端、分包专门化流程，含工具报错修复）。
- 关联：[[mobile-miniprogram-wxapkg-aes-cbc-sorted-sign-replay]]、[[mobile-miniprogram-sm-crypto-protocol-burp-transparent]]（解包得到源码后的加密/签名协议还原与改包重放，属下游步骤）。
- 变体：若全局搜索命中云存储 AK/SK，可用云厂商 SDK 访问该账号下的云端数据与文件（仅作影响评估，未给利用 PoC）。
- 变体：分包页面未打开过则对应包可能未下载；可再次进入小程序走一遍所有分包页面让其落盘。
- 边界：代码虚拟化/加固、wxapkg 强加密、运行时完整性校验会使解包失败或源码不完整；开发者工具可能因解包产物不全无法编译运行，但全局搜索仍可工作；客户端源码审计只解决“看得见”，服务端漏洞需单独验证。

## 检测与防御

- 开发者：密钥、secret、云凭据不放在小程序前端；关键逻辑上移服务端并绑定会话/设备，云凭据最小权限并限制调用来源。
- 平台/加固：对分包同样启用代码混淆/加密与运行时完整性校验，增加解包与分析成本。
- 检测（防守视角）：Windows 客户端上出现对 `WeChat Files\Applet` 的批量遍历/复制 wxapkg、终端出现 `wuWxapkg.js`、`bingo.bat` 等解包命令、微信开发者工具导入来源不明的小程序工程等行为。
