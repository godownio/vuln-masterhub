---
id: web-java-classloader-tomcat-lib-jar-alphabetical-order-override
title: Tomcat WEB-INF/lib 同名类覆盖：jar 按文件名排序加载、同名类先加载者胜出，上传字母序靠前的 jar 后改 web.xml 触发重载即可替换类（原文称全版本通用）
type: scenario
domain: web
path: web/java/classloader
technique: tomcat-lib-jar-name-order-same-class-override
tags:
- java
- tomcat
- classloader
- webappclassloader
- jar
- class-override
- jar-order
- file-upload
- hot-reload
- webxml
- webshell
- persistence
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1504
  verified_at: '2026-12-22T04:39:50+08:00'
  notes: 已对照原文全文核对：lib 下 jar 按名称字母序加载、同名类先加载者胜出（real.jar vs raal.jar 命名示例）、改 web.xml 触发重载、需上传 jar 且无签名检查、原文称全版本通用均与原文一致；原文未给 PoC 代码与截图，卡内如实标注，confidence=medium 合理；与同文主卡（addURL 系统类路径注入）机制/前提/步骤不同，非重复；原文未给受影响版本号，未设 affected_versions；cve 为空；dedup 与 web.xml 映射、SPI、lib 伪装 jar 检测等 related 卡非同链；正文无赛事/出处信息
url: /docs/web/java/classloader/web-java-classloader-tomcat-lib-jar-alphabetical-order-override/
draft: false
kb_aliases:
- Tomcat lib jar 字母序覆盖类
- WEB-INF/lib 同名类先加载者胜出
- jar 文件名排序类加载
- 上传 jar 覆盖业务类
- raal.jar 覆盖 real.jar
- 改 web.xml 触发重载覆盖类
- Tomcat 同名类覆盖
---

## 一句话结论

Tomcat 的 Web 类加载器按**文件名排序**扫描 `WEB-INF/lib` 下的 jar，同名类只被最先加载到的那个 jar 使用；因此只要能把这一个「文件名按字母序排在原 jar 之前、内含同名恶意类」的 jar 写进 `WEB-INF/lib`（文件上传/任意文件写），再改 `WEB-INF/web.xml`（Tomcat 默认 `WatchedResource`）触发应用重载，重载后生效的就是恶意 jar 里的同名类。原文称该方法是「全版本通用」的不重启覆盖代码法（但需要上传 jar，且前提是没有 jar 签名检查）。

## 原理

- **Web 应用类加载顺序**：Tomcat 重载应用时新建 WebappClassLoader，按 `WEB-INF/classes` → `WEB-INF/lib/*.jar` 找类；lib 下多个 jar 间的扫描顺序由**文件名排序**决定（原文作者实测为按名称字母排序）。
- **同名类只认第一个**：类加载器对同一全限定名的类只加载一次，后续命中直接忽略；只要恶意 jar 排在原 jar 前面被先扫描到，同名类就取自恶意 jar，原 jar 里的同名类不会被用到。
- **命名示例**：原文原 jar 为 `real.jar`；把同名类改成输出 "Lisa" 打包为 `raal.jar`——`raal` 在字母序上早于 `real`，放入 lib 后 Tomcat 会先加载 `raal.jar` 的类。（原文另制的 `ahacker.jar`（输出 "a hacker"）用于主卡注入类路径的方法。）
- **触发重载**：与前两种方法共用同一个默认机制——`conf/context.xml` 默认含 `<WatchedResource>WEB-INF/web.xml</WatchedResource>`，`WEB-INF/web.xml` 变动即触发 Tomcat 重载该 Web 应用，重载后重新走类加载。
- **与主卡两种方法的关系**：主卡方法是 webshell 反射 `URLClassLoader.addURL` 把远程 jar 注入系统类路径（旧版直接生效，新版需先让原类从项目 lib 消失），不用上传 jar；本方法是把恶意 jar 直接放到应用自己的 `WEB-INF/lib`，靠「文件名排序先加载」胜出，原文称「全版本通用」，在允许上传 jar 且不做 jar 签名检查时更好用。
- **为什么成立**：容器枚举 lib 下 jar 的顺序 + 类加载「第一个命中即停」组合成「先到先得」的类覆盖面，只要有文件写入能力即可利用。

## 触发条件

- 攻击者能把 `.jar` 写入目标应用的 `WEB-INF/lib/`（文件上传、任意文件写或命令执行），且目标不启用 jar 签名校验（原文「如果没有做jar包签名检查的话，这个更好用一些」）。
- 目标 Tomcat 默认配置带 `<WatchedResource>WEB-INF/web.xml</WatchedResource>`，攻击者可修改 `WEB-INF/web.xml` 触发重载（或应用会被其它事件重载/重启）。
- 恶意 jar 内类的全限定名与要覆盖的类一致，jar 文件名按字母序排在原 jar 之前。
- 重载后应用会使用被覆盖的类（该类会在新 WebappClassLoader 中重新加载）。

## 利用步骤

1. 定位目标类及其所在 jar（原文示例：`real.jar` 中的 `MyName`）。
2. 编写同包名同类名的恶意类（篡改逻辑或植入后门），打包成 jar，文件名取字母序早于原 jar 的名字（原文示例 `raal.jar` 早于 `real.jar`）。
3. 把恶意 jar 上传/写入到 `WEB-INF/lib/`。
4. 修改 `WEB-INF/web.xml`（任意变化即可），等待 Tomcat 应用重载（原文称约 10 到 20 秒）。
5. 访问业务入口，确认同名类已被恶意 jar 中的实现替换（原文示例输出由 Jack 变为 Lisa）。

## PoC

无 PoC（原文「POC代码不放了哈，思路并不复杂」，未给代码；仅给出命名示例：原 `real.jar`、恶意 jar 叫 `raal.jar`，同名类 `MyName.getName()` 的输出由 "Jack" 改为 "Lisa"）。

## 变体与关联

- 同文章主卡：[[web-java-classloader-tomcat-hot-override-addurl-webxml-reload]]——webshell 反射 `URLClassLoader.addURL` 注入系统类路径 + 改 web.xml 重载（不需上传 jar；新版需先让原类从项目 lib 消失再还原）。
- [[web-java-classloader-jar-filter-class-patch-persistent-memshell]]：改现成依赖 jar 内字节码并原地替换、重启/reload 生效；本卡不修改原 jar，靠文件名排序让新 jar 的同名类先被加载。
- [[web-java-classloader-servletcontainerinitializer-spi-backdoor]]：同样是往 `WEB-INF/lib` 放 jar，但借 `ServletContainerInitializer` SPI 自动注册后门 Servlet；本卡利用的是 jar 排序 + 同名类先加载者胜出。
- [[web-java-component-tomcat-webxml-overwrite-jsp-file-webshell]]：同样动 `WEB-INF/web.xml`，但走 `<jsp-file>` 映射执行上传文件；本卡只把 web.xml 变动当重载触发器。
- 边界：jar 按文件名排序加载是作者在其环境的实测结论，不同容器版本/配置的实现细节可能不同；有 jar 签名校验时失败；原类已被当前加载器加载过且不重载则不生效；能往 `WEB-INF/lib` 写文件本身往往已等价于代码执行。原文未给 PoC 与效果截图，未本地复现，confidence 记 medium。

## 检测与防御

- **检测**：对 `WEB-INF/lib` 做文件完整性/新增 jar 告警（特别是非发布期新增、文件名排序紧邻原 jar 的新 jar）；对 `WEB-INF/web.xml` 变动告警；重载日志与业务输出异常变化；上传接口日志与可写目录检查；jar 签名/白名单校验结果。
- **防御**：启用并强制 jar 签名校验（把验签作为部署/加载门禁）；`WEB-INF`（含 lib）对应用运行账号只读 + 文件完整性监控；上传目录与 `WEB-INF` 物理分离，禁止上传可执行 jar；最小权限运行并清理 webshell/上传漏洞；不可变部署与定期重建；WAF/RASP 拦截对 `WEB-INF` 的写入；及时升级容器与 JDK。
