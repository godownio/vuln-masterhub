---
id: web-java-deser-snakeyaml-jre-classes-custom-tag-mapping-setter
title: 不出网 SnakeYAML：任意文件写把恶意类放入 JDK8 jre/classes 引导类路径，自定义 tag 需带属性（MappingNode）才会实例化并调 setter
type: scenario
domain: web
path: web/java/deserialization
technique: snakeyaml-jre-classes-local-class-mapping-node-setter
tags:
- java
- snakeyaml
- yaml
- deserialization
- no-egress
- jre-classes
- classloader
- setter
- arbitrary-file-write
- rce
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-13'
updated: '2026-12-13'
verification:
  verified_by: V1103
  verified_at: '2026-12-13T02:03:10+08:00'
  notes: 已对照原文与图片4-7核对：写jre/classes引导类路径、自定义tag需带属性成MappingNode才走ConstructMapping调setter、裸标量报错的实验过程与调用栈均相符；原文为JDK8路径/usr/lib/jvm/java-8-openjdk-amd64/jre/；PoC未在本机执行
url: /docs/web/java/deserialization/web-java-deser-snakeyaml-jre-classes-custom-tag-mapping-setter/
draft: false
kb_aliases:
- SnakeYAML 不出网本地类加载
- 写 jre/classes 再 YAML 实例化
- 自定义 tag 触发 setter
- ScalarNode 不实例化
- ConstructMapping 路径
- yaml 本地 class 加载
- JRE 引导类路径写 class
---

## 一句话结论

目标不出网时，SnakeYAML 反序列化仍可打：先借任意文件写把恶意 class 投放到 JDK 8 的 `$JAVA_HOME/jre/classes`（引导类路径目录），再用 `%TAG`/自定义标签在 YAML 里按类名引用它；关键点是**YAML 节点必须是带属性的映射（MappingNode）**，SnakeYAML 才会走 `ConstructMapping.constructJavaBean2ndStep` 实例化类并调用 setter——只写一个光秃秃的 `!类名` 标量节点会走 `ConstructScalar` 路径，直接报错而不实例化。

## 原理

- **为什么写 `jre/classes` 就能被按名加载**：JDK 8 的 `$JAVA_HOME/jre/classes` 位于引导类路径（boot classpath）上，放进该目录的 class 不需要任何自定义 ClassLoader，`Class.forName("包名.类名")` 即可被系统/引导加载器找到。把恶意类按包结构写成 `jre/classes/<pkg>/<Class>.class` 即可。
- **标签解析**：用 `%TAG !  tag:yaml.org,2002:` 或 `!<tag:yaml.org,2002:包名.类名>` 让标签展开为全局标签；SnakeYAML 默认 Constructor 把 `tag:yaml.org,2002:<类名>` 当作 Java 类名处理，`Class.forName` 从引导类路径加载刚写入的类。
- **节点类型决定构造路径（本卡核心）**：`ConstructYamlObject.construct` 按节点种类选择构造器——标量节点走 `ConstructScalar`，序列走 `ConstructSequence`，映射走 `ConstructMapping`。对非标准标量类型，`ConstructScalar.constructStandardJavaInstance` 只支持 JDK 内建标量类，自定义类会抛错（原文先见 `No single argument constructor found for class example.UnkExp : null`，调整构造器后变成 `Unsupported class: class java.lang.Object`）。只有把 YAML 写成 `!类名 {属性: 值}`（映射节点），才会进入 `ConstructMapping.construct` → `constructJavaBean2ndStep`：创建 bean、按 key 反射调用同名 setter，从而执行恶意逻辑。
- **类的形态**：原文最终可用的类同时提供无参构造、`Object` 单参构造和 `setAutoCommit(boolean)`（setter 内为恶意操作），YAML 里写 `autoCommit: true` 后成功进入 setter（调试器截图证实参数 `o: true`）。实践上按目标 SnakeYAML 版本的构造器匹配规则准备无参 + 单参构造最稳。
- **JDK 路径探测**：借助上传接口的“成功返回绝对路径 / 失败返回异常信息”做目录存在性 oracle——向穿越路径上传，目录存在则可写成功，不存在/不可写则报错，逐步确认 `JAVA_HOME`（原文确认到 `/usr/lib/jvm/java-8-openjdk-amd64/jre/`）。
- **为什么不出网也能收尾**：整条链只需要“任意文件写 + 类路径可写 + YAML 入口”，类在本地加载、本地实例化，不需要 LDAP/RMI/HTTP；setter 里可直接放命令执行或内存马注册逻辑。

## 触发条件

- 目标为 JDK 8（存在 `jre/classes` 引导目录；JDK 9+ 没有该目录，需换 `jre/lib/ext`、应用 classpath、`lib/` 等可写类路径位置）。
- 攻击者已有任意文件写原语（上传/解压穿越、模板写入等），且进程对 `$JAVA_HOME/jre/classes` 有写权限（容器内 root 跑应用时常见）。
- 应用使用 SnakeYAML 默认 Constructor 解析不可信 YAML，未用 `SafeConstructor`/类型白名单。
- YAML 可被投递到解析入口读取的位置（本例为固定配置目录，需配合文件写）。
- JDK 未禁止从该目录加载（引导类路径默认生效）。

## 利用步骤

1. 用文件写原语的路径穿越/报错回显探测 JDK 目录（如向 `../../usr/lib/jvm/java-8-openjdk-amd64/jre/` 下上传测试文件，观察成功/失败）。
2. 编写恶意类（含无参构造、单参构造与 setter，setter 内放命令执行/内存马逻辑），编译后按包结构放入 zip 的 `../../.../jre/classes/<pkg>/<Class>.class` 条目。
3. 通过上传+解压穿越把 class 写入引导类路径。
4. 构造 YAML：`%TAG` 指令 + `!包名.类名` + 至少一个属性键（如 `autoCommit: true`），写入 YAML 入口可读的目录。
5. 触发 `Yaml.load/loadAs`：解析器按全局标签从引导类路径加载类，映射节点走 JavaBean 路径，setter 被执行，完成命令执行/内存马注册。
6. 收尾后可删除或覆盖写入的 class 文件（清理痕迹）。

## PoC

```java
// 编译后放置为 <jre/classes>/example/UnkExp.class
package example;

public class UnkExp {
    public UnkExp() {}
    public UnkExp(Object o) {}
    public void setAutoCommit(boolean o) {
        // 恶意操作：命令执行 / 注册 Filter/Servlet 内存马
        System.out.println("setter hit: " + o);
    }
}
```

```yaml
%TAG !  tag:yaml.org,2002:
---
!example.UnkExp
autoCommit: true
```

```text
# 只写 !example.UnkExp（无属性）时，节点是 ScalarNode，
# SnakeYAML 走 ConstructScalar，自定义类无法按标量构造而报错，不进入 setter。
```

PoC 未在本机执行；原文以调试器确认进入 `setAutoCommit`。

## 变体与关联

- **不出网 jar 路线**：不写单个 class 而用 `MarshalOutputStream + InflaterOutputStream + FileOutputStream` 把 jar 解压写到本地，再用 `file:./yaml.jar` 的 URLClassLoader + SPI 加载，见 [[web-java-deser-snakeyaml-loadas-object-field-no-egress-jar]]。
- **写 jre/classes 的其它收尾**：写入跳板类后由反射调用/BCEL 加载，见 [[web-java-rce-reflect-invoke-endpoint-zipslip-jre-classes-bcel]]；本卡的区别是用 YAML 标签本身完成“加载 + 实例化 + setter”。
- **文件写原语**：本例的上传+解压双接口穿越见 [[web-generic-file-upload-upload-unzip-double-traversal-any-extension]]。
- **标签写法变体**：`%TAG` 指令、全写 `!<tag:yaml.org,2002:...>`、`!!` 等价，见 [[web-java-deser-snakeyaml-tag-directive-local-tag-jndi-bypass]] 与 [[web-java-deser-snakeyaml-full-tag-c3p0-useroverrides]]。
- **边界**：JDK 9+（无 `jre/classes`）、`$JAVA_HOME` 只读、`SafeConstructor`、类路径目录挂载只读时该链不成立；“映射节点才实例化”这一约束适用于所有用 YAML 全局标签实例化本地类的场景。

## 检测与防御

- 检测：应用进程写 `$JAVA_HOME/jre/classes`、`jre/lib/ext` 等类路径目录；YAML 中出现 `%TAG` 指令或单 `!` + 本地类名；解析期 `Class.forName` 加载非应用包的陌生类、随后出现 setter 调用；上传/解压接口出现指向 JDK 目录的穿越。
- 防御：YAML 一律使用 `SafeConstructor`/显式类型白名单；`$JAVA_HOME` 以只读方式挂载、应用不以 root 运行；上传落盘使用服务端生成名，解压做 canonical 路径校验；监控类路径目录写入与陌生类加载。
