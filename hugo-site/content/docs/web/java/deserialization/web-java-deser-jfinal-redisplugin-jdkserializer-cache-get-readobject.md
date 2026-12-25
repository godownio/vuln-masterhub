---
id: web-java-deser-jfinal-redisplugin-jdkserializer-cache-get-readobject
title: JFinal RedisPlugin 缓存反序列化：JdkSerializer.valueFromBytes 把 Redis 中的 value 直接交给 ObjectInputStream.readObject（无过滤），可写 Redis 时向应用 Cache 读取的 key 投毒即可触发（FstSerializer 同样 readObject）
type: scenario
domain: web
path: web/java/deserialization
technique: jfinal-redisplugin-jdkserializer-cache-valuefrombytes-readobject
tags:
- java
- deserialization
- jfinal
- redis
- redisplugin
- jdkserializer
- fstserializer
- cache
- rce
- source-audit
cve: []
severity: high
confidence: low
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1472
  verified_at: '2026-12-21T13:59:48+08:00'
  notes: '已对照原文与全部28图核对：JFinal 架构（JFinalFilter→Handler→ActionHandler→Interceptor→Controller→Render）、DruidStatViewHandler.returnResourceFile 仅按 .css/.js 设 contentType 且无法跨目录、ActionHandler/ActionMapping 路由无法任意调用函数、grep readObject 命中 JdkSerializer.java:75 与 FstSerializer.java:75、JdkSerializer.valueFromBytes 无过滤 readObject、Cache.set/get 经 valueToBytes/valueFromBytes 转发 serializer、17 处 valueToBytes 调用、原文本地 RedisPlugin(orich1)+setSerializer(JdkSerializer.me) 的 set/get 往返输出 orich1-test 等均与原文一致；原文仅做字符串 set/get 往返验证，未构造 gadget 链、无真实业务入口，卡内如实标注 confidence: low 并以可达性取决于应用读取调用表述；卡内无作者/站点名；JFinal 为开源框架保留。dedup 核对：summary duplicate 0/likely_duplicate 0/related 15/new 5，top related 为 web-java-deser-spring-data-redis-jdkserialization-value-rce（0.9377）、web-java-deser-shiro-redis-cache-session-deserialization（0.9393）、web-java-deser-dubbo-redis-protocol-get-readobject-consumer-rce（0.9059）等，均非同链；库内 grep RedisPlugin 仅命中本卡（无重复）；dedup_review 成立。原文无 CVE/受影响版本，cve: []、未设 affected_versions 正确。未实机复现。'
url: /docs/web/java/deserialization/web-java-deser-jfinal-redisplugin-jdkserializer-cache-get-readobject/
draft: false
kb_aliases:
- JFinal RedisPlugin 反序列化
- JdkSerializer readObject
- FstSerializer readObject
- Cache.get 反序列化
- com.jfinal.plugin.redis JdkSerializer
- valueFromBytes readObject
- Redis.use() 反序列化
---

## 一句话结论

使用 JFinal 框架 RedisPlugin（`com.jfinal.plugin.redis`）做缓存、且 serializer 为 JdkSerializer 的 Java 应用，`Cache.get(key)` → `valueFromBytes(jedis.get(keyToBytes(key)))` → `JdkSerializer.valueFromBytes` 会直接 `new ObjectInputStream(bytes).readObject()`，对 Redis 中的 value 不做任何白名单/过滤；攻击者只要能向该 Redis 写入（未授权/弱口令/SSRF 等）并向应用会读取的 key 写入序列化 gadget，即可在读取时触发反序列化。原文只验证了字符串 set/get 的序列化往返，未构造 gadget 链，可达性取决于应用是否存在读取攻击者可控 key 的 Cache 读取调用。

## 原理

- **RedisPlugin 的 Cache 读写都走 serializer**：`Cache.set(Object key, Object value)` 为 `jedis.set(keyToBytes(key), valueToBytes(value))`；`Cache.get(Object key)` 为 `return (T)valueFromBytes(jedis.get(keyToBytes(key)))`；`Cache.valueToBytes` / `Cache.valueFromBytes` 只是转发 `serializer.valueToBytes(value)` / `serializer.valueFromBytes(bytes)`。原文截图列出 Cache 中 17 处 `valueToBytes` 调用（set / setex / lset / lrem / zadd / zincrby / sismember / migrate 等），读取侧同样经 valueFromBytes 还原。
- **JdkSerializer 无防护反序列化**：`JdkSerializer.valueToBytes(Object value)` 用 `ObjectOutputStream.writeObject(value)` 写出字节；`JdkSerializer.valueFromBytes(byte[] bytes)` 在 `bytes != null && bytes.length != 0` 时 `new ByteArrayInputStream(bytes)` → `new ObjectInputStream(bytesInput)` → `return objectInput.readObject()`，异常仅包成 RuntimeException，没有任何 ObjectInputFilter / 类白名单。
- **FstSerializer 同类问题**：全文搜 `readObject` 命中两个文件——`JdkSerializer.java:75 return objectInput.readObject();` 与 `FstSerializer.java:75 return fstInput.readObject();`；原文对 FstSerializer 未展开。
- **为什么成立**：Java 原生反序列化的类校验只看 classpath（类是否存在、serialVersionUID 匹配），不校验数据来源；Redis 里存的是原始字节，能写 Redis 的攻击者可以把 ysoserial 之类生成的序列化流直接写进 value，应用下一次 `Redis.use().get(key)` 就把这段字节交给 `readObject()`，classpath 上有可用 gadget（如 commons-collections）即触发执行。
- **key 的编码**：`Cache` 用 `keyToBytes(key)` 生成 Redis key（原文未展示其实现）。若目标版本的 keyToBytes 只是 `key.toString().getBytes()`，投毒时用明文 key 写入即可；若做了额外编码则需按源码对齐（对照：Spring Data Redis 同路径要求 key 也按 JDK 序列化字符串写入）。
- **原文验证程度**：作者在本地以 `new RedisPlugin("orich1", host)` + `redisPlugin.setSerializer(JdkSerializer.me)` 配置后，用 `Redis.use().set("key", "orich1-test"); System.out.println(Redis.use().get("key"));` 验证 set 写入的 value 能被 get 还原（控制台打印 orich1-test），证明读取路径确实经过 JdkSerializer 反序列化；原文明说“没有深入挖掘”，未给出 gadget 利用或真实业务入口。

## 触发条件

- 目标应用使用 JFinal 框架的 RedisPlugin（`com.jfinal.plugin.redis`），且 `RedisPlugin.setSerializer(...)` 使用 JdkSerializer（或 FstSerializer）；原文示例显式 `setSerializer(JdkSerializer.me)`，是否为默认序列化器需按目标版本源码确认。
- 攻击者能向应用使用的 Redis 写入（Redis 未授权访问、弱口令、内网 SSRF 等）。
- 应用存在对攻击者可控或可预测 key 的 `Redis.use().get(key)` / Cache 读取调用（原文只有自身测试代码的 `get("key")`，未给出真实业务入口）。
- 目标 classpath 有可用反序列化 gadget（原文未验证）。

## 利用步骤

（1-2 来自原文分析；3-5 是按 sink 推出的最小路径，原文未实测 gadget 链。）

1. 确认目标使用 JFinal RedisPlugin 且序列化器为 JdkSerializer（源码/pom/配置：搜 `RedisPlugin`、`setSerializer`、`JdkSerializer.me`）。
2. 找到应用会调用 `Cache.get(key)` 的 key（源码/接口/流量；Cache 中其它走 valueFromBytes 的读取方法同理）。
3. 用 ysoserial 按目标 classpath 生成 gadget 序列化字节。
4. 以原始二进制写入该 key 的 value（如 `redis-cli -x SET <key> < payload.ser`）；key 的字节形式按 `Cache.keyToBytes` 实现对齐（原文未展示该实现）。
5. 等待/诱导应用读取该 key → `valueFromBytes` → `ObjectInputStream.readObject()` → gadget 触发。

## PoC

```java
// 原文测试配置（JFinalConfig.configPlugin）
RedisPlugin redisPlugin = new RedisPlugin("orich1", "<redis-host>");
redisPlugin.setSerializer(JdkSerializer.me);
me.add(redisPlugin);

// 原文触发测试（控制台打印 orich1-test，证明 get 走 JdkSerializer 反序列化）
Redis.use().set("key", "orich1-test");
System.out.println(Redis.use().get("key"));
```

```java
// 原文源码截图要点
// Cache.java
protected byte[] valueToBytes(Object value) { return serializer.valueToBytes(value); }
protected Object valueFromBytes(byte[] bytes) { return serializer.valueFromBytes(bytes); }
public String set(Object key, Object value) { /* ... */ return jedis.set(keyToBytes(key), valueToBytes(value)); /* ... */ }
public <T> T get(Object key) { /* ... */ return (T)valueFromBytes(jedis.get(keyToBytes(key))); /* ... */ }

// JdkSerializer.java
public byte[] valueToBytes(Object value) {
    // ObjectOutputStream objectOut = new ObjectOutputStream(bytesOut);
    // objectOut.writeObject(value); objectOut.flush(); return bytesOut.toByteArray();
}
public Object valueFromBytes(byte[] bytes) {
    if (bytes == null || bytes.length == 0) return null;
    ObjectInputStream objectInput = new ObjectInputStream(new ByteArrayInputStream(bytes));
    return objectInput.readObject();   // 第 75 行，无 ObjectInputFilter
}
```

```text
# 原文 grep readObject 命中（2 matches in 2 files）：
JdkSerializer.java:75    return objectInput.readObject();
FstSerializer.java:75    return fstInput.readObject();
```

## 变体与关联

- 变体：FstSerializer（`fstInput.readObject()`）——原文仅 grep 命中未展开，若目标配置为 FstSerializer 则换用对应的 FST 反序列化 payload。
- 同类“框架 Redis 缓存反序列化”对照：[[web-java-deser-spring-data-redis-jdkserialization-value-rce]]（Spring Data Redis 默认 JdkSerializationRedisSerializer，key 也须写成 JDK 序列化字符串）、[[web-java-deser-shiro-redis-cache-session-deserialization]]（shiro-redis RedisCache.get）、[[web-java-deser-tomcat-redis-session-manager-app-poisoning]]、[[web-java-deser-dubbo-redis-protocol-get-readobject-consumer-rce]]。
- 原文其它“看了但没成链”的点：DruidStatViewHandler.returnResourceFile 可按 .css/.js 后缀设置 contentType 读 classpath 资源，但文件名只能在 URL 路径里、无法跨目录，原文认为未形成利用；路由层 ActionHandler/ActionMapping 只映射 Controller 的无参公开函数，原文结论是无法通过路由调用任意函数。
- 关联：[[code-analysis-sast-codeql-jfinal-controller-getter-source]]（同框架源码审计视角）、[[web-generic-auth-weaver-ebridge-jfinal-uri-dot-urlencode-file-read]]。

## 检测与防御

- **检测**：依赖存在 `com.jfinal:jfinal` 且启用 RedisPlugin、使用 JdkSerializer/FstSerializer；Redis 中出现 Java 序列化魔数 `AC ED 00 05` 的异常 value；Redis 暴露未授权/弱口令访问。
- **防御**：RedisPlugin 改用 JSON 序列化，或对 value 做类型白名单校验；Redis 加认证、只监听内网、禁止未授权访问；不要用用户可控输入直接作为 Cache key；使用带 ObjectInputFilter（JEP 290）的 JDK 并配置 allowlist；对反序列化入口做 RASP/代码审计。
