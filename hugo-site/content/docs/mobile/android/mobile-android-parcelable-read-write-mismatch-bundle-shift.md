---
id: mobile-android-parcelable-read-write-mismatch-bundle-shift
title: Android Parcelable 读写类型不匹配（writeLong 写 / readInt 读）：Bundle 二次序列化产生 4 字节错位，2017-2018 年一批系统框架提权 CVE 的共同根因
type: scenario
domain: mobile
path: mobile/android
technique: parcelable-serialize-deserialize-mismatch-bundle-shift
tags:
- android
- parcelable
- bundle
- parcel
- deserialization
- inconsistency
- vulnerability-pattern
- privilege-escalation
cve:
- CVE-2017-0806
- CVE-2017-13286
- CVE-2017-13287
- CVE-2017-13288
- CVE-2017-13289
- CVE-2017-13311
- CVE-2017-13315
severity: high
confidence: high
status: verified
created: '2026-12-21'
updated: '2026-12-21'
verification:
  verified_by: verifier-V1459
  verified_at: '2026-12-21T06:22:15+08:00'
  notes: 已对照原文及全部5张图（01 xxd Bundle 布局、02 LaunchAnyWhere 流程、03 PeriodicAdvertisingReport 布局、04 DcParamObject 布局、05 重设 PIN 界面）核对：Bundle 格式（魔数 0x4C444E42、VAL_* 类型码）、7 个 CVE 与对象对照表、两处 writeToParcel/readFromParcel 不匹配片段、存盘 PoC 与原文一致；原文未给受影响版本区间，affected_versions 留空合理；domain=mobile 与 path 首段一致；作者名未入卡。
url: /docs/mobile/android/mobile-android-parcelable-read-write-mismatch-bundle-shift/
draft: false
kb_aliases:
- Parcelable 序列化反序列化不匹配
- writeToParcel readFromParcel 类型不一致
- Bundle 反序列化错位
- Android 序列化不匹配漏洞
- writeLong readInt 错位
- Parcel 4 字节错位
---

## 一句话结论

Android 系统框架中一批 Parcelable 类在 `writeToParcel` 与 `readFromParcel` 里使用了不一致的类型（典型是写入 `writeLong`、读回 `readInt`，相差 4 字节）。单独看是明显的编码错误，但当携带该对象的 Bundle 跨进程经过“反序列化 → 再序列化 → 再反序列化”两轮传输时，多出来的 4 字节会让后续二进制流整体错位，把原本不是键值对的数据重新解析成 Bundle 里的新键值对。CVE-2017-0806、CVE-2017-13286、CVE-2017-13287、CVE-2017-13288、CVE-2017-13289、CVE-2017-13311、CVE-2017-13315 是 2017-2018 年安全公告中同模式的系统框架提权漏洞。

## 原理

- **Parcelable 读写必须对称**：`writeToParcel(Parcel, int)` 与 `readFromParcel(Parcel)`（或构造器）成对实现，读写顺序与类型必须严格一致；Parcel 是无自描述结构的裸字节流，读错一个类型就会让后续字段全部错位。
- **Bundle 二进制格式**（`BaseBundle.writeToParcelInner`）：先占位写长度、写 Bundle 魔数 `0x4C444E42`，再 `writeArrayMapInternal`：写键值对数量，逐对写 key String 与 `writeValue(value)`。`writeValue` 先写类型码（`VAL_NULL=-1`、`VAL_STRING=0`、`VAL_INTEGER=1`、`VAL_MAP=2`、`VAL_BUNDLE=3`、`VAL_PARCELABLE=4`、`VAL_SHORT=5`、`VAL_LONG=6`、`VAL_FLOAT=7` …），对 Parcelable 写 `VAL_PARCELABLE` 与类名，再调对象自己的 `writeToParcel`。反序列化按同一格式顺序读；遇到 Parcelable 就调用其 `readFromParcel` 重新构造对象。
- **不匹配如何产生错位**：例如 `PeriodicAdvertisingReport.writeToParcel` 写 `writeInt(syncHandle); writeLong(txPower); writeInt(rssi); ...`，而 `readFromParcel` 读 `syncHandle = in.readInt(); txPower = in.readInt(); rssi = in.readInt(); ...`；`DcParamObject` 则是 `writeLong(mSubId)` 对 `readInt()`。同一个对象“写出去占 8 字节、读回来只取 4 字节”。第一轮反序列化后字段值看起来可能正常（多出的字节被后续字段吸收），但由中间方重新序列化时，布局比读方预期多 4 字节。
- **成为漏洞的关键条件**：数据流里有“两次跨进程序列化”——第一次写入要与中间方的读取严格对齐（以通过中间检查），第二次由中间方重新写出时错位，把原本藏在成员数据里的字节变成最终消费者可见的新键值对（具体绕过见关联利用卡）。
- **查找方法**：原文指出在源码树里搜索序列化/反序列化不匹配的 Parcelable 类较为容易，漏洞作者应是持续批量发现这类问题；每个类的不匹配情况不同，利用时的 Bundle 布局需要逐个重新设计。

原文列出的 7 个同类 CVE：

| CVE | Parcelable 对象 | 公布时间 |
| --- | --- | --- |
| CVE-2017-0806 | GateKeeperResponse | 2017.10 |
| CVE-2017-13286 | OutputConfiguration | 2018.04 |
| CVE-2017-13287 | VerifyCredentialResponse | 2018.04 |
| CVE-2017-13288 | PeriodicAdvertisingReport | 2018.04 |
| CVE-2017-13289 | ParcelableRttResults | 2018.04 |
| CVE-2017-13311 | SparseMappingTable | 2018.05 |
| CVE-2017-13315 | DcParamObject | 2018.05 |

## 触发条件

- 系统框架中存在 `writeToParcel`/`readFromParcel` 类型不一致的 Parcelable 类（未打对应补丁）。
- 存在把外部可控 Bundle 跨进程序列化两次的路径：低权限方写入 → 中间服务反序列化并做安全检查 → 再序列化 → 高权限组件反序列化并使用。
- 攻击者能控制 Bundle 中某对象成员的内容（把要“偷渡”的数据放进该对象里）。

## 利用步骤

1. 在源码中比对 Parcelable 的 `writeToParcel` 与 `readFromParcel`，找出读写类型/长度不一致（int/long、String/ByteArray 等）的类。
2. 找到“两轮序列化”的数据流与中间检查点（中间方读取 → 检查 → 再次 `writeBundle` → 最终消费者读取并使用）。
3. 第一轮构造：按中间方 `readFromParcel` 的类型对齐写入（读端是 int 就按 int 写），把要偷渡的数据藏进错位后会被新解析的字节区（例如对象自带的 ByteArray 成员）。
4. 第二轮由中间方按 `writeToParcel` 的 write 端类型（long）重新写出，最终消费者按 read 端类型（int）读入产生 4 字节错位，偷渡数据就变成新键值对。
5. 手工构造原始 Bundle 字节：写长度、写魔数 `0x4C444E42`、`appendFrom` 手工字节流，再 `Bundle.readFromParcel` 得到对象。
6. 完整绕过案例与两段 PoC 见 [[mobile-android-bundle-desync-bypass-checkkeyintent-settings-choose-lock-password]]。

## PoC

原文用以下代码把序列化后的 Bundle 存为文件，便于用十六进制观察布局（图 01 即 `xxd` 该文件：长度 `0x160`、魔数 `BNDL`（0x4C444E42）、键值对数量 2、key 长度 `0600 0000`…、`VAL_PARCELABLE=4`、类名 `android.content.Intent`、以及作为 value 的 Intent 序列内容）：

```java
Bundle bundle = new Bundle();
bundle.putParcelable(AccountManager.KEY_INTENT, makeEvilIntent());

byte[] bs = {'a', 'a', 'a', 'a'};
bundle.putByteArray("AAA", bs);
Parcel testData = Parcel.obtain();
bundle.writeToParcel(testData, 0);
byte[] raw = testData.marshall();
try {
    FileOutputStream fos = new FileOutputStream("/sdcard/obj.pcl");
    fos.write(raw);
    fos.close();
} catch (FileNotFoundException e) {
    e.printStackTrace();
} catch (IOException e) {
    e.printStackTrace();
}
```

不匹配类核心片段（原文）：

```java
// PeriodicAdvertisingReport（CVE-2017-13288）
@Override
public void writeToParcel(Parcel dest, int flags) {
    dest.writeInt(syncHandle);
    dest.writeLong(txPower);
    dest.writeInt(rssi);
    dest.writeInt(dataStatus);
    if (data != null) {
        dest.writeInt(1);
        dest.writeByteArray(data.getBytes());
    } else {
        dest.writeInt(0);
    }
}
private void readFromParcel(Parcel in) {
    syncHandle = in.readInt();
    txPower = in.readInt();
    rssi = in.readInt();
    dataStatus = in.readInt();
    if (in.readInt() == 1) {
        data = ScanRecord.parseFromBytes(in.createByteArray());
    }
}

// DcParamObject（CVE-2017-13315）
public void writeToParcel(Parcel dest, int flags) {
    dest.writeLong(mSubId);
}
private void readFromParcel(Parcel in) {
    mSubId = in.readInt();
}
```

## 变体与关联

- 具体利用：绕过 AccountManager `checkKeyIntent`、以 Settings（uid 1000）启动任意 Activity 的 Bundle 布局与完整 PoC 见 [[mobile-android-bundle-desync-bypass-checkkeyintent-settings-choose-lock-password]]。
- 原文后记的“不一致（inconsistency）漏洞”方法论同族：mmap 与 munmap 不一致、同一功能 Java 与 C 实现不一致、不同系统对同一标准的实现不一致。
- Android 其它 Intent/组件边界手法：[[mobile-android-intent-redirection-fileprovider-grant-uri-private-file-read]]。

## 检测与防御

- 框架侧修补当然是让 `writeToParcel`/`readFromParcel` 对称（官方补丁），及时更新系统安全补丁级别。
- 审计：批量比对 Parcelable 读写类型是否一致；对外部传入的 Bundle 不做盲目透传，跨权限边界前校验键值结构。
- 检测：关注异常 Bundle 结构（键为空/控制字符、嵌套层级与长度异常等）。
