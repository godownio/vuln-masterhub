---
id: mobile-android-rotexy-device-admin-poll-revoke-lockscreen
title: Rotexy 银行木马设备管理员持久化：SuperService 每秒检查管理员权限并无限循环请求激活，onDisableRequested 广播 ReceiveAdminRequest 触发立即熄屏阻止撤销，获批后隐藏图标
type: scenario
domain: mobile
path: mobile/android
technique: rotexy-device-admin-poll-revoke-lockscreen-loop
tags:
- android
- malware
- banker
- rotexy
- device-admin
- persistence
- anti-uninstall
- lockscreen
- evasion
cve: []
severity: high
confidence: medium
status: verified
created: '2026-12-19'
updated: '2026-12-19'
verification:
  verified_by: V1395
  verified_at: '2026-12-19T20:53:56+08:00'
  notes: '已对照原文与图 11/12-14/15/16/17/18 核对：SuperService 每秒检查与无限循环请求、setAdminDevice 的 ADD_DEVICE_ADMIN/ADD_EXPLANATION、onDisableRequested 广播 ReceiveAdminRequest 与返回文案一致；已修正图号：Boot.onReceive 日志为图 12-14，图 17 为“Не удалось установить приложение (Ошибка: 404)”（“Идет инициализация”伪装页为图 11），KB 与草稿同步；dedup top 候选均 related；无受影响版本。'
url: /docs/mobile/android/mobile-android-rotexy-device-admin-poll-revoke-lockscreen/
draft: false
kb_aliases:
- Rotexy 设备管理员
- setAdminDevice
- ReceiveAdminRequest
- 每秒权限检查
- 无限请求管理员
- 撤销即熄屏
- 隐藏图标
---

## 一句话结论

Rotexy 把设备管理员权限做成常驻自愈闭环：`SuperService` 被杀后会自行重启并每秒检查一次管理员权限，缺失就用 `ADD_DEVICE_ADMIN` Intent（`SetAdmin` ComponentName + “应用已通过检查、完全安全”俄语说明）无限循环弹系统激活页；用户尝试撤销时 `onDisableRequested` 立即发 `ReceiveAdminRequest` 广播并返回“该应用是系统应用”的欺骗文案，服务收信后立即关闭屏幕阻止用户操作；若仍被撤销成功就继续无限请求，而授权后木马会隐藏桌面图标。

## 原理

- **权限守护服务**：正文说明检查通过后 Rotexy 向 GCM 注册并启动 `SuperService` “以跟踪木马是否具有设备管理员权限。如果被停止运行，`SuperService` 还会跟踪自己的状态并重新启动。木马每秒执行一次特权检查，如果不具备这个权限，木马会向用户无限循环请求这些权限”。图 12-14 的 `Boot.onReceive` 日志（`[WARNING] Обнаружен остановленный основной сервис, запускаем заново!`、`Поймали сигнал от:`、`Отправляем информацию о получении задания ID:`）显示 `Boot` 接收器按信号拉起/重拉服务。
- **激活请求（图 15 `setAdminDevice()`）**：构造 `new Intent("android.app.action.ADD_DEVICE_ADMIN")`，`putExtra("android.app.extra.DEVICE_ADMIN", SetAdmin 的 ComponentName)`，`putExtra("android.app.extra.ADD_EXPLANATION", "Приложение проверено и является полностью безопасным! Выполнить запуск?")`（“应用已通过检查，完全安全！执行启动？”）——用伪造的安全说明降低用户戒心；图 16 系统激活页标题显示 `Удаленное управление Android`（Android 远程控制）、VISA 图标、权限项 `Блокировка экрана`（锁定屏幕）。
- **撤销即熄屏（图 18 `onDisableRequested`）**：`context.sendBroadcast(new Intent(context, Boot.class).addFlags(268435456).setAction(Plugs.ReceiveAdminRequest));` 然后 `return "Приложение: " + context.getResources().getString(2131165185) + " является системным!";`——在系统询问是否取消设备管理员的回调里先把 `ReceiveAdminRequest` 广播发给 `Boot`，由服务立刻关闭手机屏幕（正文：“如果木马检测到用户试图撤销其管理员权限，则会立即关闭手机屏幕，尝试停止用户操作”），同时向用户展示“该应用是系统应用”的假提示；`FLAG_ACTIVITY_NEW_TASK`(268435456) 保证广播/启动上下文可用。
- **撤销后的循环**：正文说明“如果成功撤销权限，则木马会重新不断请求管理员权限”——结合每秒轮询，用户每次取消都会被再次弹激活页，难以完成卸载。
- **授权后隐藏图标**：正文说明用户同意并赋予权限后，木马“会显示另一个页面，并且隐藏自身图标”（图 17 显示 `Установка / Не удалось установить приложение (Ошибка: 404)` 的页面；`Установка / Идет инициализация приложения! Подождите...` 是首次启动未通过环境/国家检查时显示的伪装页，见图 11），桌面见不到入口，普通用户找不到可卸载的对象。
- **其他自保行为**：程序运行时跟踪“打开并重启手机”（开机自启）、“终止木马运行”（重新启动）、“应用程序发送短信”（此时手机切换到静音模式）。
- **为什么成立**：设备管理员应用在取消激活前不能被常规卸载/强停（Android 的 DevicePolicyManager 语义）；`onDisableRequested` 是系统在弹确认框前必经的回调，攻击者在此拦截、熄屏并返回文案，让“取消激活”这一操作无法顺利完成；每秒轮询把“撤销成功”的窗口压缩到极小，重新弹窗直到用户放弃。

## 触发条件

- 用户安装并打开 APK，在系统激活页点 `АКТИВИРОВАТЬ` 同意激活设备管理员（无法静默，必须用户点确认）。
- 设备有锁屏（熄屏）能力且 `SuperService` 具备显示/唤醒相关权限或处于前台；Android 版本对 `onDisableRequested` 回调与设备管理员语义照常生效。
- 木马进程存活或由 `Boot` 接收器/开机广播拉起；设备未处于安全模式；`SuperService` 未被系统彻底禁用。
- 分析侧：反编译见 `Plugs.ReceiveAdminRequest`、`setAdminDevice`、`ADD_DEVICE_ADMIN`、`ADD_EXPLANATION`、`onDisableRequested`、`Boot` 接收器与 `SuperService`；日志含上述俄语字符串。

## 利用步骤

（按样本行为还原，非攻击复现）

1. 首次运行：木马通过 `setAdminDevice()` 弹 `ADD_DEVICE_ADMIN` 激活页（带“应用已通过检查，完全安全”说明与 VISA/“Android 远程控制”伪装），用户点“激活”。
2. 激活后 `SuperService` 常驻：每秒检查 `DevicePolicyManager` 是否仍为管理员；被强杀后自重启；无权限则无限循环再次弹激活页。
3. 用户进“设置→设备管理器”尝试取消激活时，系统先调用 `onDisableRequested`：木马发 `ReceiveAdminRequest` 广播让 `Boot` 服务立刻关闭屏幕阻止操作，并返回“该应用是系统应用”的提示文案。
4. 若仍取消成功，每秒轮询发现无权限，立即再次弹激活页（无限循环）；同时木马显示伪装安装页并隐藏桌面图标。
5. 若用户在某个窗口成功卸载，需先进入安全模式/ADB 取消激活；期间木马会持续监听开机、短信发送等事件并重启自身。

## PoC

按原文代码截图重写的最小示意（占位 ID，未执行）：

```java
// ① 图 15：引导用户激活设备管理员
private void setAdminDevice() {
    Intent v1 = new Intent("android.app.action.ADD_DEVICE_ADMIN");
    v1.putExtra("android.app.extra.DEVICE_ADMIN", new ComponentName(this, SetAdmin.class));
    v1.putExtra("android.app.extra.ADD_EXPLANATION",
        "Приложение проверено и является полностью безопасным! Выполнить запуск?");
    startActivity(v1);
}

// ② 图 18：用户尝试取消激活时，广播给 Boot 触发熄屏，并返回“系统应用”文案
@Override
public CharSequence onDisableRequested(Context context, Intent intent) {
    context.sendBroadcast(new Intent(context, Boot.class)
        .addFlags(268435456)                      // FLAG_ACTIVITY_NEW_TASK
        .setAction(Plugs.ReceiveAdminRequest));
    return "Приложение: " + context.getResources().getString(2131165185) + " является системным!";
}
```

```text
# 行为闭环（正文描述）：
SuperService 每秒检查 admin 权限；无权限 → 无限循环 ADD_DEVICE_ADMIN 激活页
被强杀 → 自行重启 / Boot 接收器拉起（日志 "Обнаружен остановленный основной сервис, запускаем заново!"）
撤销尝试 → onDisableRequested 广播 ReceiveAdminRequest → 立即关闭屏幕
撤销成功 → 继续无限循环请求；授权成功 → 显示伪装安装页并隐藏图标
```

## 变体与关联

- 同类设备管理员对抗卡：[[mobile-android-device-admin-lockscreen-overlay-call-unlock]]（MyAdmin 在 onDisableRequested 里 `lockNow()+resetPassword()` 锁屏，本卡是广播触发熄屏 + 每秒轮询无限重弹）、[[mobile-android-sms-interceptor-device-admin-hide-observer-sms-command]]（DeviceAdminReceiver 抗卸载 + `setComponentEnabledSetting` 隐藏图标 + 激活状态短信回报）、[[mobile-android-syncadapter-periodic-sync-force-stop-revive]]（SyncAdapter 周期拉活，另一种被强停后复活）。
- 同族其他卡：[[mobile-android-rotexy-sms-command-codes-channel]]（短信 `3458` 可撤销本卡的管理员权限）、[[mobile-android-rotexy-command-map-gcm-c2-sms]]（`STOP`/`RESTART` 控 `SuperService`）。
- 变体：`onDisableRequested` 里直接调 `DevicePolicyManager.lockNow()`/`resetPassword()`；隐藏图标用 `setComponentEnabledSetting(..., DISABLED)`；轮询周期改为 AlarmManager/JobScheduler；返回文案改成“系统更新/杀毒组件”；用 `ADD_EXPLANATION` 伪造安全话术。
- 边界：激活必须用户手动点确认（无法静默）；Android 7+ 后台弹窗/悬浮窗受限；`onDisableRequested` 的返回值只在部分版本/设备显示；安全模式、ADB `dpm remove-active-admin` 或恢复出厂可解除；用户停用“设备管理器”权限后服务无法获取管理员态仍需继续弹窗。

## 检测与防御

- 检测：机构/EDR 监控设备管理员列表变化；APK 静态字符串 `android.app.action.ADD_DEVICE_ADMIN` + `android.app.extra.ADD_EXPLANATION` + 俄语“完全安全/系统应用”文案；`onDisableRequested` 内 `sendBroadcast(... ReceiveAdminRequest)`；`Boot` 接收器与 `SuperService` 的 1 秒定时轮询、`onDestroy` 自重启；`setComponentEnabledSetting` 禁用 launcher；秒级 `dpm.isAdminActive` 调用。
- 防御：不安装来源不明的“远程控制/更新/安全”APK；激活设备管理员前核对应用名与权限页（本例显示“锁定屏幕”+ VISA 图标，与“系统组件”不符）；企业 MDM 限制设备管理员白名单与安装来源；Android 企业工作资料隔离。
- 响应：先取消激活再卸载（取消时若熄屏，立即重新亮屏继续；失败则安全模式/ADB `adb shell dpm remove-active-admin <pkg>/.<receiver>` 卸载）；检查短信是否被拦截、是否被远程发过短信；恢复后更换银行与支付密码。
