---
id: mobile-ios-iap-purchased-getter-tweak-hook-unlock
title: iOS 内购/高级功能解锁：dumpdecrypted + class-dump + cycript 定位校验方法，lldb 改 r0 确认后 Theos tweak hook isPurchased 恒返回 1
type: scenario
domain: mobile
path: mobile/ios
technique: ios-iap-purchased-getter-tweak-hook-unlock
tags:
- ios
- reverse
- tweak
- theos
- hook
- iap
- in-app-purchase
- cycript
- lldb
- class-dump
- jailbreak
cve: []
severity: medium
confidence: medium
status: verified
created: '2026-12-22'
updated: '2026-12-22'
verification:
  verified_by: verifier-V1537
  verified_at: '2026-12-22T15:47:33+08:00'
  notes: 已对照原文全文核对：dumpdecrypted 砸壳、class-dump --arch armv7 -S -s -H、cycript -p 注入后 UIApp.keyWindow.recursiveDescription().toString() 打印视图层次找 KLSwitch、nextResponder 追 controller、CatalogInfoViewController.h 的 cycleSwitch、[#0x... cycleSwitch:YES] 弹购买框、debugserver+lldb image list -o -f 取 ASLR 0x0003c000、函数起始 0x0004fdf0 断点 ni 后 r0=nil 改 1 解锁、Theos hook Purchased 的 purchased getter isPurchased 恒返回 1，均与原文一致。原文 App 名称未公开、截图缺失（tweak 源码为示意），卡内已注明；App 名称/厂商/作者信息未写入卡片。测试环境（iPhone 4s/iOS 8.3/App 1.6.6）非受影响版本声明，未设 affected_versions。dedup 候选全为 new，无同链卡。
url: /docs/mobile/ios/mobile-ios-iap-purchased-getter-tweak-hook-unlock/
draft: false
kb_aliases:
- iOS 内购破解
- isPurchased hook 解锁
- Theos tweak 内购解锁
- cycript 定位 controller 校验方法
- 砸壳 class-dump 内购
- iOS 付费功能解锁 tweak
- lldb 改 r0 解锁内购
---

## 一句话结论

越狱 iOS 设备上做内购/高级功能解锁：dumpdecrypted 砸壳 + class-dump 导出头文件，cycript 打印视图层次（`UIApp.keyWindow.recursiveDescription().toString()`）并沿 nextResponder 找到控制器、调用疑似开关方法（如 `[CatalogInfoViewController cycleSwitch:YES]`）验证；再用 debugserver + lldb 按 ASLR 偏移下断点确认校验方法 `isPurchased` 返回 nil，最后用 Theos 写 tweak hook `purchased` 属性的 getter（`isPurchased`）恒返回 1，即可解锁高级功能。

## 原理

- **付费状态是客户端本地 BOOL**：App 用一个属性 `@property(nonatomic,getter=isPurchased,setter=setPurchased:) BOOL purchased` 决定高级功能是否放开；把它恒置 1 即可解锁。
- **流程**：
  1. dumpdecrypted 砸壳——App Store 二进制有加密，先解密出可分析的可执行文件。
  2. class-dump 导出 .h 头文件，找控制器与属性。
  3. cycript 注入（`cycript -p <pid>`）：`UIApp.keyWindow.recursiveDescription().toString()` 打印视图层次，找到目标开关控件（原文为 KLSwitch），经 nextResponder 追溯所属 controller，在头文件里找带 switch 字样的方法（`CatalogInfoViewController.h` 的 `cycleSwitch`），调用它触发购买弹窗以确认目标。
  4. debugserver + lldb 远程调试：`image list -o -f` 取 ASLR 偏移（原文 0x0003c000）；IDA/Hopper 里找 `[CatalogInfoViewController cycleSwitch]` 与 `isPurchased`，在函数起始地址 + ASLR 处下断点，`ni` 单步到判断处，`r0` 为 nil —— 改为 1 即解锁（验证了该函数的判定作用）。
  5. Theos tweak：hook `Purchased` 类的 `purchased` 属性 getter `isPurchased`，恒返回 1。
- **前提**：越狱设备（可 ssh，装 dumpdecrypted、class-dump、cycript、debugserver、lldb、Theos），且 App 未做反调试/混淆（原文称当时绝大多数 App 连基本反调试都没有）。

## 触发条件

- 越狱 iOS 设备与调试环境（dumpdecrypted、class-dump、cycript、debugserver、lldb、Theos）。
- App 的付费/高级功能状态由本地 BOOL 属性判定，未做服务端强校验。
- App 未做反调试、越狱检测或类名/方法名混淆。

## 利用步骤

1. ssh 到手机，`ps -e` 找到目标 App 进程（`/var/mobile/Containers/Bundle/Application/.../xxx.app/xxx` 即目标可执行文件）与 pid。
2. dumpdecrypted 砸壳；`class-dump --arch armv7 -S -s -H <可执行文件> -o <输出目录>` 导出头文件。
3. `cycript -p <pid>` 注入；`UIApp.keyWindow.recursiveDescription().toString()` 打印视图层次 → 找到目标开关控件（KLSwitch）→ nextResponder 找 controller → 在 class-dump 头文件中找 switch 相关方法（`CatalogInfoViewController.h` 的 `cycleSwitch`）→ 调用 `[#0x... cycleSwitch:YES]` 观察是否弹购买框。
4. debugserver + lldb：`image list -o -f` 取 ASLR 偏移；IDA/Hopper 查 `[CatalogInfoViewController cycleSwitch]` 与 `isPurchased`；在函数起始处（地址 + ASLR）下断点，`ni` 到判断处，把 `r0` 改为 1 → 高级功能可用。
5. Theos 新建 tweak：在 `Purchased.h` 找到 `@property(nonatomic,getter=isPurchased,setter=setPurchased:) BOOL purchased`，hook `isPurchased` 返回 1；编译打包安装到越狱手机。

## PoC

Theos tweak（按原文步骤示意，原文源码在截图中）：

```objc
%hook Purchased
- (BOOL)isPurchased {
    return YES;
}
%end
```

验证（lldb）：在 `isPurchased`/`cycleSwitch` 函数起始地址 + ASLR 偏移处下断点，单步到判断处后 `register write r0 1`（原文：把 r0 的值改为 1）。

## 变体与关联

- 关联：[[mobile-ios-proxy-script-response-tamper-feature-unlock]]（网络层改 API 响应解锁功能限制，非本地 hook）。
- 关联：[[mobile-ios-proxy-detection-getproxystatus-hook-bypass]]（hook 系统 API 绕代理检测）。
- 关联：[[mobile-ios-ssl-pinning-sslkillswitch2-disable-cert-validation]]（越狱插件绕证书校验）。
- 变体：去广告/解锁 VIP 同理——hook 判定属性 getter；也可用 Frida（`Interceptor.attach` / `replace`）替代 Theos tweak；原文第 2 节提到防护侧手段（动态防护组件、反调试、方法/类名混淆、LLVM IR 层混淆）。
- 边界：服务端二次校验、反调试/越狱检测、类名方法名混淆、LLVM 层混淆都会提高难度。

## 检测与防御

- 检测：越狱设备上的 tweak/动态注入痕迹（cycript/debugserver 进程、注入的 dylib）；付费状态本地判定被篡改。
- 防御：关键权限服务端校验；反调试与越狱检测；类名/方法名混淆；LLVM IR 混淆；完整性校验。
