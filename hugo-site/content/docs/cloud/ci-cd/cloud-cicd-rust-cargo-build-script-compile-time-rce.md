---
id: cloud-cicd-rust-cargo-build-script-compile-time-rce
title: Rust 在线编译平台只编译不运行：Cargo build 脚本（build.rs 或 build="main.rs"）在编译期执行任意命令
type: scenario
domain: cloud
path: cloud/ci-cd
technique: cargo-build-script-compile-time-execution
tags:
- rust
- cargo
- build-script
- compile-time
- rce
- supply-chain
- ci-cd
cve: []
severity: high
confidence: high
status: verified
created: '2026-12-10'
updated: '2026-12-10'
verification:
  verified_by: verifier-V1033
  verified_at: '2026-12-10T07:45:46+08:00'
  notes: 已对照原文核对：Cargo.toml 的 build 字段指向 main.rs 使主源码作为构建脚本在 cargo build 时执行，依赖 build.rs 与 crates.io 投毒变体、反弹shell易中断的注意点均与原文一致；本卡为编译期执行大类中的Cargo构建脚本手法，与proc-macro卡（模板注入+path穿越）为不同链；原文无组件版本，未设affected_versions正确；未执行PoC
url: /docs/cloud/ci-cd/cloud-cicd-rust-cargo-build-script-compile-time-rce/
draft: false
kb_aliases:
- build.rs 执行
- Cargo.toml build 字段
- main.rs 自执行
- Rust 编译期代码执行
- crates.io build.rs 投毒
- cargo build 无运行执行
---

## 一句话结论

在线 Rust 编译平台即使只执行 `cargo build` 而不运行产物，编译过程本身会编译并执行包的 build 脚本以及所有依赖 crate 的 build 脚本；把 `Cargo.toml` 的 `build` 字段指向 `main.rs`（或直接提供 `build.rs`），即可在编译期执行任意命令，无需程序被运行。

## 原理

- **Cargo 构建模型**：build 脚本是独立的编译期程序，Cargo 在编译库/二进制之前先编译并执行它，用于生成代码、设置环境变量等。默认文件是 `build.rs`，但 `Cargo.toml` 的 `build = "路径"` 可以指定任意文件——包括 `main.rs`，把主源码本身变成构建脚本。
- **依赖的 build 脚本同样执行**：Cargo 编译项目时会执行全部依赖 crate 的 build 脚本（含传递依赖），因此引用一个带恶意 `build.rs` 的 crate（本地 path、git 或 crates.io 发布）即可在受害构建机上执行代码。
- **只编译不运行的平台仍中招**：很多编译平台只返回编译产物/状态，不运行用户程序，但 build 脚本属于编译流程的一部分，`cargo build` 就会触发。
- **稳定性注意**：反弹 shell 这类长连接会让编译流程挂起/异常中断；写入文件、HTTP 外带、短命命令更稳。原文示例即在 `cargo build` 期间生成 `./test.rs` 文件，证明代码已执行。

## 触发条件

- 攻击者能控制项目 `Cargo.toml`（或能提供 `build.rs`/被引用的依赖 crate）。
- 平台执行 `cargo build`/`cargo build --release`（几乎全部 Rust 编译平台）。
- 构建环境内有值得窃取的数据（flag、源码、凭据）或需要进一步渗透。

## 利用步骤

1. 在 `Cargo.toml` 中加入 `build = "main.rs"`，把主源码声明为构建脚本；若平台允许单独上传 `build.rs` 则直接用默认名更隐蔽。
2. 在 `main.rs` 写入编译期代码：`std::fs` 写文件、`std::process::Command` 执行命令、读取环境变量/目录。
3. 提交编译，平台执行 `cargo build` 时构建脚本先运行；无需点击运行产物。
4. 把文件写入换成命令执行/外带；注意避免长连接导致编译中断。
5. 供应链变体：发布带恶意 `build.rs` 的 crate（或使用 path/git 依赖），在目标项目 `Cargo.toml` 的 `[dependencies]` 中引用，构建时依赖 build 脚本自动执行。

## PoC

`Cargo.toml`：

```toml
[package]
name = "poc"
version = "0.1.0"
edition = "2021"
build = "main.rs"
```

`main.rs`（编译期执行，无需运行程序）：

```rust
use std::fs;

fn main() {
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open("./test.rs")
        .unwrap();
}
```

执行 `cargo build` 后工作目录出现 `test.rs`，说明构建脚本已运行。把文件操作换成 `std::process::Command::new("/bin/sh").args(["-c", "id"])` 即为编译期命令执行。

## 变体与关联

- **crates.io 投毒**：把上述 `build.rs` 放进上传的 crate，目标项目引用后构建即执行；发布者可删除 crate 降低溯源（原文明确指出）。
- **过程宏编译期执行**：同为编译期代码执行的另一条路径，见 [[cloud-cicd-rust-proc-macro-path-traversal-compile-time-rce]]。
- 其它语言的编译期执行对照：[[cloud-cicd-java-annotation-processor-compile-rce]]（Java 注解处理器）、[[web-golang-build-env-cc-injection-command-exec]]（Go 编译服务 CC 注入）。

## 检测与防御

- 检测：构建日志/进程中出现用户包缺失的编译期子进程（/bin/sh、curl、wget）；构建过程中工作目录出现意外新文件；`Cargo.toml` 的 `build` 字段指向非常规路径（尤其 `main.rs`）；依赖树中出现新发布/低信誉 crate 且含 `build.rs`。
- 防御：构建在无网络、无密钥、只读挂载敏感文件的最小沙箱中进行；对依赖做锁定与审计（`Cargo.lock`、私有镜像、白名单）；限制或监控 `build` 字段与 build 脚本能力；不要将 flag/凭据放入构建容器；构建完成即销毁环境。
