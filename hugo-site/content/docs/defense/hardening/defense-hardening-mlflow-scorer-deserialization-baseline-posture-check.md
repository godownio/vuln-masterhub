---
id: defense-hardening-mlflow-scorer-deserialization-baseline-posture-check
title: MLflow 第三方 Scorer 反序列化 RCE 的部署面加固与只读基线自检：版本 ≥ 3.17.0、EUID 非 0、四个 scorer 包目录不可写、MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false，配合只读根文件系统与对象存储
type: scenario
domain: defense
path: defense/hardening
technique: mlflow-scorer-deserialization-baseline-posture-check
tags:
- defense
- hardening
- mlflow
- posture-check
- non-root
- readonly-packages
- artifact-store
- cve-2026-116692
- ai-ml-platform
cve:
- CVE-2026-116692
severity: high
confidence: high
status: verified
created: '2026-12-25'
updated: '2026-12-25'
affected_versions: 'MLflow 3.12.0rc0 至 < 3.17.0（CVE-2026-116692 影响范围；v3.17.0 / PR #25906 修复，commit a732443e695c3c677680c54320efc394c81654ab）'
verification:
  verified_by: verifier-V1549
  verified_at: '2026-12-25T19:29:07+08:00'
  notes: '已对照原文与图 18/19/24/26 核对：CVE-2026-116692、GHSA-26p8-2jq9-3vq9、影响范围 3.12.0rc0 至 < 3.17.0、修复 PR #25906/commit a732443e、机制、步骤与实测输出一致；上游 v3.17.0 仍允许 file:// artifact_location 已在 affected_versions 注明。'
url: /docs/defense/hardening/defense-hardening-mlflow-scorer-deserialization-baseline-posture-check/
draft: false
kb_aliases:
- MLflow 安全基线自检
- check_mlflow_posture.py
- MLflow Scorer 加固
- MLflow 包目录可写性检查
- MLflow 反序列化 RCE 防护
- CVE-2026-116692 加固
---

## 一句话结论

针对 MLflow 第三方 Scorer 反序列化 RCE（CVE-2026-116692），即使升级到 v3.17.0，Experiment 的 `artifact_location` 仍允许 `file://` 本地目录，必须靠运行面收紧兜底：用只读基线自检脚本 `check_mlflow_posture.py` 检查——版本 `>= 3.17.0`、进程 EUID 非 0、`mlflow.genai.scorers.{ragas,deepeval,trulens,phoenix}` 四个包目录 `writable=False`、`MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false`——再配合非 root 容器/只读根文件系统、对象存储 artifact 后端与开启 basic-auth/`--allowed-hosts`。官方默认镜像以 root 运行且四个包目录可写（自检 4 项 WARN），`--user 1000:1000` 后 4 个包目录全部转为 PASS。

## 原理

- **为什么升级本身不够**：`#25906` 修的是 Scorer 反序列化侧（精确模块白名单、`metric_name.isidentifier()`、拒绝 `kwargs["metric_name"]`、`issubclass(Scorer)` 校验）；`Experiment artifact_location` 依然允许指定本地 `file://` 路径（`handlers.py:1423-1434, 2600-2656`、`validation.py:737-743`、`local_artifact_repo.py`），只能依赖操作系统文件权限兜底。攻击链是 Experiment（`file://` 任意目录）→ Run（派生 `<run_id>/artifacts`）→ `upload-artifact`（自动 `mkdir` 落盘）→ `/ajax-api/3.0/mlflow/scorer/invoke`（主进程同步 `Scorer.model_validate_json` → `importlib.import_module` 执行顶层代码）。只要服务进程对 scorer 包目录没有写权限，这条链就断在放置阶段。
- **默认镜像面**：官方 `docker/Dockerfile:1-3` 基于 `python:3.11-slim-trixie` 直接安装，未声明 `USER` → 默认 `EUID 0`；自检在默认 `v3.16.0` 容器里输出 `[WARN] 当前进程 EUID: 0`，四个包目录（`/usr/local/lib/python3.12/dist-packages/mlflow/genai/scorers/{ragas,deepeval,trulens,phoenix}`）全部 `writable=True`；`MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false` 为 PASS。
- **降权即断链**：`docker run --user 1000:1000` 跑同一脚本，输出 `[PASS] 当前进程 EUID: 1000`，四个包目录全部 `writable=False`；再叠加 `readOnlyRootFilesystem: true`（仅独立 Artifact/临时目录挂可写卷）可彻底消除往包目录写 `.py` 的可能。
- **存储与认证面**：`mlflow server` 默认 `--app-name` 为 `None`（不开启认证）；开启 `basic-auth` 后调用方需具备 Experiment 创建/更新、Artifact 上传与 Scorer 调用权限；`--artifacts-only` 会禁用 `_invoke_scorer_handler`；`--serve-artifacts` 配合 `--artifacts-destination s3://...`（或 GCS / Azure Blob）可把制品存储与 Tracking Server 本地文件系统解耦。
- **同版本配套收口**：`#25890` 拒绝可篡改外联的 `kwargs`（GHSA-2wqp-q3c6-ccj5）；`#26225` 自定义装饰器 Scorer（`call_source`）限制仅在独立 Job Executor 子进程（校验 `_MLFLOW_IN_JOB_EXECUTOR`、`_MLFLOW_SERVER_BOOT_ID`）；`#26157` Basic Auth 子资源权限；`#26428` paddle flavor `MLFLOW_ALLOW_PICKLE_DESERIALIZATION` 显式开关。
- **防漂移守卫**：`tests/genai/scorers/test_serialization.py` 的 `test_third_party_scorer_allow_list_is_exactly_the_scorer_defining_modules` 用 `ast` 扫描四个框架包内定义 `*Scorer` 子类的模块，断言其集合等于 `THIRD_PARTY_SCORER_ALLOWED_MODULES`（防漏配、防混入不定义 Scorer 的中间包）；回归测试回放到父提交 `a732443e695c~1` 时多条 `FAILED`、修复提交 `a732443e695c` 全部 `PASSED`。

## 触发条件

- 面向部署了 MLflow Tracking Server 的防守方/运维方；检查脚本以与 MLflow 进程相同的用户/容器内运行（EUID 与包目录可写性要以服务进程视角为准）。
- 目标存在 CVE-2026-116692 攻击面（MLflow 3.12.0rc0–<3.17.0 未升级，或已升级但仍允许 `file://` artifact_location 且 scorer 包目录可写、默认无认证）。
- 可读取 `mlflow.__version__`、`os.geteuid()`、`importlib.util.find_spec` 定位四个 scorer 包目录、环境变量 `MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS`。

## 利用步骤

1. 把 `check_mlflow_posture.py` 只读挂进容器：`docker run --rm -v "$(pwd)/check_mlflow_posture.py:/tmp/check.py:ro" <image> python3 /tmp/check.py`。
2. 在默认 `v3.16.0` 容器里读取基线：`[WARN] MLflow 版本: 3.16.0（安全基线 >= 3.17.0）`、`[WARN] 当前进程 EUID: 0`、4 个包目录 `writable=True`、`MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false` PASS。
3. 换非 root 运行 `--user 1000:1000` 的 `v3.17.0` 容器：版本 3.17.0 PASS、EUID 1000 PASS、4 个包目录 `writable=False` 全 PASS。
4. 加固落地：升级 `>= 3.17.0`；Dockerfile/编排加非 root USER 或 `--user 1000:1000`、K8s `readOnlyRootFilesystem: true`，仅独立 Artifact/临时目录可写；`--serve-artifacts --artifacts-destination s3://...`（或 GCS / Azure Blob）；开启 `--app-name basic-auth` 与 `--allowed-hosts`；保持 `MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false`。
5. 定期重复基线自检，把版本、EUID、四个包目录可写性、开关状态作为巡检项；新增 Scorer 模块时同步跑 AST 白名单防漂移单测。

## PoC

只读基线自检（按原文 `check_mlflow_posture.py` 整理，节选）：

```python
import importlib.util, os
from pathlib import Path
from packaging.version import Version
import mlflow

SAFE_VERSION = Version("3.17.0")
TARGET_PACKAGES = ["mlflow.genai.scorers.ragas", "mlflow.genai.scorers.deepeval",
                   "mlflow.genai.scorers.trulens", "mlflow.genai.scorers.phoenix"]

def check_version():
    cur = Version(mlflow.__version__)
    print(f"[{'PASS' if cur >= SAFE_VERSION else 'WARN'}] MLflow 版本: {cur}（安全基线 >= {SAFE_VERSION}）")

def check_process_user():
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    print(f"[{'PASS' if uid != 0 else 'WARN'}] 当前进程 EUID: {uid}（建议以非 root 用户运行）")

def check_package_writability():
    for pkg in TARGET_PACKAGES:
        spec = importlib.util.find_spec(pkg)
        if not spec or not spec.submodule_search_locations:
            print(f"[INFO] 未定位到包目录: {pkg}"); continue
        pkg_dir = Path(list(spec.submodule_search_locations)[0])
        writable = os.access(pkg_dir, os.W_OK)
        print(f"[{'WARN' if writable else 'PASS'}] 包目录可写性 ({pkg}): writable={writable} ({pkg_dir})")

def check_env_guards():
    custom = os.environ.get("MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS", "false").lower()
    print(f"[{'WARN' if custom in ('1','true','yes') else 'PASS'}] MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS={custom}")
```

实测输出（降权后）：

```
[PASS] MLflow 版本: 3.17.0（安全基线 >= 3.17.0）
[PASS] 当前进程 EUID: 1000（建议以非 root 用户运行）
[PASS] 包目录可写性 (mlflow.genai.scorers.ragas): writable=False (/usr/local/lib/python3.12/dist-packages/mlflow/genai/scorers/ragas)
[PASS] 包目录可写性 (mlflow.genai.scorers.deepeval): writable=False (...)
[PASS] 包目录可写性 (mlflow.genai.scorers.trulens): writable=False (...)
[PASS] 包目录可写性 (mlflow.genai.scorers.phoenix): writable=False (...)
[PASS] MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false
```

## 变体与关联

- 关联攻击卡：[[web-python-deserialization-mlflow-third-party-scorer-import-module-prefix-pep420-rce]]（Scorer 反序列化 `import_module` 前缀白名单 + PEP 420 链）、[[web-python-mlflow-artifact-location-file-scheme-arbitrary-dir-write]]（`file://` artifact_location + `upload-artifact` 落盘原语）。
- 同层加固卡：[[defense-hardening-django-owasp-top10-baseline-settings]]、[[defense-hardening-java-deser-fix-location-resolveclass-objectinputstream]]、[[defense-hardening-landlock-sandbox-unix-socket-ipc-isolation]] 等（具体组件的安全基线/加固落地）。
- 扩展巡检：把「Experiment artifact_location 是否为非预期 `file://` 路径」「包目录下是否出现 `<run_id>/artifacts/*.py`」「`/ajax-api/3.0/mlflow/scorer/invoke` 的 module 是否含异常子目录」加入日志检测；对象存储开启后核对 `--artifacts-destination` 生效。
- 边界：基线脚本是只读探测，不能阻止已发生的攻击；降权只对「包目录不可写」的部署有效，若进程仍需写其他可导入路径（如自定义 `PYTHONPATH` 目录、`.pth` 目录）需一并收紧。

## 检测与防御

- **基线自检项**：版本 `>= 3.17.0`；EUID != 0；四个 `mlflow.genai.scorers.*` 包目录 `writable=False`；`MLFLOW_SERVER_ENABLE_CUSTOM_SCORERS=false`。
- **加固**：非 root + 只读根文件系统/只读包目录 + 独立可写卷；artifact 用对象存储（`--serve-artifacts` + `--artifacts-destination s3://...`）；开启 `--app-name basic-auth` 与 `--allowed-hosts`；`--artifacts-only` 可禁用 scorer invoke；升级到 v3.17.0 合入 #25906/#25890/#26225 等修复。
- **检测信号**：Experiment 的 `artifact_location` 指向 `file://*/dist-packages/*` 或 `site-packages`；`upload-artifact` 的 `path` 为 `.py` 且落到 scorer 包目录；`scorer/invoke` 的 `third_party_scorer_data.module` 含 `<uuid>/artifacts.` 段；v3.17.0 拒绝日志 `is not in the allow-list [...]`；进程异常 `free()`/崩溃不在本漏洞表现内，主进程 import 异常/新模块加载更值得关注。
- **回归防线**：AST 白名单精确性单测（`test_third_party_scorer_allow_list_is_exactly_the_scorer_defining_modules`）与 pytest 回放对照，防止精确白名单被改回前缀匹配或漏配新模块。
