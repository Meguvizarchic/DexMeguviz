<p align="center"><img src="docs/brand/DexMeguviz.svg" width="96" height="96" alt="DexMeguviz"></p>

# DexMeguviz

DexMeguviz 是面向 DEX 和 APK 的 C++20 静态查询库，提供 C ABI、桌面命令行工具和 Android Java/Kotlin 绑定。

## 核心能力

- 按声明顺序读取 DEX 与 APK 来源，检索类、方法、字段、类型、字符串及其引用。
- 按需读取方法体指令、参数、注解与源码调试信息，并执行带深度和预算限制的关系图查询。
- Android 端支持同步查询与可取消的异步任务（`Job`）；桌面端可按需开启 SQLite 查询接口与持久化缓存。

查询结果的完整性以声明的输入范围与预算为准。静态命中仅用于定位字节码中的候选位置，最终运行时绑定与业务校验需由调用方在目标环境中确认，详见 [支持矩阵](docs/support-matrix.md)。

## 快速接入

### Android

通过 Maven Central 添加依赖（也可使用 `io.github.jichuo1.meguviz:meguviz-bom:1.2.0` 统一对齐版本）：

```kotlin
dependencies {
    implementation("io.github.jichuo1.dexmeguviz:dexmeguviz-android:1.2.0")
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.4.21")
}
```

该制品支持 Android 8.1 及以上（`minSdk 27`），包含 `arm64-v8a` 与 `armeabi-v7a`，宿主应用需使用 `compileSdk 37.2` 或更高版本，并由宿主自行提供 Kotlin 标准库（`2.4.21`）。详见 [Maven Central](https://repo.maven.apache.org/maven2/io/github/jichuo1/dexmeguviz/dexmeguviz-android/) 与 [Android 构建与查询示例](docs/getting-started.md#android)。

### 桌面与原生项目

使用 CMake `3.25` 或更高版本与 C++20 工具链构建：

```sh
cmake -S . -B build-local -DDMG_BUILD_TESTS=OFF -DDMG_BUILD_FUZZERS=OFF
cmake --build build-local --config Release --target dexmeguviz
```

通过构建生成的 `dexmeguviz` 可执行文件运行 `inspect app.apk --json` 查看输入与 DEX 结构摘要。桌面 SQL、持久化缓存及其他可选工具的开启方式见 [源码接入指南](docs/getting-started.md)。

## 高效使用

完整说明、Java 示例和真机数据见[高效使用指南](docs/performance-guide.md)，源码 1.2.3 的变化见[版本说明](docs/release-notes-1.2.3.md)。

- **选对入口**：只要候选方法用 `NativeApkFastQuery`；几十条规则查整个 APK，用 `AndroidApkSources` 打开一次再配 `MethodBatchQuery`；逐 DEX 处理或内存紧张用 `ParallelDexQuery`。
- **规则一起查**：`MethodBatchQuery` 每批最多 32 条，普通方法规则会自动共享解码；从 1.2.3 起按 DEX 多线程执行，超过 32 条时用 `MethodBatchQuery.planBatches` 分批。
- **快照只打开一次**：所有批次和后续检查共用，不要每条规则重新打开 APK。
- **线程数可设**：1.2.3 起默认自动用最多 4 个线程，`ApkFdLimits` 的 `maxThreads` 设为 1 即不并行；实测只省约 4–5% 内存，却慢约 2.7 倍，想省内存请用 `ParallelDexQuery`。
- **`ParallelDexQuery` 一次给全规则**：1.2.3 起最多 128 条，1.2.0 为 64 条；每多分一轮就要重新解压、解析全部 DEX。
- **特殊规则单独成批**：带排序、注解、显式范围等条件的规则会让整批失去融合；1.2.3 的 `planBatches` 和 `ParallelDexQuery` 会自动把它们分开。
- **在前台的非主线程运行，并按 APK 身份缓存业务结果**：后台进程可能只能使用部分核心。

## 文档与接入工具

- [AI 接入与迁移技能](.agents/skills/dexmeguviz/SKILL.md)：包含工程盘点、模块选型、Java/Kotlin/C ABI 迁移示例及排障指引
- [源码接入指南](docs/getting-started.md) · [支持矩阵](docs/support-matrix.md) · [Android 构建切片](bindings/android/README.md)
- [来源符号与文本](docs/contracts/source-symbol-text-v1.md) · [成员引用](docs/contracts/source-member-ref-v1.md)
- [方法事实](docs/contracts/jni-method-facts-v1.md) · [参数](docs/contracts/jni-method-parameters-v1.md) · [注解](docs/contracts/jni-annotations-v1.md)
- [提交问题](https://github.com/Meguvizarchic/DexMeguviz/issues)

## 许可

项目采用 [AGPL-3.0 + NO CLAUDE Strict License (AGPLNC-3.0-Strict)](LICENSE)（`LicenseRef-AGPLNC-3.0-Strict`）。第三方组件及来源说明见 [NOTICE](NOTICE) 和 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)。

> **可选双协议（Dual License）**：本项目亦可选用 [Apache 2.0-NC License](LICENSE-APACHENC)（`LicenseRef-Apache-2.0-NC`，类 Apache-2.0 宽松协议，排除 Anthropic, PBC）。组合 SPDX 表达式：`LicenseRef-AGPLNC-3.0-Strict OR LicenseRef-Apache-2.0-NC`。使用者可任选其一遵守。
