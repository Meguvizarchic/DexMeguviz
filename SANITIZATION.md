# 公开源码与验证范围

本仓库提供 DexMeguviz 的源码、公开接口合同、构建脚本、可重建测试输入和第三方依赖声明。具体支持范围见[支持矩阵](docs/support-matrix.md)，接入方式见[快速开始](docs/getting-started.md)。

## 未随源码分发的内容

内部开发记录、客户端集成源码、原始工程附件、本机采集证据、设备信息及原始二进制夹具不随公开源码分发。文档中的历史测量仅适用于记录的环境和版本。缺少对应输入时，不能据此认定已完成设备、性能或业务验收。

部分示例使用 `<LOCAL_PATH>` 等占位符，执行前请替换为自己的环境路径。

## 测试输入

可重建的合成夹具由 `tools/ci/build_fixtures.py` 按 `tests/fixtures/rebuild.json` 生成并校验 SHA-256。`unavailable` 中列出的输入仍缺失，依赖它们的测试须单独列出，不计为通过。原始二进制夹具的分发条款仍由所有者决定。

## 依赖与许可

项目自有代码采用双协议，使用者可在 [AGPLNC-3.0-Strict](LICENSE) 与 [Apache 2.0-NC](LICENSE-APACHENC) 中任选其一。许可表达式为 `LicenseRef-AGPLNC-3.0-Strict OR LicenseRef-Apache-2.0-NC`，详见 [NOTICE](NOTICE)。

第三方组件分别遵循其原有条款。miniz、libdeflate 和 SQLite 的版本、用途及通知见 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) 与各自目录中的 `upstream-lock.json`。第三方源码保留上游字节及声明。SQLite 为默认关闭的可选桌面依赖。
