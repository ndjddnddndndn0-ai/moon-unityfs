# 项目申报文案（飞书报名表单粘贴版）

> 使用说明：报名表单中的项目名称、项目简介、技术方案等字段可直接粘贴对应段落。GitHub 仓库链接在建仓后补上；个人信息只在表单内填写。

## 项目名称

moon-unityfs：UnityFS 容器体检与修复工具包

## 项目简介

Unity 游戏的资源包（AssetBundle）以 UnityFS 容器格式分发。实际解包与资源分析中，大量 bundle 因文件头被加了伪头（fake header）、声明大小与实际不符、数据被截断等原因打不开，而通用工具只给出笼统的「加密或损坏」提示，无法定位问题。本项目用纯 MoonBit 实现 UnityFS 容器的解析、结构体检与机械修复：定位签名与伪头、核对包头与块表和目录的一致性、输出分级诊断报告，并对可机械修复的损坏（伪头前缀、过期大小字段）提供修复命令。工具面向游戏资源分析、MOD 制作与 Unity 开发调试场景，填补 MoonBit 生态中游戏资源容器解析库的空白。

## 技术方案

- 语言与形态：MoonBit 为主要实现语言，交付可复用库 + 命令行工具（inspect / probe / scan / doctor / verify / repair / extract），后续发布到 mooncakes 并提供 Wasm 网页演示。
- 解析层：大端二进制游标读取器（越界即报错不崩溃）、UnityFS 包头解析（格式版本、引擎版本、大小、块表尺寸与标志位）、块表与目录解析；处理格式 v7+ 的 16 字节对齐与块表置尾（标志 0x80）等真实差异。
- 解压：纯 MoonBit 实现 LZ4 与 LZMA1 两套解码器，覆盖 UnityFS 全部常用压缩方式：未压缩、LZ4/LZ4HC（类型 2/3）与 LZMA（类型 1）。LZMA 块表与 LZMA 数据块均纳入最终交付目标——块表解压后完成目录体检，数据块逐块解压体检（doctor）与提取（extract），per-block flags 覆盖/继承规则与 LZ4 路径一致。UnityFS 标准之外的压缩扩展（如自定义容器中的 zstd/LZHAM）已可识别并带证据报告，解码支持列入后续交付计划（见 ROADMAP）。
- 诊断层：签名定位与伪头检测、声明大小与实际大小核对、块表边界、块与节点范围、重复/不安全路径、加密标志提示，输出文本与 JSON 两种报告及六档结论（ok / ok-with-warnings / repairable-fake-header / damaged / legacy-format / not-unityfs）。
- 修复层：剥离伪头前缀、修补声明大小，修复后自动复检并报告剩余问题；不猜测加密内容。
- 质量：全部测试夹具为代码生成的合成 bundle（健康、LZ4、LZMA 块表、LZMA 数据块、LZMA/LZ4/未压缩混合 flags、伪头、截断、节点越界、块表置尾、v7 对齐、v9 显式偏移等 51 个用例），不依赖任何游戏资产。示例包可用 tools/make_fixtures.py 与 tools/make_lzma_fixtures.py 一键重新生成。

## 验收计划

- 可运行：`moon build --target native cmd/main` 构建 CLI，对合成示例包逐一运行 inspect / verify / repair 并核对退出码与修复结果逐字节一致性。
- 可测试：`moon test` 全绿（51 个用例覆盖解析、诊断、修复、LZ4/LZMA 向量、LZMA 全链路与 JSON 报告）。
- 可复现：`tools/make_fixtures.py` 一键重建全部示例包；README 给出完整命令与预期输出。
- 文档：README（用法、结论档位、检查清单、非目标）、ROADMAP、CHANGELOG 齐备；开源许可证 Apache-2.0。

## 本期新增工作说明

本项目为本期新建项目：仓库、解析器、诊断引擎、修复逻辑、CLI、测试与文档均在本期完成，公开仓库已上线，后续开发将以连续提交形式在公开仓推进。格式知识来自公开的 UnityFS 格式文档与个人解包实践经验，代码为独立实现，未移植或复制其他项目源码；引用的格式事实在 README 与代码注释中注明。

## AI 使用说明

开发过程使用 AI 编程工具辅助生成代码、测试与文档；项目目标、范围取舍（例如加密只检测不猜测、非标准压缩扩展先识别报告再排期解码）、验收标准与最终质量由参赛者负责，参赛者可解释全部技术选择。
