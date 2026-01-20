# bin2source

**bin2source** 是一个基于 IDA Pro 9.0+ Headless 模式的自动化逆向工程工具。它能够将二进制程序反编译并重构为标准的 C 语言项目结构，包含类型定义、反编译代码、汇编代码、调用图以及关键的元数据映射。

该工具旨在为 AI 辅助编程（如 Agentic Coding）提供结构化、可读性强的上下文信息，便于 LLM 理解和分析二进制程序的逻辑。

## 核心特性

*   **自动反编译**: 将所有函数导出为带有详细注释的 C 伪代码。
*   **类型重建**: 提取所有结构体、枚举和本地类型定义到 `types.h`。
*   **静态分析增强**:
    *   **调用图**: 生成 Markdown 格式的函数调用层级图。
    *   **汇编对照**: 导出每一段伪代码对应的汇编指令。
    *   **数据流分析**: 自动识别并标注全局数据引用的读写操作。
*   **漏洞挖掘辅助 (PWN 模式)**:
    *   导出 PLT/GOT 链接映射。
    *   识别虚函数表 (vtable) 和 switch 跳转表。
    *   提取栈帧布局和缓冲区大小信息。

## 依赖要求

*   **IDA Pro**: 9.0 或更高版本 (支持 Headless 模式)
*   **Python**: 3.9+
*   **Git Bash** (Windows) 或 **Terminal** (Linux/macOS)

## 安装

推荐使用自带的安装脚本进行配置：

```bash
./install.sh
```

如果无法自动找到 IDA 安装路径，可以手动指定：

```bash
./install.sh --ida-path /path/to/ida
```

该脚本会自动检测 IDA 环境，安装必要的 Python 依赖包 (`ida-domain`)，并完成工具的注册。

## 使用方法

基本用法：

```bash
python -m bin2source -i <binary_path> -o <output_directory>
```

### 参数说明

*   `-i`, `--input`: 目标二进制文件路径 (必需)。
*   `-o`, `--output`: 输出目录路径 (必需)。
*   `-m`, `--mode`: 导出模式，支持以下选项 (默认: `all`):
    *   `rev`: **逆向模式**。导出代码、类型、调用图和基础数据。
    *   `pwn`: **PWN 模式**。额外导出 GOT 表、栈帧信息、虚表等利用相关信息。
    *   `all`: **全量模式**。包含以上所有内容。

### 示例

```bash
# 全量导出 sudo 二进制文件
python -m bin2source -i /usr/bin/sudo -o ./sudo_project

# 仅导出用于漏洞利用的信息
python -m bin2source -i ./vulnerable_binary -o ./exploit_ctx -m pwn
```

## 输出结构示例

生成的项目目录结构如下：

```text
output/
├── include/
│   └── types.h              # 自动生成的类型定义头文件
├── src/
│   ├── segment__text/       # 代码段 (.text)
│   │   ├── main.c           # 反编译的 C 源代码
│   │   └── sub_1234.c
│   └── segment__rodata/     # 只读数据段
├── disasm/
│   ├── segment__text/       # 对应的汇编代码
│   │   ├── main.asm
│   │   └── sub_1234.asm
├── BASIC_INFO.md            # 二进制基本信息 (哈希, 架构, 安全缓解措施)
├── call_graph.md            # 函数调用图 (Depth-3)
├── plt2got.map              # PLT -> GOT 映射表
├── stack_frames.map         # 栈变量布局
├── vtables.map              # C++ 虚函数表
└── switch_tables.map        # Switch 跳转表
```

## License

MIT License
