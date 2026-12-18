# Claude-SSH

Claude-SSH 是一个用 Rust 编写的 SSH 网关，通过 MCP（Model Context Protocol）把受控的 SSH 主机能力提供给 MCP 客户端。它提供 `--stdio` 本地标准输入输出模式和默认的回环 HTTP（Streamable HTTP）模式，默认只监听 `127.0.0.1:8810` 的 `/mcp`。

> 本项目是高权限的远程执行工具。默认配置面向本机或受保护的反向代理后端，不应直接把监听端口暴露到公网。

## 功能

- **主机与系统采样**：`hosts` 列出目标主机，并可读取在线状态、系统信息、CPU 型号、内存、磁盘等采样数据。
- **命令执行**：`run` 支持直接 `argv` 命令和 `language + source` 只读沙箱脚本。`argv` 默认需要红窗授权；沙箱脚本通过 systemd 隔离运行。
- **文件操作**：`read` 读取远端文件，`edit` 按 SHA-256 精确替换；敏感路径和受保护目录需要红窗。
- **文件传输**：`transfer` 通过一次性票据上传或下载文件；接收端由原生 `claude-file-helper` Worker 完成校验、断点续传和发布。
- **红窗与 TOTP**：`totp` 用于首次配对和按主机会话开启红窗；红窗内的命令有时间和范围限制。
- **只读沙箱**：`sandbox/init.sh` 使用 `mmdebstrap` 构建独立 Debian/Ubuntu 运行根目录，脚本在隔离根内执行，不接触宿主文件系统。

## 环境要求

- Linux x86_64（推荐；sandbox 需要 systemd 255 或更新版本）
- Rust 1.88 或更新版本
- OpenSSH 客户端
- 可选：`mmdebstrap`（只有构建沙箱运行时需要）

## 构建

```bash
cargo build --release --locked
cargo build --release --locked --manifest-path file-helper/Cargo.toml
```

产物：

- `target/release/claude-ssh`：网关主程序
- `file-helper/target/release/claude-file-helper`：原生文件助手 / Worker

## 快速开始

```bash
cp config.example.toml config.toml
# 编辑 config.toml，配置 [[hosts]] 与 [hosts.ssh]
export CLAUDE_SSH_CONFIG=/absolute/path/to/config.toml
./target/release/claude-ssh          # 启动回环 HTTP: 127.0.0.1:8810/mcp
./target/release/claude-ssh --stdio  # 启动本地 stdio MCP 服务
```

`sandbox` 首次初始化（以全新的路径为目标，不覆盖已有目录）：

```bash
sudo bash sandbox/init.sh /opt/claude-ssh-runtime-v1 /usr/local/libexec/claude-file-helper
```

依赖包清单位于 `sandbox/packages.txt`。沙箱运行时没有网络，新增工具应在初始化时写入清单并重新构建，而不是在沙箱内执行包管理器。初始化完成后，在对应主机配置 `[hosts.green_scripts]` 的 `root` 和可选的 `system_info` 字段；完整配置项见 `config.example.toml`。

## 安全说明

- 保持 `listen` 在回环地址；若经过反向代理，请先在代理层做好认证，并正确配置 `[auth]` 的 `public_origin`。
- 不要把 `config.toml`、`totp.base32`、SSH 私钥或 `known_hosts` 提交到仓库。
- 仅在信任的网络上使用 SSH；主机密钥发生变化时应先通过独立可信通道核对，不要关闭严格校验。
- `argv` 执行和敏感读取默认需要红窗；不要把 `editable_files`、`public_read_roots`、`diagnostic_services` 扩大到你不需要的范围。
- 沙箱脚本运行在独立根目录中，不应把宿主敏感目录挂载进去。

## 许可证

仓库目前尚未选择许可证。未附明确的 `LICENSE` 文件时，默认保留所有权利，不自动构成开源授权。公开发布前请由项目所有者确定许可证并补充 `LICENSE` 文件。
