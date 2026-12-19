# Claude-SSH · Rust 版

Claude-SSH 是一个**面向个人使用的服务器运维网关**。和旧版一样，它让你通过 AI Agent 管理自己的 Linux 服务器，不以多租户团队管理为目标。客户端通过 MCP 调用 `hosts`、`run`、`totp` 和 `transfer`。网关负责 SSH 连接、执行隔离、临时授权和文件操作。支持本机 stdio 和回环地址上的 Streamable HTTP。

这是从零重写的 Rust 项目，不是[旧版 TypeScript 项目](https://github.com/waslesy/Claude-SSH)的原地升级。不要沿用旧版的命令分级、黄色授权或配置文件。

**[下载 Linux 预编译包](https://github.com/waslesy/Claude_SSH_RS/releases/latest)** · AMD64 / ARM64，无需 Cargo。

**第一次部署？** 先按 [1](#1-部署前先分清三端) 到 [4](#4-连接-mcp-客户端) 接通一台主机，用 `hosts` 验证。再按需启用 [TOTP](#5-totp-配对与红窗)、[沙箱](#6-在目标机安装只读沙箱) 和 [文件传输](#8-文件传输)。遇到问题见 [排错表](#9-排错表)。

## 目录

- [设计与权限](#设计与权限)
- [1. 部署前先分清三端](#1-部署前先分清三端) · [Ubuntu 24.04 的 polkit 示例](#ubuntu-2404-的-polkit-示例)
- [2. 构建与安装](#2-构建与安装)
- [3. 单主机配置](#3-写一份能接入真实主机的配置)
- [4. 连接 MCP 客户端](#4-连接-mcp-客户端) · [HTTP](#http手机桌面客户端或跨设备使用) · [反向代理](#外部代理需要转发什么) · [stdio](#stdio客户端与网关在同一环境)
- [5. TOTP 配对与红窗](#5-totp-配对与红窗) · [首次绑定](#首次绑定二选一) · [日常开窗](#日常开窗)
- [6. 在目标机安装只读沙箱](#6-在目标机安装只读沙箱) · [沙箱验收](#验收先不开红窗)
- [7. 日常运维示例](#7-日常运维示例)
- [8. 文件传输](#8-文件传输) · [下载断点续传与 Cookie](#下载断点续传与-cookie)
- [9. 排错表](#9-排错表)
- [开发与验证](#开发与验证) · [许可证](#许可证)

## 设计与权限

Shell 的管道、转义、解释器和项目脚本可以组合出大量等价操作。逐条猜测命令风险既容易误判，也会打断正常开发。因此，本版不按命令内容划分红黄绿等级，也不需要额外的推理模型。**先决定在哪里执行、谁有权限，再执行任务。**

| 需求 | 入口 | 是否需要红窗 |
|---|---|---|
| 列出主机、读取系统采样 | `hosts` | 否 |
| 查看指定服务状态 | `run` → `diagnose` | 否；仅配置过的服务 |
| 读取文件或系统元数据 | `run` → `read` | 敏感路径需要，普通读取不等同于仅开放指定目录 |
| 精确替换文件内容 | `run` → `edit` | 默认需要；`editable_files` 中的非受保护文件可免窗 |
| 自由运行 Python、JS、Shell 脚本 | `run` → `language` + `source` | 否；只在独立沙箱中执行，不回退宿主 |
| 在宿主机执行任意命令 | `run` → `argv` | **必须**；开窗后不再按命令内容审批 |
| 上传、下载文件 | `transfer` | 不继承红窗，每张票据独立验证 TOTP |

**红窗是指定逻辑会话在指定主机上的临时最高命令授权。** SSH 账户有权使用的 `sudo`、修改网关配置、重启服务等操作，都属于授权范围。开窗不会自动赋予系统账户额外权限，也不会取消任务超时和资源限制。网关不判断已授权的操作是否符合运维目标；修改承载当前连接的服务可能中断连接。

模型、记忆、Skill 和任务规划由客户端管理。TLS、证书续期和公网入口由外部代理负责。网关本身不需要数据库、模型服务或配套 Skill。

## 1. 部署前先分清三端

```text
电脑 / 手机 MCP 客户端
  ├─ stdio：本机启动 claude-ssh --stdio
  └─ HTTPS：外部代理 → 127.0.0.1:8810/mcp
                         ↓
              Linux 网关：claude-ssh、config.toml、SSH 私钥
                         ↓ OpenSSH
              Linux 目标机：claude-file-helper、可选沙箱根
```

三端可以在同一台机器上。下文的“本机”指运行网关的机器，不一定是手机或桌面客户端。

| 位置 | 要求 |
|---|---|
| 构建机（仅源码构建） | Linux、Rust 1.88+、Cargo；推荐 Linux x86_64。二进制须与各自运行环境的架构、libc 兼容 |
| 网关 | Linux、OpenSSH 客户端；能以密钥非交互登录目标机；妥善保管配置、私钥和 TOTP 种子 |
| 每台 SSH 目标机 | OpenSSH 服务、原生 helper、`/proc`、`sha256sum`、支持 `openat2` 的内核 |
| 执行 `argv` 或沙箱脚本 | 目标机运行 systemd 系统管理器，目标基线为 255+，cgroup v2 有 CPU、内存和 swap 控制器。SSH 账户必须能非交互调用系统级 `/usr/bin/systemd-run` |
| 构建沙箱 | Debian/Ubuntu、`mmdebstrap`、构建时可访问软件源；运行脚本时不需要联网 |

注意：网关直接调用 `systemd-run`，**不会自动加 `sudo`**。账户能执行 `sudo systemd-run` 不代表能直接启动系统级瞬态服务。仅装了 systemd 软件包、PID 1 不是 systemd 的容器或 WSL 不能据此判定可运行沙箱。

### Ubuntu 24.04 的 polkit 示例

在**目标机**以实际 SSH 账户直接运行下面的命令，不加 `sudo`。若正常退出，无需添加规则；若提示需要交互认证，再核对系统策略。

```bash
/usr/bin/systemd-run --no-ask-password --quiet --wait --pipe --collect /usr/bin/true
```

> **仅适用于已被信任为管理员的专用账户。** `org.freedesktop.systemd1.manage-units` 允许管理系统服务、启动任意系统级瞬态服务，实际可获得 root 权限。这是授予 SSH 账户的常驻权限，不受网关红窗控制，也不只限于 Claude-SSH。不要为只读或普通账户添加此规则。

如果确认要给予该权限，可由目标机管理员创建 `/etc/polkit-1/rules.d/49-claude-ssh.rules`，将 `ops` 换成实际的 SSH 用户名（不是网关的 `principal`）：

```javascript
polkit.addRule(function(action, subject) {
    if (action.id === "org.freedesktop.systemd1.manage-units" &&
        subject.user === "ops") {
        return polkit.Result.YES;
    }
});
```

文件由 root 管理，普通用户不可写。规则加载后用同一账户重试上面的命令，再做[沙箱验收](#验收先不开红窗)。若不再需要这项授权，移除该规则并复核账户权限。只使用 `hosts` 或文件操作时，无须为此授权。

## 2. 构建与安装

### 方式 A：下载发行包（推荐，无需 Rust 或 Cargo）

在网关和目标机分别运行 `uname -m`：`x86_64` 选 `amd64`，`aarch64` 选 `arm64`。如果架构不同，分别下载对应包。到 [最新 Release](https://github.com/waslesy/Claude_SSH_RS/releases/latest) 的 **Assets** 下载对应的 `.tar.gz` 和 `SHA256SUMS`，不要选 GitHub 自动生成的 Source code。

在只放本次下载文件的目录执行（以 AMD64 为例，版本号按下载文件调整）：

```bash
pkg=claude-ssh-v0.1.0-linux-amd64
grep -F "  $pkg.tar.gz" SHA256SUMS | sha256sum -c - && tar -xzf "$pkg.tar.gz" && cd "$pkg"
```

确认校验显示 `OK` 且已进入解压目录。两个程序均为 Linux musl 静态构建，仍需第 1 节列出的运行环境。跳到下方「安装与校验」，无需执行 Cargo 命令。

### 方式 B：从源码构建（开发者）

在仓库根目录执行，两份 Cargo 清单分别构建：

```bash
cargo build --release --locked
cargo build --release --locked --manifest-path file-helper/Cargo.toml
```

默认产物如下；若设置了 `CARGO_TARGET_DIR`，以该目录下的 `release/` 为准。

| 产物 | 安装位置 |
|---|---|
| `target/release/claude-ssh` | 网关，例如 `/usr/local/bin/claude-ssh` |
| `file-helper/target/release/claude-file-helper` | **每台目标机**，例如 `/usr/local/libexec/claude-file-helper` |

### 安装与校验

在网关上执行（当前目录已有 `claude-ssh`）：

```bash
sudo install -D -m 0755 ./claude-ssh /usr/local/bin/claude-ssh
```

将产物复制到对应机器后，在目标机上执行（假设当前目录已有 `claude-file-helper`）：

```bash
sudo install -D -m 0755 ./claude-file-helper /usr/local/libexec/claude-file-helper
sha256sum /usr/local/libexec/claude-file-helper
```

保存第一列 64 位十六进制摘要，填入对应主机的 `file_helper.sha256`。配置摘要应与可信构建产物一致。每个 `[hosts.ssh]` 都需要 `worker = true` 的原生 helper，没有 Python 回退。

在网关上先独立核对目标主机指纹，准备专用私钥和已验证的 `known_hosts`。用与网关相同的系统账户测试；示例地址须替换：

```bash
ssh -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/etc/claude-ssh/known_hosts \
  -i /etc/claude-ssh/id_ed25519 -p 22 ops@192.0.2.10 id
```

如果这里失败，先解决 SSH 登录问题，不要关闭主机密钥校验。

## 3. 写一份能接入真实主机的配置

[config.example.toml](config.example.toml) 是带注释的字段参考，默认只有测试别名。第一次部署可从下面的单主机配置开始。**替换所有尖括号占位符**，将文件保存到网关，例如 `/etc/claude-ssh/config.toml`。限制为网关账户可读，建议 `0600`。

```toml
listen = "127.0.0.1:8810"
stateful_sessions = false

[auth]
principal = "<独立生成的随机认证凭证>"
public_origin = "http://127.0.0.1:8810"
totp_secret_file = "/var/lib/claude-ssh/totp.base32"

[[hosts]]
alias = "demo"
run_enabled = true
# diagnostic_services = ["myapp.service"]
# editable_files = ["/srv/work/notes.txt"]
# public_read_roots = ["/srv/public-source"]

[hosts.ssh]
address = "192.0.2.10"
port = 22
user = "ops"
identity_file = "/etc/claude-ssh/id_ed25519"
known_hosts_file = "/etc/claude-ssh/known_hosts"
file_helper = { worker = true, path = "/usr/local/libexec/claude-file-helper", sha256 = "<目标机助手的SHA256>" }

# 完成第 6 节后再启用，必须属于同一个 [[hosts]]。
# [hosts.green_scripts]
# root = "/opt/claude-ssh-runtime-v1"
# system_info = true
```

- `principal` 是 HTTP 认证凭证，不是显示昵称。最多 64 个 ASCII 字母、数字或连字符。可在自己的终端用 `openssl rand -hex 32` 生成，不要把实际值提交到仓库、截图或发给模型。
- `public_origin` 是浏览器实际访问的源，只有协议、主机和可选端口。**不要加 `/mcp`、路径或尾斜杠**。仅回环测试可用 HTTP；外部访问使用例如 `https://ssh.example.org`。
- `totp_secret_file` 是网关上的绝对文件路径，不是验证码。先创建仅网关账户可访问且可写的父目录。首次网页配对前文件可以不存在。
- `address` 使用 IP 地址；SSH 私钥和 `known_hosts_file` 是网关上的绝对路径。`file_helper.path`、`green_scripts.root` 及文件操作路径属于目标机。
- `run_enabled` 默认关闭。同步执行脚本与 `argv` 都要配置 `[auth]` 和 `run_enabled = true`；免红窗脚本不要求已开窗。未配置 `[auth]` 时 `/mcp` 没有内置 Bearer 校验，不要通过外部代理公开它。
- 多主机重复 `[[hosts]]` 及其子表，别名必须唯一。主机字段写在子表之前，否则 TOML 会把它们归入上一个子表。

在网关上启动 HTTP 模式：

```bash
export CLAUDE_SSH_CONFIG=/etc/claude-ssh/config.toml
/usr/local/bin/claude-ssh
```

不设置环境变量时默认读取工作目录的 `config.toml`，文件不存在会出现内置测试别名。**显式指定路径**能让路径错误直接报错。后台服务也要单独设置这个环境变量。改配置后重启网关，原有会话窗口和内存任务记录不会保留。

## 4. 连接 MCP 客户端

### HTTP：手机、桌面客户端或跨设备使用

选择 **Streamable HTTP**，地址为 `http://127.0.0.1:8810/mcp`（仅网关本机）或 `https://ssh.example.org/mcp`（经过代理）。手机上的 `127.0.0.1` 指手机自己。

默认无状态模式下，在客户端的自定义请求头里填写：

```text
Authorization: Bearer <与 auth.principal 完全一致的值>
X-Claude-SSH-Client-Instance: <该客户端独立生成并持久保存的64位十六进制值>
```

1. 每个客户端分别运行一次 `openssl rand -hex 32` **生成实例 ID**。不要复用 `principal`，也不要把电脑的实例 ID 复制给手机。
2. 每次请求都发相同的实例 ID，不能每次随机。重装或更换 ID 后原窗口不会跟随。若同一客户端的多个聊天共用同一实例 ID，它们不是独立授权域。
3. 若客户端已有 Bearer 输入框，按其说明输入凭证，不要再重复发送 `Authorization`。不支持 Bearer 的旧客户端可用 `X-Claude-SSH-Principal` 传同一凭证，二选一即可。
4. 可选 `stateful_sessions = true`：需要支持 SSE 响应及回传服务端 `Mcp-Session-Id` 的客户端。当前实现优先取格式有效的 `Mcp-Session-Id`，其次才取实例头。不要手填固定的 MCP 会话 ID。没有可用逻辑身份时，配对、红窗和后台任务等操作会拒绝执行。

**先验收连接：** 调用 `hosts`，参数 `{}` 应返回配置的别名；再传 `{"host":"demo"}`，检查实时系统采样。能列出别名不等于 SSH 可登录，也不等于有权启动沙箱。

### 外部代理需要转发什么？

Claude-SSH 只监听回环地址。证书、公网入口、代理软件由部署者选择。裸 IP 并非必须使用自签证书；客户端需要信任证书链，且证书名称或 IP 必须匹配实际访问地址。

| 路径 | 代理要求 |
|---|---|
| `/mcp` | 保留认证、实例及 MCP 协议/会话头；支持流式响应，长任务的读取超时留足余量。若由代理代填身份头，先认证，再覆盖外部同名头 |
| `/file/` 下的所有路径 | 需要网页传输才转发。保留路径、尾斜杠、Cookie、Origin、Range 及 GET/POST/PUT；允许至少 4 MiB 的上传分块。浏览器不会自动继承 MCP 客户端的 Bearer |
| `/pair/` | 首次配对专用，**不要作为公开路由**。优先仅在网关本机或受保护的本地隧道中访问 |

`/file/` 和 `/pair/` 不是 `/mcp` 的子路径，也不经过它的 Bearer 中间件。不要记录带配对挑战、文件票据的完整 URL 或认证请求头。浏览器兑换和上传时的 `Origin` 应与 `public_origin` 完全一致。

### stdio：客户端与网关在同一环境

让客户端直接启动进程，不需要 HTTP 请求头。常见配置结构如下，字段名以客户端为准：

```json
{
  "mcpServers": {
    "claude-ssh": {
      "command": "/usr/local/bin/claude-ssh",
      "args": ["--stdio"],
      "env": {"CLAUDE_SSH_CONFIG": "/etc/claude-ssh/config.toml"}
    }
  }
}
```

stdio 进程不启动网页服务。未配对时 `setup` 会返回操作指引，不生成挑战或链接。请先通过同一配置的 HTTP 模式完成配对，停止 HTTP 进程后再启动 stdio，或预置种子。各进程不共享内存中的挑战、窗口及验证码消费记录。

## 5. TOTP 配对与红窗

以下代码块是 MCP 工具参数，不是 Shell 命令。示例中的验证码、挑战均为占位符。

### 首次绑定（二选一）

**方式 A：预置种子。** 将可信验证器对应的 TOTP 种子写入 `totp_secret_file`，使用无填充的大写 Base32，解码后 20–64 字节，普通文件、权限 `0600`，网关账户可读。验证器设置为 SHA1、6 位、30 秒。启动网关时加载。种子不是当前六位码。

**方式 B：在本地 HTTP 模式配对。** 首次启动使用回环 `public_origin`。配对页和二维码使用固定账户名 `Claude-SSH`，不包含 HTTP 凭证。二维码包含 TOTP 种子，不要分享。旧版已保存的验证器标签不会自动更改；若标签中曾含认证凭证，建议修改标签并轮换 `principal`，同步更新客户端，保留原种子即可。

1. 调用 `totp`：`{"action":"setup"}`。结果包含 `challenge` 和有效期 10 分钟的链接。
2. 用自己的浏览器打开链接，验证器扫码。如果网关在远端，浏览器所在机器可通过 SSH 本地端口转发访问相同的回环端口。**请求必须抵达生成挑战的同一个网关进程**。
3. 在同一 MCP 逻辑会话调用 `totp`：`{"action":"verify","challenge":"<上一步的挑战>","code":"<六位码>"}`。返回 `paired` 表示种子已写入并生效，不等于已经开窗。

**首次绑定完成后**，如果曾为配对临时开放反向代理的 `/pair/`，请移除这条转发规则，检查配置并重新加载代理。若还存在通配转发，确认外部请求不能再访问 `/pair/`。日常开窗通过 `/mcp` 完成，不依赖配对页面；保留所需的 `/mcp` 和 `/file/` 路由即可。

### 日常开窗

调用 `totp`，这里**不传 `challenge`**：

```json
{"action":"verify","host":"demo","summary":"检查宿主执行权限；只读取当前身份，无需回退","code":"<新的六位码>"}
```

返回 `active` 后，在同一会话对同一主机调用 `run`：

```json
{"host":"demo","action":"exec","argv":["/usr/bin/id"]}
```

- 开窗日志以 `session_fp` 记录逻辑会话标识的 SHA-256 前 16 位十六进制字符，仅用于关联日志，不参与授权。旧日志不自动清理。
- `summary` 是动作与回退摘要，不是命令匹配规则。窗口不绑定某一条命令。
- 空闲有效期 **300 秒**；成功派发红窗执行任务时续期，从开窗起最多 **1800 秒**。不要依靠查询状态或发送普通请求续期。
- 同一网关进程内，已消费的验证码不能跨主机、会话或传输重复使用。请等验证器刷新，确保网关与验证器时间同步。
- 窗口过期后不能启动新的红窗任务；不要将过期视为已启动任务的取消信号。

## 6. 在目标机安装只读沙箱

只用 `hosts`、文件操作或宿主 `argv` 时无需创建沙箱。需要免红窗脚本时，先将仓库的 `sandbox/` 目录连同 [packages.txt](sandbox/packages.txt) 复制到目标机，确认宿主已安装 helper。在包含 `sandbox/` 的目录运行：

```bash
sudo apt-get install -y mmdebstrap
sudo bash sandbox/init.sh /opt/claude-ssh-runtime-v1 /usr/local/libexec/claude-file-helper
```

第一个参数必须是**尚不存在**的新目录，第二个参数必须与 `[hosts.ssh].file_helper.path` 相同。脚本构建独立根，安装依赖和相同路径的 helper，执行基础检查。将输出的配置填入对应主机，重启网关：

```toml
[hosts.green_scripts]
root = "/opt/claude-ssh-runtime-v1"
system_info = true
# logs = ["/var/log/myapp/access.log"]
```

- 脚本以动态用户在独立根和私有网络中运行，基础文件系统只读。`/tmp` 和 `/var/tmp` 由 `DynamicUser=yes` 隐含的私有临时目录机制管理。systemd 255 使用宿主文件系统上的服务私有目录，**不是独立 tmpfs**。不强传 `PrivateTmp=disconnected`，也不重复挂载 `/tmp`。
- `system_info = true` 开放实时只读 `/proc` 系统视图，不是五个文件的快照。省略时使用 PID 子集。`logs` 只挂载明确列出的普通文件到 `/logs/<文件名>`，缺失跳过，不能有同名目标。
- 可选 `project` 用于提前准备好 `/source`、工具链和离线依赖的专用根。`$CLAUDE_WORK` 是隔离的可写持久目录，不是宿主源码目录。详见配置示例。
- 想增加程序或更新 helper，修改依赖清单或准备新二进制，使用**新版本目录**重建。切换前同时核对宿主与隔离根内的 helper 摘要。沙箱运行时不联网装包。

### 验收：先不开红窗

分别调用 `run`，核对 `exit_code`、`stdout` 和 `stderr`，不能只看 `sandbox=true`：

```json
{"host":"demo","action":"exec","language":"shell","source":"set -eu; id; nproc; df -h /; free -m; head -n 3 /proc/cpuinfo; test -w /tmp; test ! -w /"}
```

```json
{"host":"demo","language":"python","source":"import os,sys; print(sys.version); print(os.getuid())"}
```

```json
{"host":"demo","language":"js","source":"console.log(process.version, process.getuid())"}
```

启用 `system_info` 后，检查 CPU 和内存确有输出、UID 非零、临时目录可写而根目录不可写。再试 `argv` 示例，未开窗应拒绝。若脚本无法启动，检查目标机的系统日志、瞬态单元 `claude-ssh-task.service` 和 cgroup 控制器，而不是只检查运行根是否存在。

## 7. 日常运维示例

以下均为 `run` 的参数。默认 `action` 是 `exec`；`argv` 是字面参数数组，不自动解释管道。`language` 支持 `shell`（`/bin/sh`）、`python`、`js`，与 `source` 配对，不能和 `argv` 混用。源码最多 64 KiB，`cwd` 为执行环境内绝对路径。超时默认 30 秒，范围 3–300 秒。执行单元限制为 100% CPU 配额、256 MiB 内存、禁用 swap；不是整个网关的内存需求。

| 操作 | 参数示例 |
|---|---|
| 查看服务 | `{"host":"demo","action":"diagnose","service":"myapp.service"}` |
| 读取 CPU 信息 | `{"host":"demo","action":"read","path":"/proc/cpuinfo"}` |
| 读取普通文本 | `{"host":"demo","action":"read","path":"/srv/work/notes.txt","offset":0,"limit":12288}` |
| 精确编辑 | `{"host":"demo","action":"edit","path":"/srv/work/notes.txt","sha256":"<读取返回值>","old":"原文","new":"新文"}` |
| 后台启动 | `{"host":"demo","action":"start","job_id":"check-01","language":"shell","source":"df -h /","timeout_ms":60000}` |
| 查询或取消 | `{"host":"demo","action":"status","job_id":"check-01"}`，取消用 `cancel` |
| 续读输出 | `{"host":"demo","action":"read","output_id":"<返回的ID>","stream":"stdout","offset":0}` |

- `diagnostic_services` 必须写完整 `.service` 名称。查看范围包括服务状态、本次开机历史失败、重启计数及日志可见性等。
- `public_read_roots` 为指定目录启用严格读取路径，**不是全局读取白名单**。不要假设列表外的普通文件都要求红窗。敏感路径单独检查；`/proc/cpuinfo`、`version`、`meminfo`、`stat`、`loadavg` 五项可按完整 `/proc/...` 路径直接读取。
- 文本分页按字节计，按返回的 `next_offset` 续读。编辑前从偏移 0 读取最新 SHA-256；文件须为 UTF-8 普通文件且不超过 1 MiB，`old` 唯一命中，`old` 与 `new` 合计不超过 8192 字节。摘要过期时重新读取，不要盲目重试。
- 后台任务 ID 使用 1–64 位字母、数字、点、下划线或连字符，在同一主机和会话内查询。终态保留 10 分钟，网关重启后丢失。连接中断、结果不明时先查状态或目标机实际结果，不要自动重复执行有副作用的命令。

### 用服务器空余资源构建

`run` 的 `exec` 和 `start` 共享同一套资源限制。直接运行的编译器和子进程合计受 256 MiB 上限约束，转后台或开红窗都不会提高上限。重型编译可通过 `run` 调度目标机上的独立构建服务，让编译器使用该服务自己的资源配额。

1. 调用 `hosts`，传入 `{"host":"demo"}` 查看负载和可用内存。给系统和常驻服务预留余量，据此选择构建服务的内存上限、CPU 配额和编译并行度。资源不足时推迟构建。
2. 假设目标机已配置 `myapp-build.service`，由普通构建用户在项目目录执行一次 `cargo build --release -j 1`，并已设置合适的资源上限。确认 SSH 账户有权启动该服务，开启红窗后依次调用 `run`，每行一次。

```jsonl
{"host":"demo","argv":["systemctl","start","--no-block","myapp-build.service"]}
{"host":"demo","argv":["systemctl","show","myapp-build.service","-p","ActiveState,SubState,Result,ExecMainStatus"]}
{"host":"demo","argv":["journalctl","-u","myapp-build.service","-b","-n","50","--no-pager"]}
```

`--no-block` 返回成功只说明启动请求已提交。通过服务状态和本次日志确认构建结束，再核对产物。独立服务由目标机的 systemd 管理，`run` 的 `status` 和 `cancel` 只管理网关的后台任务。

## 8. 文件传输

HTTP 下调用 `transfer`，`path` 为目标机绝对路径：

```json
{"host":"demo","direction":"download","path":"/srv/export/report.zip"}
```

上传改为 `"direction":"upload"`，`path` 指向目标文件。返回链接与临时密码，10 分钟内在自己的浏览器打开并核对主机、方向、路径，输入临时密码和新的 TOTP。上传中断后在同一浏览器重新选择原文件续传。文件内容不经模型上下文。无需旧版的 `upload_files` 或 `download_files`。

stdio 仅支持下载，增加 `local_path` 和 `code`，目标文件必须尚不存在。`local_path` 在 **MCP 进程所在机器**，不一定在用户手持设备上。

### 下载断点续传与 Cookie

**建议在准备下载文件的浏览器里兑换票据，下载中断后，在同一浏览器的下载列表里点「继续」。** 不要先在聊天应用的内置浏览器里验证，再把下载地址复制到另一个浏览器或下载器。即使在同一台设备上，它们也可能不共享 Cookie。

HTTP 票据兑换成功后，网关通过 `Set-Cookie` 签发该票据专用的临时 Cookie（`claude_transfer`）。**只保存下载链接或已下载的文件，不足以恢复传输。** 兑换后的重定向、首次下载和每次续传都要带回这枚 Cookie。传输授权空闲 1 小时过期，兑换后最长 24 小时；网关重启也会丢失票据。这里的 10 分钟仅指首次兑换期限。

如果由 Agent 的 HTTP 工具或脚本下载：

1. **先确认工具能保存并回传 Cookie。** 有些工具每次调用都新建 HTTP 会话，默认不保存 Cookie。请从兑换开始复用同一个会话或受保护的 Cookie jar，确保接收 `303` 响应的 `Set-Cookie`，并在跟随跳转时带回。工具不支持时，交给用户在浏览器中完成兑换和下载。不要把 Cookie 值写入聊天、模型记忆或日志。
2. 保留未完成的文件及首次响应的 `ETag`。续传时向同一票据的 `/file/{key}/data` 发送 `Range: bytes=N-`（`N` 为已保存的字节数）和 `If-Range: <原始 ETag>`。仅在响应为 `206 Partial Content` 且 `Content-Range` 起点等于 `N` 时追加；若返回 `200 OK`，按完整文件重新保存，不能拼接到旧文件末尾。
3. 若下载接口返回 `404` / `expired`，先检查是否仍在原会话、请求是否带回 Cookie。Cookie 丢失或票据已过期时，原链接无法再次兑换；重新调用 `transfer` 申请票据并验证。若要沿用旧文件片段，仍须核对文件版本和响应范围。

以上仅适用于 HTTP 网页传输，不适用于 stdio 的 `local_path` 下载。MCP 的 Bearer、客户端实例 ID 和红窗都不能替代传输 Cookie。

## 9. 排错表

| 现象 | 首先检查 |
|---|---|
| 只看到 `bench-*` | 是否仍在使用示例，或工作目录中没有 `config.toml`；检查服务进程的 `CLAUDE_SSH_CONFIG` |
| HTTP 401 | Bearer 与 `principal` 是否一致，代理是否保留请求头，客户端是否重复添加 Bearer |
| `client_identity_required` | 无状态客户端每次请求都要带同一个 64 位十六进制实例 ID；有状态客户端核对 `Mcp-Session-Id` |
| `totp_not_configured` | 检查 `[auth]` 是否加载；要开窗还须完成配对。种子路径属于网关，不属于目标机 |
| `totp_rejected` / `totp_rate_limited` | 检查时钟、验证码是否已用过；等待新周期或限流解除 |
| `red_window_required` | 检查当前会话、目标主机、窗口是否已过期；配对成功不等于已开窗 |
| `run_disabled` | 检查 `[[hosts]]` 的 `run_enabled` 及 `[hosts.ssh]` 归属 |
| `read_only_runtime_unavailable` | 检查 `[hosts.green_scripts]`、运行根及根内 helper |
| `Failed to parse PrivateTmp: disconnected` | 旧网关仍在生成不兼容的参数。更新并重启**网关**，仅重建目标机沙箱不能改变启动参数 |
| `systemd-run` 被拒绝 / Worker 无法启动 | 目标机检查 PID 1、系统级瞬态单元权限、cgroup v2 限额、helper 路径和摘要；不要只验证 `sudo` 能否运行 |
| 配对页面打不开 | stdio 不提供网页；核对回环访问、挑战有效期、进程与 `public_origin` |
| 兑换后下载或续传返回 `404` / `expired` | 检查重定向和续传请求是否沿用原 Cookie；见[下载断点续传与 Cookie](#下载断点续传与-cookie) |
| 下载页面 404、上传 403 或 413 | 检查 `/file/` 全部子路径、浏览器 Origin、代理分块大小限制、Cookie 与请求方法 |

## 开发与验证

```bash
cargo test --locked
cargo test --locked --manifest-path file-helper/Cargo.toml
cargo clippy --locked --all-targets
cargo clippy --locked --manifest-path file-helper/Cargo.toml --all-targets
```

单元测试不能代替真机验收。发布前在目标系统跑第 6 节的三种脚本，确认实际输出、权限和挂载；再验证红窗开关、不同客户端隔离和实际文件传输。不要提交私钥、种子、真实配置、票据或客户端凭证。

## 许可证

[MIT](LICENSE)
