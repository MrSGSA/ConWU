# M1 隔离回归

以下命令在独立源码根目录执行。先在宿主机执行 `python -B rust/live_session.py`，并确认无日用 Moonlight 与 Sunshine 媒体会话。无法核对或发现活跃会话时暂缓。使用本次发布的临时目录、Cargo 缓存和目标目录，单任务低优先级串行执行。不要把生产数据目录或已安装的服务名传入测试。

## 工作区

Windows x64 与 Linux x86-64 各执行以下检查。原有承载、协调器、主 CLI、平台层和 M0 回归示例都在工作区中。另用生产 feature 复查打包配置。

```text
cargo check --manifest-path rust/Cargo.toml --workspace --all-targets --locked -j1
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -j1 -- -D warnings
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --release --locked -j1 -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --locked -j1 -- --test-threads=1
cargo test --manifest-path rust/Cargo.toml --workspace --release --locked -j1 -- --test-threads=1
```

随客户端交付的 Mimic、Phantun 和 fake-tcp 属于独立工作区。将上面五条命令中的清单路径替换为 `transport/phantun/Cargo.toml`，在两端各执行一次，检查旧版回归和严格 Clippy。生产 feature 只对主工作区启用。

WSL 的 DrvFS 挂载可能把文件权限显示为 `0777`。远程管理测试需要原生 Linux 的 `0600` 权限。此时在专用构建发行版中用私有挂载运行两次全量测试。先按下方构建说明设置 `M1`、工具链、`CARGO_HOME`、`CARGO_TARGET_DIR`。以下命令需要挂载权限，退出时自动释放临时文件系统。每次测试前均应确认宿主空闲。

```sh
export TMPDIR="$M1/linux-tmp/posix"
mkdir -p "$TMPDIR"
unshare --mount --propagation private -- /bin/bash -seu <<'TEST'
mount -t tmpfs -o size=768m,mode=0700,nodev,nosuid tmpfs "$TMPDIR"
cargo test --manifest-path rust/Cargo.toml --workspace --locked --offline -j1 -- --test-threads=1
TEST
```

第二次在 `cargo test` 后加 `--release`。不要修改凭据权限检查，也无需改动 WSL 全局配置。

## Windows

在 PowerShell 中把 `$M1` 设为本次构建的独立产物目录。用 `--features production,local-install,desktop-cli` 构建的控制台版放在 `win-target/console/conwu.exe`，不带 `desktop-cli` 的同版托盘程序保留在 `win-target/release`。验证过滤器时可将本进程环境变量 `CT1_WINDIVERT_DLL` 指向官方 2.2.2-A x64 DLL 的绝对路径。该项校验摘要并调用离线过滤器编译接口，不打开设备。

```powershell
cargo test --manifest-path rust/Cargo.toml -p conwutun-platform --locked -j1 inbound_filters -- --nocapture
python -B rust/lab/conwutun/windows_smoke.py --exe "$M1/win-target/console/conwu.exe" --gui "$M1/win-target/release/conwu.exe" --output "$M1/evidence/windows-final"
```

需要 Python 3、Playwright、Edge。用控制台版驱动同版本托盘程序的无托盘内存后台。脚本只连接本次随机实例的回环面板和命名管道，核验后台 PID，检查三种旧配置、四档新表单、三个无网卡探测任务、慢连接下的并发状态和停止授权。另用 64 个只写部分请求头的本机客户端占满管道，要求新状态请求在 2 秒退避窗口内恢复。测试数据目录含一次性凭据，仅供本地排错，核对后清除。真机 Wintun 与 WinDivert 的跨网验收另见[双机手册](../../../docs/conwutun-m1-desktop.md)。

## Linux

使用支持匿名网络命名空间的独立 Linux 或 WSL2，需 Python 3.12 以上、iproute2、nftables、TUN、conntrack 计数以及创建命名空间和原始套接字的权限。请设置 `M1` 为该系统内同一产物根目录的绝对路径。用静态目标与 `--features production,local-install` 构建整个工作区，另编译 `transport/phantun` 的两个 helper。

```sh
bin="$M1/linux-target/x86_64-unknown-linux-musl/release"
python3 -B rust/verify-linux-static.py "$bin/conwu" "$bin/conwutun-coordinator" "$bin/conwu-raw" "$bin/conwu-phantun"
sudo python3 -B rust/lab/conwutun/smoke.py --bin "$bin" --output "$M1/evidence/linux-final"
```

输出必须是新目录。末尾可追加单个用例名，例如 `desktop`。不传用例名则执行全套。

| 用例 | 验证 |
|---|---|
| `blacklist`、`probe` | 本地拒绝、越权配置拒绝、Pin 与目录校验、只读体检、报告脱敏 |
| `e512`、`pool`、`dual`、`v6-missing`、`eim` | 在文档地址构造的独立网关上使用正式签名权限，核对 H、步进、conntrack、IPv6 优先及缺少单侧回执时的 IPv4 回退、D-Fast 原地交接 |
| `large`、`wide`、`over` | 大池、双离散、超预算双随机。双方签署相同拒绝结论，网关对端计数为零 |
| `desktop` | 双后台创建网络、旧配置导入、流量与 RTT、暂停恢复、双端切换 D-Stealth 并保卡、冷停止 |
| `d-fast`、`d-stealth`、`udp`、`t-dual` | 无协调器直连、满长回显、断线复用网卡或两条 TCP 分流 |

脚本仅接受预定义拓扑，不接收外部地址。观测服务、后台和四档直连使用随包的五份模板，替换为隔离拓扑的角色与地址。每个用例保存 `result.json` 和 `cleanup.json`。汇总时同时核对 `build.json` 中的二进制 SHA-256、父命名空间、veth 和 nftables 摘要。回显测试只覆盖隧道通透性，播放数据需在独立实机记录。

## 正式构建与打包

在 Windows 使用 MSVC x64 和 Windows SDK，在专用 WSL2 使用支持 musl 目标的 Linux Rust 工具链、`musl-gcc` 和 `rust-lld`。两边需要分别准备好锁文件对应的离线依赖，包括 `transport/phantun` 工作区。临时目录与缓存只在对应进程中设置。`M1` 指向源码工作树的父目录，所有命令从源码根目录执行。两边按顺序构建，每次启动编译前执行空闲检查。

Windows 先保留控制台版，再构建托盘与服务版。将 `$DependencyRoot` 指向包含官方 Wintun、WinDivert 2.2.2-A 和 XDP 1.4.0 的只读缓存。`$Distro` 是专用构建发行版名称。

```powershell
$env:CARGO_HOME = "$M1\cargo-home"
$env:CARGO_TARGET_DIR = "$M1\win-target"
$env:TEMP = $env:TMP = "$M1\tmp"
cargo build --manifest-path rust/Cargo.toml --workspace --release --features production,local-install,desktop-cli --locked --offline -j1
if ($LASTEXITCODE) { throw '控制台版构建失败' }
New-Item -Path "$M1\win-target\console" -ItemType Directory -Force | Out-Null
Copy-Item -LiteralPath "$M1\win-target\release\conwu.exe" -Destination "$M1\win-target\console\conwu.exe"
cargo build --manifest-path rust/Cargo.toml --workspace --release --features production,local-install --locked --offline -j1
if ($LASTEXITCODE) { throw '托盘版构建失败' }
cargo build --manifest-path transport/phantun/Cargo.toml --workspace --release --locked --offline -j1
```

Linux 的 `M1` 采用同一目录的 WSL 绝对路径。静态目标需通过 ELF 依赖检查。

```sh
set -eu
export CARGO_HOME="$M1/linux-cargo-home" CARGO_TARGET_DIR="$M1/linux-target" TMPDIR="$M1/linux-tmp"
export CC_x86_64_unknown_linux_musl=musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
export RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=yes'
export CONWU_LINK_NO_MMAP=1
cargo build --manifest-path rust/Cargo.toml --workspace --release --target x86_64-unknown-linux-musl --features production,local-install --locked --offline -j1
cargo build --manifest-path transport/phantun/Cargo.toml --workspace --release --target x86_64-unknown-linux-musl --locked --offline -j1
```

验收使用上述正式程序。核对源码已提交且工作树干净，`release` 目录尚不存在后，在 Windows 执行打包。脚本检查架构、子系统、发行功能标记、驱动摘要、包内权限与解压后内容。不会安装驱动、调用安装器或发布到远端。

```powershell
python -B rust/package-conwutun.py --artifacts "$M1" --dependency-root "$DependencyRoot" --distro "$Distro"
```
