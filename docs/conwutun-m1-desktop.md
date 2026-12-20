# M1 桌面版部署与双机实网验收手册

本包来自 [ConWU](https://github.com/MrSGSA/ConWU) 的 `feat/conwutun-m1`，沿用 1.6.3 版本号。用包名中的 `M1`、`M1.json` 的提交号和 `build-info` 区分基线。下列示例仅用于自己控制并获双方授权的两台测试机。不要覆盖日用安装或复用其数据目录。

## 1. 解包与准备

| 压缩包后缀 | 内容 |
|---|---|
| `windows-x64.zip` | 根目录 `ConWU.exe` 为控制台版，`app` 内保留托盘、服务程序及签名驱动组件 |
| `linux-x86_64.tar.gz` | 静态 `conwu` 与原有两种辅助程序 |
| `coordinator-linux-x86_64.tar.gz` | 静态 `conwutun-coordinator`、签发模板、systemd 单元和安装脚本 |

用可信渠道取得外层清单。Linux 在交付目录执行 `sha256sum -c SHA256SUMS`，在各自的空目录中 `tar -xzf` 解包，再在包内核对同名清单。Windows 用 `Get-FileHash -Algorithm SHA256 .\ConWU-1.6.3-M1-windows-x64.zip` 核对外层值，解压后在包根目录执行以下 PowerShell 命令。

```powershell
Get-Content .\SHA256SUMS -Encoding utf8 | ForEach-Object {
    $hash, $name = $_ -split '  ', 2
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash -ne $hash) { throw $name }
}
.\ConWU.exe build-info
```

确认 `production=true`、`labApi=false`、`conwutun=true`。默认 `d-fast`，内层点对点 MTU 1280，Sunshine 主机 `10.233.0.1`，Moonlight 客户端 `10.233.0.2`。事先核实这两个地址与路由空闲。物理网卡需能使用指定源 IP，双方时钟已同步。旧三承载的配置与配对方式保持原样。

## 2. 自建协调器与两组观测端点

选一台能直接绑定两个不同 IP 的 Linux x86-64 主机。HTTPS 控制面使用第一个 IP 和自选域名或该 IP 字面量，支持路径前缀。两个 IP 都需放行 TCP `24501–24503`，第一个还需放行控制端口 `24443`。控制面的 TLS 证书在离线签发时生成，客户端按签名目录里的证书摘要核验并直连首个观测 IP。只对必要来源开放。不要使用反代、CDN 或转发头代替直连观测。协调器不会转发串流。

在受信任的 Linux 环境修改协调器包内的 `provision.example.json`，保存到包外的私有目录。请替换所有示例地址。

| 字段 | 配置要求 |
|---|---|
| `coordinator` | 例如 `https://coord.example.invalid:24443/owner/stream`。服务自动追加 `/ct/v1/`，端侧使用原始基址 |
| `observers`、`observerPort` | 两个可直接绑定的独立 IP，同地址族。端口从指定值开始各占三个连续 TCP 端口 |
| `sources` | 依次为 Moonlight、Sunshine **本机实际绑定地址**。在 NAT 后填写本机内网地址 |
| `port`、`lifetimeHours` | 双方同一源端口，例如 30400，需避开管理端口和已有服务。期限 1–720 小时，建议先用 24 小时 |
| `ipv6` | 双栈时在 IPv4 配置中另加 `"ipv6":{"observer":"2001:db8:9::2","client":"2001:db8:1::2","server":"2001:db8:2::2"}`，改为真实可路由 IPv6。观测端还需放行 IPv6 TCP `24501` |

在协调器包根目录离线签发。`roles` 必须是新目录，妥善保存输出的 `owner`，通过第二条可信渠道分别核对。

```sh
umask 077
./conwutun-coordinator issue --config /secure/provision.json --dir /secure/roles
OWNER='替换为核对过的完整公钥'
./conwutun-coordinator check --service /secure/roles/service.json --owner "$OWNER"
```

仅把 `service.json` 送到协调器，另将 `client.json` 和 `server.json` 分别送到对应测试机，重命名为 `ct-client.json`、`ct-server.json`。每台只保留自己的凭据。限制文件访问为运行账户，安全清除分发暂存。Owner 私钥签发后释放。轮换或过期时重新签发整套并重新核对 Pin。如有泄露，先在双方停止现有会话并停用旧协调器。已建立的媒体路径不依赖协调器持续在线。

**新主机一键安装**需要 systemd 247 以上，在已校验的协调器包目录执行。凭据路径使用绝对路径，安装器拒绝覆盖同名实例。开放防火墙由部署者按实际来源和端口执行。

```sh
sudo ./install-coordinator.sh /secure/service.json "$OWNER"
systemctl is-active conwutun-coordinator
journalctl -u conwutun-coordinator -n 20 --no-pager
```

也可前台执行 `./conwutun-coordinator serve --service /secure/service.json --owner "$OWNER"`，看到 `LISTENING` 后开始体检。服务只读取本角色凭据，目录到期即退出。

## 3. 双机体检和跨网启动

以下命令以 Linux 为例。在 Windows 包根目录将 `./conwu` 换成 `.\ConWU.exe`，命令行参数相同。先把本机角色文件放在 `config` 目录内，双方分别执行。只读体检不需要管理员权限。把 `ROLE` 设置为本机角色。

```sh
BASE='https://coord.example.invalid:24443/owner/stream'
ROLE=client
./conwu nat-probe --coordinator "$BASE" --member "config/ct-$ROLE.json" --owner "$OWNER"
./conwu nat-probe --coordinator "$BASE" --member "config/ct-$ROLE.json" --owner "$OWNER" --json
```

默认输出中文摘要和一条 JSON，`--json` 只保留 JSON。核对 `authenticated=true`、六个样本、`window_us ≤ 300000` 和映射类型。`ipv6_observed` 表示有 IPv6 证据。`candidate_authority=false` 是只读体检的预期值。若体检未通过，检查两组监听、源地址、证书、Pin 与时间，不能用猜测的公网地址或历史端口代替回执。

将 `config/client.example.json`、`config/server.example.json` 分别复制到各自同目录的 `stream.json`。填入完全一致的 `baseUrl`、Owner Pin、`tag`、`profile`、`base` 与 `pacingMbps`，保持各自角色和凭据文件名。共同使用新的会话标识。两端准备好后在同一时间窗口内启动。前台首次协商超时会退出，成功建卡后断线会保留网卡重连。需要持续等待另一端时可用第 4 节的后台模式。

```sh
sudo ./conwu conwutun --config config/stream.json
```

Linux 客户端需要 `/dev/net/tun`、CAP_NET_ADMIN 和 CAP_NET_RAW。Windows 在管理员 PowerShell 中运行，按需允许本进程加载已校验驱动。无需改系统环境变量，勿卸载其他程序使用的驱动。

```powershell
$env:CONWUTUN_DRIVER_START = '1'
.\ConWU.exe conwutun --config .\config\stream.json
```

也可在 Linux 使用命令行 `sudo ./conwu nat-connect --coordinator "$BASE" --member "config/ct-$ROLE.json" --owner "$OWNER" --tag m1-test-01 --profile d-fast`。`--probe` 仅做双签、建连和路径验证，会执行授权候选，不创建 TUN。成功时对比双方 `ARMED` 和 `AUTHORIZED` 的 H、`ADMITTED` 的 `pid` 与 `READY` 的 `sid`。媒体应在同一条路径上传输。双栈优先使用双方都已观测的 IPv6。地址与端口黑名单始终生效，候选步进至少 17 ms，单网关每轮至多 256 个待匹配四元组。不要在同一网关并发启动多份独立调度。

大池多出口、双侧离散、超预算双随机应得到 `DECLINED` 和 `STOP syn=0`。停止测试并检查拓扑。默认交互档不会自动启动长时多轮，若双随机拟合要求 `background_required`，双方可显式设置 `connection.background=true`，每轮最多 240 个、冷却 130 秒、最多六轮。冷却期间不要重启协调器绕过限制。

## 4. 局域网或直连 IPv6

无需部署协调器。在任一测试机离线执行一次 `./conwu conwutun keygen`，把输出的 64 个十六进制字符通过安全渠道交给另一端。两端保存为同一内容的 `config/ct-pair.key`，只允许运行账户读取。Linux 可用 `(umask 077; ./conwu conwutun keygen > config/ct-pair.key)`。Windows 请用 `.\ConWU.exe conwutun keygen | Set-Content -Encoding ascii .\config\ct-pair.key`。

分别复制 `direct-client.example.json` 和 `direct-server.example.json` 为本机的 `config/stream.json`，将 `local` 和 `peer` 改为互为镜像的私网 IPv4 或 `[IPv6]:端口`。双方先选相同档位，按第 3 节启动，服务端先行。示例使用 30400，Sunshine 端还要允许对端访问 TCP 30401。D 档使用 TCP 格式媒体，UDP 档使用 UDP 30400，T-Dual 使用 TCP 30400 和 30401 两条独立通道。UDP 和 T-Dual 仅供固定端点直连，协调器的 TCP 映射签名只授权 D 档。

需要由后台管理时，在**专用测试机**用 `conwu run --data <新空目录> --no-open --no-tray` 启动独立后台，首次启动后把 `ct-*.key` 或 `ct-*.json` 放入该数据目录。在另一个终端用相同 `--data` 执行 `profile create 串流 config/stream.json`，取返回的 `configurationId`，再执行 `network create <configurationId>`。也可在该后台的 WebUI 新建网络并选择 Conwutun。两端使用各自凭据，不交换旧配对码。`stop <网络ID>` 暂停并保留网卡，`start <网络ID>` 恢复，`stop <网络ID> --cold` 释放资源。不要同时启动相同配置的前台进程。

后台切档时先在两端分别暂停网络，将各自的配置文件改成一致的新档位。协调模式还要共同选用新的 `tag`。在每一端用相同的 `--data` 执行 `profile update <configurationId> config/stream.json --reconnect`，两端都更新后再 `start <网络ID>`。保持角色、虚拟 IP 和探测模式不变即可复用原网卡。

## 5. Moonlight 1920×1200 @ 120 fps

1. 先在 Sunshine 主机本地验证捕获、硬件编码、显示模式和 120 Hz。Moonlight 端确认硬件解码、刷新率和帧率上限。记录编码格式、机型、驱动和初始网络状况。
2. 默认 `base=47989` 时，仅向对端虚拟 IP 放行 TCP 47984、47989、48010 及 UDP 47998、47999、48000。内嵌 Sunshine 使用 `48289` 时六个端口均加 300。不要公开管理页面。此承载只允许双机串流端口，不能以普通 ping 作为验收条件。
3. 在 Moonlight 手动添加 `10.233.0.1`，按正常流程在主机完成 PIN 配对。选择 1920×1200、120 fps，初始视频码率 35–45 Mbps，双端发端上限均为 60 Mbps。启用统计叠层，先静态再持续运动，至少记录 10 分钟的实际接收、解码、渲染帧率、网络丢帧、时延、卡顿和 CPU。
4. 固定同一场景和码率，对照 D-Fast 与另一适用档位。分别记录屏幕实际显示帧率和网络交付数据，不能从 `READY` 或合成回显推断播放达标。客户端退出并重连时核对服务端适配器名称、GUID、接口索引与流量恢复。Windows 用 `Get-NetAdapter -IncludeHidden`，Linux 用 `ip -j link`。
5. 前台按 Ctrl+C，后台使用显式 `--data` 停止本次测试实例。核对 `SUMMARY`、TUN 和路由回收，无新增规则或驱动句柄。只保留脱敏统计和必要的回退资料。不要外发角色文件、完整日志或配置中的地址信息。
