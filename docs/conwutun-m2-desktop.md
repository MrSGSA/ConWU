# ConWU 1.6.4.1 · Conwutun 部署与双机实网验收

[ConWU 1.6.4.1](https://github.com/MrSGSA/ConWU/releases/tag/v1.6.4.1) 已包含第四种承载 Conwutun。原有的 Phantun、Mimic 和纯 TCP 网络继续使用原配置。已有公共协调地址和 16 位直连码只用于原有流程。体验新承载时另建一条网络，在受信任的两端分别配置凭据。请勿覆盖日用安装的数据目录。

协调模式请让两端和协调器使用同一份 1.6.4.1 发布清单。应用版本相同不能保证不同代的协调器能重算同一个计划。目录按 Owner 签名，增减观测地址、协议或端口时要重新签发并核对双方 Pin。保留旧版客户端、旧版协调器和与它们匹配的整套设置供回退。不要混用不同目录的成员文件，或为连接旧协调器关闭校验。

## 1. 解包与准备

| 用途 | 发布附件 |
|---|---|
| Windows 桌面安装或升级 | `ConWU-1.6.4.1-x64.msi`，含托盘、桌面窗口、Projection 和后台。完整桌面压缩包为 `ConWU-1.6.4.1-windows-x64.zip` |
| Linux 常规安装 | `ConWU-1.6.4.1-linux-x64.tar.gz`，含 `install.sh` 和 CLI |
| Windows 前台命令 | `ConWU-1.6.4.1-conwutun-windows-x64.zip`，根目录 `ConWU.exe` 为控制台版，`app` 内为托盘、服务程序及驱动组件 |
| Linux 独立测试 | `ConWU-1.6.4.1-conwutun-linux-x86_64.tar.gz`，静态 `conwu` 与两种辅助程序 |
| Conwutun 自建协调器 | `ConWU-1.6.4.1-conwutun-coordinator-linux-x86_64.tar.gz`，静态协调器、签发模板、systemd 单元和安装脚本 |

后面的前台命令以独立工具包为例。各个客户端包的 `config` 均含四份示例，协调器包另含签发模板。把示例复制到受限目录后再编辑，勿将真实密钥存入发行目录或源码仓库。

从可信渠道获取 `SHA256SUMS.txt`，只核对已下载的文件。Linux 可在下载目录执行 `sha256sum --ignore-missing -c SHA256SUMS.txt`，解包后在包内执行 `sha256sum -c SHA256SUMS`。Windows 用 `Get-FileHash -Algorithm SHA256 .\ConWU-1.6.4.1-conwutun-windows-x64.zip` 与外层清单比对，解压后在独立工具包根目录执行以下命令。校验值可以检测副本变化，不能单独证明发布者身份。

```powershell
Get-Content .\SHA256SUMS -Encoding utf8 | ForEach-Object {
    $hash, $name = $_ -split '  ', 2
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash -ne $hash) { throw $name }
}
.\ConWU.exe build-info
```

确认 `version=1.6.4.1`、`production=true`、`labApi=false`、`conwutun=true`。默认 `d-fast`，内层点对点 MTU 1280，Sunshine 主机 `10.233.0.1`，Moonlight 客户端 `10.233.0.2`。事先核实这两个地址与路由空闲。物理网卡需能使用指定源 IP，双方时钟已同步。旧三承载的配置与配对方式保持原样。

## 2. 自建协调器与两组观测端点

选一台能直接绑定两个不同 IP 的 Linux x86-64 主机。HTTPS 控制面使用第一个 IP 和自选域名或该 IP 字面量，支持路径前缀。两个 IP 都需放行 TCP `24501–24503`，第一个还需放行 TCP 控制端口 `24443`。新模板在两个 IPv4 地址上各使用 UDP `24511–24513`，共六个独立 UDP 观测端点。每个地址另占用 UDP `24514`，仅发送已验证来源的换源回测包，不接收观测请求。控制面的 TLS 证书在离线签发时生成，客户端按签名目录里的证书摘要核验并直连首个观测 IP。只对必要来源开放。不要使用反代、CDN 或转发头代替直连观测。协调器不会转发串流。

在受信任的 Linux 环境修改协调器包内的 `provision.example.json`，保存到包外的私有目录。请替换所有示例地址。

| 字段 | 配置要求 |
|---|---|
| `coordinator` | 例如 `https://coord.example.invalid:24443/owner/stream`。服务自动追加 `/ct/v1/`，端侧使用原始基址 |
| `observers`、`observerPort` | 两个可直接绑定的独立 IP，同地址族。端口从指定值开始各占三个连续 TCP 端口 |
| `udpObserverPort` | 可选。两个 IPv4 各占连续四个 UDP 端口。前三个（24511、24512、24513）观测映射，第四个（24514）仅用作回测源。省略此键时禁用 UDP 画像、自动 UDP 和 TTL 回测。纯 IPv6 的观测目录须省略此键 |
| `localPair` | 默认 `false`。仅在确认双方位于同一受信内网且可直连时启用。需 UDP 观测和相同出口 IP。仅允许目录中确切的同 /24 私网地址或两个 RFC 6598 地址，无子网遍历 |
| `sources` | 依次为 Moonlight、Sunshine **本机实际绑定地址**。在 NAT 后填写本机内网地址 |
| `port`、`lifetimeHours` | 双方同一源端口，例如 30400，需避开管理端口和已有服务。使用批次时程序可能独占从这个端口开始的多个本地源端口，建议预留连续 256 个空闲端口。无需把这段端口对公网开放。期限 1–720 小时，建议先用 24 小时 |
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

默认输出中文摘要和一条 JSON，`--json` 只保留 JSON。核对 `authenticated=true`。TCP 观测可用时检查六个样本、`window_us ≤ 300000` 和映射类型。若只获得 UDP 画像，不能据此推断 TCP 的映射。`ipv6_observed` 表示有 IPv6 证据。`candidate_authority=false` 是只读体检的预期值。若体检未通过，检查两组监听、源地址、证书、Pin 与时间，不能用猜测的公网地址或历史端口代替回执。

将 `config/client.example.json`、`config/server.example.json` 分别复制到各自同目录的 `stream.json`。填入完全一致的 `baseUrl`、Owner Pin、`tag`、`profile`、`base` 与 `pacingMbps`，保持各自角色和凭据文件名。共同使用新的会话标识。两端准备好后在同一时间窗口内启动。默认前台首次协商超时会退出，成功建卡后断线会保留网卡重连。需要持续等待另一端时可用第 4 节的后台模式。启用预打洞后，程序会用同一 `tag` 向协调器确认两端在线。单端等待不申请网关租约，也不测量媒体端口。常驻端会用协调器时钟对齐下一次上线检查，双方完成可选的网关操作后再同时观测。

```sh
sudo ./conwu conwutun --config config/stream.json
```

Linux 客户端需要 `/dev/net/tun`、CAP_NET_ADMIN 和 CAP_NET_RAW。Windows 在管理员 PowerShell 中运行，按需允许本进程加载已校验驱动。无需改系统环境变量，勿卸载其他程序使用的驱动。

```powershell
$env:CONWUTUN_DRIVER_START = '1'
.\ConWU.exe conwutun --config .\config\stream.json
```

也可在 Linux 使用命令行 `sudo ./conwu nat-connect --coordinator "$BASE" --member "config/ct-$ROLE.json" --owner "$OWNER" --tag m2-pair-01 --profile d-fast`。`--probe` 仅做双签、建连和路径验证，会执行授权候选，不创建 TUN。成功时对比双方 `ARMED` 和 `AUTHORIZED` 的 H、`ADMITTED` 的 `pid` 与 `READY` 的 `sid`。媒体应在同一条路径上传输。双栈优先使用双方都已观测的 IPv6。地址与端口黑名单始终生效，候选步进至少 17 ms，单网关每轮至多 256 个待匹配四元组。不要在同一网关并发启动多份独立调度。

若没有其他经独立回执验证的路径，大池多出口、双侧离散、超预算双随机应得到 `DECLINED` 和 `STOP syn=0`。停止测试并检查拓扑。默认交互档不会自动启动长时多轮，若双随机拟合要求 `background_required`，双方可显式设置 `connection.background=true`，每轮最多 240 个、冷却 130 秒、最多六轮。冷却期间不要重启协调器绕过限制。

**源端口预留**。受限的 249 档只适用于纯 TCP IPv4 六点目录的首轮交互。需要单目标、稳定分配和不超过 256 的拟合随机块，附加端口全部合法才生效。双方按目录重算，不能手工指定名额。它只增加本机源端口数，目标仍为一个。启用了 UDP 或 IPv6 的目录保持一般档，即使部分观测失败也不挪用预留名额。不要为单个模型的收益移除本来可用的 UDP 或 IPv6 路径。

### 可选的协调模式配置

在 `conwutun.connection` 内配置下列键。模板默认不申请租约，也不做长时预打洞。网页表单在「自建 HTTPS 协调器」下显示这些选项。

| 键 | 行为 |
|---|---|
| `autoMap` | 仅在有管理权限的网关上设为 `true`，CLI 使用 `--auto-map`。向本机路由选中的私网默认网关按 PCP、NAT-PMP、单播 UPnP IGD 顺序申请本机媒体端口短租约。失败后按普通路径观测。只在有 UDP 授权时申请 UDP。映射值不会替代服务回执 |
| `pre_punch` | 双方同时设为 `true`，CLI 使用 `--rounds pre-punch`。与 `background` 互斥。双随机且至少一端为 R512 至 R2048 时，每侧每轮最多 112 个候选，间隔至少 41 ms，轮间冷却 130 秒并重新取样、签名，最多六轮。其他拓扑执行普通交互计划。已通过双向认证的空闲连接约每 10 秒发送加密保活，起流复用原套接字和网卡。冷却时可用 Ctrl+C 取消 |
| `natExitHops` | 可选手工提示，范围 2 至 5。自动测量只对签名 UDP 观测点做 1 至 8 跳二分。`udp.arrival_ttl` 是成功抵达观察器的最小实测 TTL，受丢包影响。沿途有普通路由时仅能作为最后一次地址转换位置的上界 |

`nat-probe` 不申请租约，也不会对成员发候选。查看 `tcp_available`、`motion.rateMilli`（除以 1000 得到每秒额外分配次数，再乘以 `motion.step` 得到端口号漂移速率）、`motion.sigmaMilli`（千分之一次分配）及 `udp.mapping`、`udp.filtering`。UDP 回测按换 IP 和换端口的签名返回区分 Eif、Adf、Apdf，控制回执缺失时为 Unknown。丢包也可表现为更严格的过滤。TCP 和 UDP 的映射与过滤不可互推。协调器与两端应同时升级到 1.6.4.1，再签发带 UDP 权限的新目录。原有只含 TCP 的有效目录不自动获得新权限。

TCP 单目标步进、块内回绕或短移动窗预测失败时，交互档允许一次 `RESAMPLE`。短移动窗每侧每轮至多 13 个候选，两轮合计至多 26 个。随机块和出口池不能快速重试。双方取消旧 H 后各自重新完成六点观测，后续只有新的签名计划能够发包。若结果变成离散分配，`DECLINED` 表示安全停止。不要手填旧端口重试。

同时取得两端局域网授权时，先试确切的私网或共享地址，再试同出口回环。双栈在有双端 IPv6 回执时先试 IPv6，若 IPv4 两组六点均为 EIM，保留精确 IPv4 后备。竞速命中后查 `RACE.choice` 与 `ADMITTED.method`。可见的 UDP 方式包括 `udp_lan`、`udp_shared`、`udp_hairpin`、`udp_observed`、`udp_filtered` 与 `udp_return`。后两种需要换源见证，且只在计划允许的方向及地址范围内接受当前会话认证过的回包。

若 HTTPS 控制信令不可达，双方无法完成新计划。仅当双端具备有效的 UDP 证据、共同核准计划时，D 档才可在 TCP 不通时转用 UDP。成功时核对 `ADMITTED.carrier` 为 `raw-ct1` 或 `udp-ct1`。所有媒体均由双端直送。退出时客户端撤销持有的网关租约，网络失联或断电时只能依赖网关到期回收。冷却时长也不能证明未知设备已清表，长期保留半开表项的设备应关闭多轮模式。

### 启动预打洞与判断是否复用

保持模板的角色和凭据路径不变。在两端的 `conwutun.connection` 中把 `pre_punch` 改为 `true`，省略 `background` 和 `natExitHops`。只有持有网关管理权限的那一端才考虑打开 `autoMap`，两端可以不同。常驻运行时省略 `seconds` 与 `probe`。使用第 3 节的配置文件命令，或在两台 Linux 测试机分别设置好本机 `ROLE`、`OWNER` 和 `BASE` 后执行以下命令。

```sh
sudo ./conwu nat-connect --coordinator "$BASE" --member "config/ct-$ROLE.json" \
  --owner "$OWNER" --tag m2-idle-01 --profile d-fast --rounds pre-punch
```

| 前台记录或现象 | 如何核对 |
|---|---|
| 单端等待上线 | 常驻模式会按协调器时钟重试，通常每 20 秒一次。不会因为没有对端而反复开媒体端口。双方到齐后才出现 `OBSERVED` |
| `EXHAUSTED` | 查看 `next` 和 `cooldown_ms`。有下一轮时保留冷却，下一轮须取得新回执和新 H。最后一轮耗尽就停止，不自动开始另一组六轮 |
| `ADMITTED` 后两端 `READY` | 确认两端会话标识一致。等待一段空闲时间后起流，若期间没有重新协商或新 `READY`，且业务字节增长，可确认复用了原会话。这里节约的是重新协商时间，首包仍有传输时延 |
| 仅有 `ARMED` 或 `RACE` | 此时还不能确认媒体已畅通。检查双方的 `ADMITTED`、`READY`、内层地址与服务端口。无需把业务流量发往协调器 |

## 4. 固定端点直连与后台管理

### 局域网或直连 IPv6

无需部署协调器。在任一测试机离线执行一次 `./conwu conwutun keygen`，把输出的 64 个十六进制字符通过安全渠道交给另一端。两端保存为同一内容的 `config/ct-pair.key`，只允许运行账户读取。Linux 可用 `(umask 077; ./conwu conwutun keygen > config/ct-pair.key)`。Windows 请用 `.\ConWU.exe conwutun keygen | Set-Content -Encoding ascii .\config\ct-pair.key`。

分别复制 `direct-client.example.json` 和 `direct-server.example.json` 为本机的 `config/stream.json`，将 `local` 和 `peer` 改为互为镜像的私网 IPv4 或 `[IPv6]:端口`。双方先选相同档位，按第 3 节启动，服务端先行。示例使用 30400，Sunshine 端还要允许对端访问 TCP 30401。D 档使用 TCP 格式媒体，UDP 档使用 UDP 30400，T-Dual 使用 TCP 30400 和 30401 两条独立通道。手选 UDP 和 T-Dual 仅供固定端点直连。协调模式可在 D 档内使用独立签发的 UDP 路径。

### 桌面网络设置

在「创建网络」的网络设置中选择 Conwutun，然后在协议下方选择「自主打洞」或「只使用已有入口」。左侧「Conwutun 模式」提供快速和隐蔽。两端选择相同模式。角色、虚拟 IP、收发端口和凭据均从已授权配置读取。已有配置继续复用原绑定。

新设备由管理员在**后台的数据目录**放置本机模板与凭据。模板使用本节和第 3 节写好的完整 `stream.json`，文件名按下表选择。Windows 安装版的数据目录通常为 `%ProgramData%\ConWU`。文件仅向后台运行账户和管理员开放，不要把密钥放在网站或共享目录中。

| 连接策略 | 本机模板名 | 本机凭据 | 界面可核对的内容 |
| --- | --- | --- | --- |
| 自主打洞 | `ct-coordinator.json` | 本机的 `ct-client.json` 或 `ct-server.json` | 协调服务器 HTTPS 地址及已签名 TCP 观测点 |
| 只使用已有入口 | `ct-direct.json` | `ct-pair.key` | 本机 IP 与端口 |

可留空让后台自动匹配。手填内容必须和本机授权一致。缺少授权时可以保存草稿，无法发起连接。角色文件不能代替独立核对过的 Owner Pin。旧承载的直连码不能用于此流程。

通过新版桌面表单创建的网络只使用 TCP 承载，协调时也不申请 UDP 媒体映射或发起 UDP 观测。独立工具可使用 `nat-connect --tcp-only` 选择同样的限制。本手册中的 UDP 画像、自动回退及双通道说明适用于保留这些功能的独立配置。桌面模板中的 `pre_punch` 与 `autoMap` 仍需管理员明确开启，界面不会替用户启用。

### 独立后台管理

需要由后台管理时，在**专用测试机**用 `conwu run --data <新空目录> --no-open --no-tray` 启动独立后台，首次启动后把 `ct-*.key` 或 `ct-*.json` 放入该数据目录。在另一个终端用相同 `--data` 执行 `profile create 串流 config/stream.json`，取返回的 `configurationId`，再执行 `network create <configurationId>`。也可在该后台的 WebUI 新建网络并选择 Conwutun。两端使用各自凭据，不交换旧配对码。`stop <网络ID>` 暂停并保留网卡，`start <网络ID>` 恢复，`stop <网络ID> --cold` 释放资源。不要同时启动相同配置的前台进程。

后台切档时先在两端分别暂停网络，将各自的配置文件改成一致的新档位。协调模式还要共同选用新的 `tag`。在每一端用相同的 `--data` 执行 `profile update <configurationId> config/stream.json --reconnect`，两端都更新后再 `start <网络ID>`。保持角色、虚拟 IP 和探测模式不变即可复用原网卡。

## 5. Moonlight 1920×1200 @ 120 fps

1. 先在 Sunshine 主机本地验证捕获、硬件编码、显示模式和 120 Hz。Moonlight 端确认硬件解码、刷新率和帧率上限。记录编码格式、机型、驱动和初始网络状况。
2. 默认 `base=47989` 时，仅向对端虚拟 IP 放行 TCP 47984、47989、48010 及 UDP 47998、47999、48000。内嵌 Sunshine 使用 `48289` 时六个端口均加 300。不要公开管理页面。此承载只允许双机串流端口，不能以普通 ping 作为验收条件。
3. 在 Moonlight 手动添加 `10.233.0.1`，按正常流程在主机完成 PIN 配对。选择 1920×1200、120 fps，初始视频码率 35–45 Mbps，双端发端上限均为 60 Mbps。启用统计叠层，先静态再持续运动，至少记录 10 分钟的实际接收、解码、渲染帧率、网络丢帧、时延、卡顿和 CPU。
4. 固定同一场景和码率，对照 D-Fast 与另一适用档位。分别记录屏幕实际显示帧率和网络交付数据，不能从 `READY` 或合成回显推断播放达标。客户端退出并重连时核对服务端适配器名称、GUID、接口索引与流量恢复。Windows 用 `Get-NetAdapter -IncludeHidden`，Linux 用 `ip -j link`。
5. 前台按 Ctrl+C，后台使用显式 `--data` 停止本次测试实例。核对 `SUMMARY`、TUN 和路由回收，无新增规则或驱动句柄。只保留脱敏统计和必要的回退资料。不要外发角色文件、完整日志或配置中的地址信息。
