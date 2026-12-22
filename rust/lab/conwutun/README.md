# M2 隔离回归

以下命令在独立源码根目录执行。先在宿主机执行 `python -B rust/live_session.py`，并确认无日用 Moonlight 与 Sunshine 媒体会话。无法核对或发现活跃会话时暂缓。使用本次发布的临时目录、Cargo 缓存和目标目录，单任务低优先级串行执行。不要把生产数据目录或已安装的服务名传入测试。

## 工作区

Windows x64、Linux x86-64 GNU 和静态 musl 目标各执行以下检查。原有承载、协调器、主 CLI、平台层和 M0 回归示例都在工作区中。另用生产 feature 复查打包配置。

```text
cargo check --manifest-path rust/Cargo.toml --workspace --all-targets --locked -j1
cargo check --manifest-path rust/Cargo.toml --workspace --all-targets --release --locked -j1
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -j1 -- -D warnings
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --release --locked -j1 -- -D warnings
cargo test --manifest-path rust/Cargo.toml --workspace --locked -j1 -- --test-threads=1
cargo test --manifest-path rust/Cargo.toml --workspace --release --locked -j1 -- --test-threads=1
```

随客户端交付的 Mimic、Phantun 和 fake-tcp 属于独立工作区。将上面六条命令中的清单路径替换为 `transport/phantun/Cargo.toml`，在两端各执行一次，检查旧版回归和严格 Clippy。生产 feature 只对主工作区启用。

WSL 的 DrvFS 挂载可能把文件权限显示为 `0777`。远程管理测试需要原生 Linux 的 `0600` 权限。此时在专用构建发行版中用私有挂载运行两次全量测试。先按下方构建说明设置 `M2`、工具链、`CARGO_HOME`、`CARGO_TARGET_DIR`。以下命令需要挂载权限，退出时自动释放临时文件系统。每次测试前均应确认宿主空闲。

```sh
export TMPDIR="$M2/linux-tmp/posix"
mkdir -p "$TMPDIR"
unshare --net --mount --propagation private -- /bin/bash -seu <<'TEST'
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
test "$(ip -o link show | wc -l)" -eq 1
ip link set dev lo up
ip link add m2lab type veth peer name m2end
ip link set dev m2end up
ip link set dev m2lab up
ip addr add 10.254.233.10/24 dev m2lab
ip route add 192.0.2.1/32 dev m2lab src 10.254.233.10
test -z "$(ip route show default)"
mount -t tmpfs -o size=768m,mode=0700,nodev,nosuid tmpfs "$TMPDIR"
cargo test --manifest-path rust/Cargo.toml --workspace --locked --offline -j1 -- --test-threads=1
TEST
```

旧组网用例的 local_ip() 通过对文档地址 192.0.2.1 的 UDP connect 选择源地址，同时要求该地址属于可用的非回环接口。只配置 lo 会得到 ENETUNREACH，给 lo 增加别名也不能提供配对所需的接口。上面两端 veth 均在同一匿名命名空间内，无默认路由、无通往宿主的链路。空间退出后一起回收。

第二次在 `cargo test` 后加 `--release`。不要修改凭据权限检查，也无需改动 WSL 全局配置。

### READY 截止时刻与重复批准

用以下命令单独复核提案起跑前后的签名处理。两份 Offer 通过真实回环 TLS 进入协调器。随后用同一实例的请求入口重放独立生成的签名请求，只指定接收时刻。这样可以将拒绝原因与调试构建的签名用时分开。未修改服务时钟或放宽提案期限。

```text
cargo test --manifest-path rust/Cargo.toml --locked --offline -p conwutun --lib -j1 -- --test-threads=1 --exact coord::tests::tampered_plan_ready_lifetime_and_two_member_signatures coord::tests::a_second_signature_at_the_exact_start_cannot_revive_a_proposal
```

从起跑前 5 微秒到起跑前 2 微秒，依次验证过短的批准期限返回 410（readiness）、错用另一成员批准返回 401（approval）、合法第一票保持 PROPOSED、同一成员的第二票返回 409（already_decided）。另一成员的有效批准若在起跑前 1 微秒到达则进入 ARMED，若恰好在起跑时到达则返回 410（expired）。独立的回环双端签名用例和隔离网络交接仍使用真实传输和时钟。

## Windows

在 PowerShell 中把 `$M2` 设为本次构建的独立产物目录。用 `--features production,local-install,desktop-cli` 构建的控制台版放在 `win-target/console/conwu.exe`，不带 `desktop-cli` 的同版托盘程序保留在 `win-target/release`。验证过滤器时可将本进程环境变量 `CT1_WINDIVERT_DLL` 指向官方 2.2.2-A x64 DLL 的绝对路径。该项校验摘要并调用离线过滤器编译接口，不打开设备。另将 `CT1_WINTUN_DLL` 指向官方 Wintun 0.14.1 的 x64 DLL。对应的显式测试会校验并加载 DLL，使用内存回调核对部分初始化、收发槽和先会话后适配器的释放顺序，不调用真实网卡接口。等待句柄使用回环 UDP 套接字，重复收包、关闭并立即重新绑定。

```powershell
cargo test --manifest-path rust/Cargo.toml -p conwutun-platform --locked -j1 inbound_filters -- --nocapture
cargo test --manifest-path rust/Cargo.toml -p conwutun-platform --locked -j1 partial_setup_and_ring_slots -- --ignored
python -B rust/lab/conwutun/windows_smoke.py --exe "$M2/win-target/console/conwu.exe" --gui "$M2/win-target/release/conwu.exe" --output "$M2/evidence/windows-final"
```

需要 Python 3、Playwright、Edge。用控制台版驱动同版本托盘程序的无托盘内存后台。脚本只连接本次随机实例的回环面板和命名管道，核验后台 PID，检查三种旧配置、四档新表单、协调模式预打洞与临时映射保存后重读、三个无网卡探测任务、慢连接下的并发状态和停止授权。另用 64 个只写部分请求头的本机客户端占满管道，要求新状态请求在 2 秒退避窗口内恢复。测试数据目录含一次性凭据，仅供本地排错，核对后清除。真机 Wintun 与 WinDivert 的跨网验收另见[双机手册](../../../docs/conwutun-m2-desktop.md)。

### 其他桌面与 Python 回归

原有页面、托盘和多网络界面测试使用同版本的独立内存后台。进程按随机验证实例、临时数据目录及 PID 分开，停止前还要确认回环控制面。托盘重建测试只向本次进程自己的窗口发送重建通知，不重启 Explorer。可选的 Windows 桌面壳是独立工作区，对 `rust/desktop/Cargo.toml` 另做开发和 Release 检查、严格 Clippy、单线程测试及 Release 构建。该独立壳不随本次便携包交付。

本机对独立桌面创建 WebView2 返回 `0x80070578`。为隔离输入，另从同一份源码复制独立壳、窗口租约模块、图标和清单至本轮专用临时目录。仅给测试副本的窗口构造器加 `.visible(false).focused(false).skip_taskbar(true)`，在副本的 Cargo 清单为原 `src/main.rs` 另取 `conwu-hidden-check` 二进制名，锁文件不变。把 `rust/test-web-presentation.py` 的 `--app` 指向正式托盘程序，`--desktop-input` 指向该隐藏构建，并仅为该测试进程设置 `CONWU_TEST_HIDDEN_DESKTOP=1`。该变量要求窗口已隐藏，本身不会隐藏窗口。逐次核对 PID 和子窗口后向目标窗口发送输入消息，验证 19 次点击与主进程正常退出。脚本不移动系统光标。这个结果不覆盖可见桌面、焦点获取或真实鼠标操作。

```powershell
$env:CONWU_UI_EXECUTABLE = "$M2/win-target/release/conwu.exe"
python -B -X utf8 rust/ui-smoke.py
python -B -X utf8 rust/test-web-presentation.py --app $env:CONWU_UI_EXECUTABLE
python -B -X utf8 rust/test-tray-recovery.py --app $env:CONWU_UI_EXECUTABLE
python -B -X utf8 rust/lab/conwutun/test_matrix.py -v
python -B -X utf8 -m unittest discover -s tests -p test_entry_registry.py -v
```

在 Linux 的无默认路由匿名命名空间内也可执行后两条并复算各组先验。旧 Registry 的 HTTP 兼容脚本需要单独提供用户授权的历史应用快照。使用本地契约替身时应单列结果，不能将其记为对实际部署快照的验证。由测试显式跳过的公开 PKARR 写入需要公网，不纳入隔离回归。其余仅依赖已准备好本地输入的忽略项，可在两种构建模式中追加测试参数 `--ignored --skip public_gateway_fallback_and_checkpoint_reopen --test-threads=1` 单独运行。

## Linux

使用支持匿名网络命名空间的独立 Linux 或 WSL2，需 Python 3.12 以上、iproute2、nftables、TUN、conntrack 计数以及创建命名空间和原始套接字的权限。请设置 `M2` 为该系统内同一产物根目录的绝对路径。用静态目标与 `--features production,local-install` 构建整个工作区，另编译 `transport/phantun` 的两个 helper。

```sh
bin="$M2/linux-target/x86_64-unknown-linux-musl/release"
python3 -B rust/verify-linux-static.py "$bin/conwu" "$bin/conwutun-coordinator" "$bin/conwu-raw" "$bin/conwu-phantun"
sudo python3 -B rust/lab/conwutun/smoke.py --bin "$bin" --output "$M2/evidence/linux-final"
```

输出必须是新目录。末尾可追加单个用例名，例如 `desktop`。不传用例名则执行全套。`desktop` 通过本机 CLI 访问两个隔离后台。每端状态查询至少相隔 200 ms，给操作提交和 CLI 内部查询留出本地面板请求预算。不要在同一后台上另加高频轮询。

| 用例 | 验证 |
|---|---|
| `blacklist`、`probe` | 本地拒绝、越权配置拒绝、Pin 与目录校验、只读体检、报告脱敏 |
| `e512`、`pool`、`dual`、`v6-missing`、`eim` | 在文档地址构造的独立网关上使用正式签名权限，核对 H、步进、conntrack、IPv6 优先及缺少单侧回执时的 IPv4 回退、D-Fast 原地交接 |
| `large`、`wide`、`over` | 大池、双离散、超预算双随机。双方签署相同拒绝结论，网关对端计数为零 |
| `desktop` | 双后台创建网络、旧配置导入、流量与 RTT、暂停恢复、双端切换 D-Stealth 并保卡、冷停止 |
| `d-fast`、`d-stealth`、`udp`、`t-dual` | 无协调器直连、满长回显、断线复用网卡或两条 TCP 分流 |

脚本仅接受预定义拓扑，不接收外部地址。观测服务、后台和四档直连使用随包的五份模板，替换为隔离拓扑的角色与地址。每个用例保存 `result.json` 和 `cleanup.json`。汇总时同时核对 `build.json` 中的二进制 SHA-256、父命名空间、veth 和 nftables 摘要。回显测试只覆盖隧道通透性，播放数据需在独立实机记录。

## M2 配对实验

先运行离线模型，固定假设、评价指标、种子和分母，再用匿名网络测试。不要把模型命中率当作实测。下例的 `BASELINE` 指向 M1 已验收的静态程序目录，包含客户端与协调器，仅用于本次新增对照。实验不会安装程序，也不需要可路由的公网地址。请在支持 `tc netem` 的专用 Linux 环境运行，子进程使用本次临时目录。所有输出目录必须是新路径。

```sh
lab=rust/lab/conwutun
out="$M2/evidence"
python3 -B "$lab/test_matrix.py"
python3 -B "$lab/model.py" --trials 10000 > "$out/model.json"
python3 -B "$lab/matrix.py" --bin "$bin" --m1 "$BASELINE" \
  --seed 1000 --trials 8 --output "$out/pairs" \
  delta reverse r256 r512 noise wrap overflow unstable
python3 -B "$lab/matrix.py" --bin "$bin" --m1 "$BASELINE" \
  --seed 2000 --trials 1 --rounds 2 --output "$out/cooldown" pre r1024 r2048
python3 -B "$lab/summary.py" "$out/pairs" "$out/cooldown" > "$out/results.json"
python3 -B "$lab/faults.py" --bin "$bin" --output "$out/interrupt"
python3 -B "$lab/matrix.py" --bin "$bin" --stealth --output "$out/stealth" \
  tcp-blocked adf return-large strict strict-reverse lan v6-tcp-only dual-ok
python3 -B "$lab/matrix.py" --bin "$bin" --stealth --output "$out/warm-isolated" --seed 6160 warm warm-udp
python3 -B "$lab/matrix.py" --bin "$bin" --output "$out/second-block" --rounds 2 \
  --seed 6030 --trials 2 spill-same spill-parent spill-outside
python3 -B "$lab/matrix.py" --bin "$bin" --output "$out/short-replies" --seed 6080 --trials 2 pcp-short pmp-short
python3 -B "$lab/matrix.py" --bin "$bin" --output "$out/pre-boundary" --seed 6120 --rounds 6 r2048
```

| 场景 | 控制量与判据 |
|---|---|
| `delta`、`reverse`、`r256`、`r512` | 步进与随机块的两个方向、等宽双随机。A 与 B 的网关使用同一随机排列。协议随机量来自各次独立签发，不能按种子预知双方会选中的端口 |
| `noise`、`noise-25`、`noise-50`、`wrap`、`wrap-noise` | 额外 TCP 连接只到隔离核心的固定接收端。比较每秒 10、25、50 次端口消耗和 64 端口循环。对照无背景的回绕 |
| `jitter`、`surge`、`decay` | 固定种子的 20–60 ms 竞争间隔，或在第一份 `OBSERVED` 记录出现后切换 10 与 50 次/秒。按网关分配计数核验，实测快慢比至少 3。最多一次有前序 H 的重测 |
| `moving-r256`、`moving-reverse`、`moving-pair` | 有背景消耗的步进侧对随机块、交换角色和双步进。用网关动态集合统计实际不同目的端口，监测早停 |
| `r256-r512`、`r512-r256`、`long-r1024` | 两个方向的不等宽随机块。最后一项两臂均使用普通后台模式，每侧上限 240。另表比较低频预打洞 |
| `overflow`、`unstable` | 第一次预测后换块并稳定，或每七次换块。最多重测一次，核对两次签名、前序 H 和重新观测 |
| `pcp-short`、`pmp-short` | 两台模拟网关建表后仅回送版本和操作码，第二台再丢弃首个撤销请求。检查每台均只申请一次、以原标识重试一次、主动撤销一次，无已交付租约或对端发包。单独核对，不并入固定分母 |
| `probe`、`probe-double`、`probe-router`、`probe-far`、`probe-unknown` | 单层、双层、等长路径中的普通路由、TTL 8 门限、范围内无回应。验证双角色报告、拒绝篡改、无对端发包 |
| `moving-25`、`moving-50` | 双端步进，分别加入每秒 25 与 50 次竞争。逐轮验证 H 与实际候选，并通过平台单测核对本地源口分配，绝不把一次重测计成新样本 |
| `moving-race`、`moving-closed` | 同时产生双端 TCP 移动目标和独立 UDP EIM 证据，强制 TTL 门限为 8。后者仅在媒体路径阻断对端 UDP，不能凭观测成功宣布交接 |
| `ttl-media`、`ttl-one` | 人为设置最低可达 TTL 8，后一用例阻断一端 UDP 观测。双方 TCP 各自取证，单端有 TTL 见证时禁止向对端发送 UDP |
| `dual-wide`、`dual-over`、`dual-large`、`dual-closed`、`dual-missing` | IPv4 双离散、超预算、大地址池与精确 IPv6 交叉。后两项阻断 IPv6 或缺一侧回执，不以 IPv4 猜测补位 |
| `igd-renew`、`igd-permanent`、`pcp-malformed`、`pmp-malformed` | 30 秒短租、擅自返回永久映射、两次截断成功响应。中断试验还在退租检查时注入一次 IGD 501 故障，须重查归属后再删除 |
| `pcp`、`pmp`、`igd`、`unavailable`、`occupied` | 用真实协议交互控制内层网关 nftables 集合。核对候选、续租、退租和其他所有者保护。另有 `pcp-dual`、`pcp-renew`、三种 `-loss`、`pcp-no-ack` 与 `pmp-no-ack` |
| `strict`、`strict-reverse`、`symmetric`、`rst` | 单侧拒绝裸 SYN 的两个方向、双侧拒绝、早到复位。已回显但网关为 CLOSE 记瞬态失败 |
| `clock-access`、`clock-backbone`、`clock-zero` | 两臂均用 M1，B 仅对快方的对端流量额外施加 18 ms，零偏差场景两臂均不施加。检查相近观测 RTT 下差异是否改变符号 |
| `retry-access`、`retry-backbone`、`retry-zero` | 相同链路条件，A 为 M1，B 为 M2。两臂均不注入补偿，验证实际重试策略 |
| `eif`、`adf`、`apdf`、`eif-pair`、`adf-pair`、`per-map`、`unknown` | 两臂均为 M2，A 仅在宽松过滤侧丢弃 24514 换源见证，保留原路回执和 TTL 证据。按端点与按单条映射维护授权的 ADF 分开记录。APDF 和 Unknown 是负对照 |
| `return-strict`、`return-reverse`、`return-pair`、`return-step`、`return-closed`、`adf-strict`、`delta-adf` | 同一构建的换源对照。首个 CALL 先抵达既有 EIF 绑定时，要求监听方仅有六个测量分配。封锁原路回复、ADF 尚未建立联系时不获额外权限。Delta 对随机块的双 ADF 另验双向源端口不同 |
| `udp`、`tcp-blocked`、`udp-blocked`、`tcp-preferred`、`mixed`、`lost-select`、`lost-ack` | 区分 TCP 数据建连失败、TCP 观测失败和双协议失败。混合场景 TCP 为双随机，UDP 为 EIM。分别丢失首个提名和确认 |
| `lan`、`shared`、`hairpin`、`local-denied`、`dual-ok`、`blackhole`、`v6-tcp-only`、`v6-udp-lost` | 双端局域网、共享地址、回环、无本地授权、双栈以及 IPv6 对端黑洞。无本地授权时局域网发包计数必须为零 |
| `pre`、`r1024`、`r2048` | A 为 M1 background，B 为 M2 pre_punch。默认单轮结束后在冷却期中断，另用 `--rounds 2` 以上观察旧候选清空、冷却、重签。另取一个 R2048 拓扑核对最多六轮的真实退出，不在最后一次耗尽时发送中断。不能把单轮试验外推为六轮成功率 |
| `warm`、`warm-udp` | 两臂均为 M2。A 普通保活，B 启用预打洞。空闲 11.2 秒后在同一 TUN 和会话上测量第一包回显 |
| `pre-512`、`pre-1024`、`pre-2048` | 一侧 R64，另一侧为指定宽度。A 普通后台，B 预打洞。直连分母与双侧相同宽度的实验分开 |
| `large-adf`、`large-eif`、`return-large` | 全部使用 M2，只改变换源见证。依次为 R512 两侧 ADF、R1024 两侧 EIF、R2048 一端 EIF 另一端 APDF |

同一种子的两臂交替先后执行。未指明例外的 A 为 M1，B 为 M2。无基线时仅执行单臂调试或 `--stealth` 专项回归，不计入配对统计。专项要求每次都在预期的 TCP 或 UDP 上原地移交 D-Stealth。双方 READY 后只向本次隔离协调器子进程发 SIGINT，确认它已退出才进行双向回显。另两次以 TCP 和 UDP 各保活 11.2 秒，检验协调器离线时的原连接复用。专项的两个严格网关场景不传手工跳数，允许 UDP 观测、阻止 UDP 媒体，核对自动 TTL 证据和有限 TTL 的 SYN。`design.json` 记录预期场景和程序，`build.json` 记录二进制摘要。每项依次核对授权、实际节拍、两侧状态、原地 KK 与 PID/SID、原 TUN 上三个 UDP 端口的 1252 字节净荷（内层 IPv4 包长 1280 字节）、三个 TCP 端口各 1280 字节的分段流回显和清理。探测试次不进入连接率分母。配对符号检验只使用同一种子的不同结果，Wilson 区间仅表示该模型下的抽样不确定性。脚本拒绝合并不同构建、重复或缺失试次、残留和越界。双随机与动态目标实验还在源地址转换后的防火墙钩子记录 SYN 端口对，只输出集合大小、逆向交点数和目标在已分配集合中的位置。交点不代表两条状态同时存活，不能抵扣后续失败。观测超过 300 ms 时核对双方均没有获得授权、没有对端流量，保留在失败分母中。隔离实验停止时先等待子进程退出，再检查父命名空间、veth 与规则集。

### 固定分母与消融

四份 JSON 文件定义 1,294 对、2,588 次独立运行。主实验（`campaign.json`）836 对，补充实验（`supplement.json`）134 对，负载变化与不等块宽实验（`variation.json`）136 对，压力与过期边界实验（`stress.json`）188 对。每组在 `start` 至 `start+trials-1` 间逐种子执行所有 `cases`，传入该组 `rounds`。可在连续种子间切小批，每批重做空闲检查。保留失败与超时，不能从分母中扣除。汇总器按组别、种子、轮数和两臂的程序标识核对完整性。以下命令中的通配符只匹配各批次子目录。

```sh
python3 -B "$lab/summary.py" --campaign "$lab/campaign.json" "$out"/ab-final/*/ > "$out/main.json"
python3 -B "$lab/summary.py" --campaign "$lab/supplement.json" "$out"/ab-supplement/*/ > "$out/supplement.json"
python3 -B "$lab/summary.py" --campaign "$lab/variation.json" "$out"/ab-variation/*/ > "$out/variation.json"
python3 -B "$lab/summary.py" --campaign "$lab/stress.json" "$out"/ab-stress/*/ > "$out/stress.json"
python3 -B "$lab/summary.py" --campaign "$lab/campaign.json" --campaign "$lab/supplement.json" \
  --campaign "$lab/variation.json" --campaign "$lab/stress.json" \
  "$out"/ab-final/*/ "$out"/ab-supplement/*/ "$out"/ab-variation/*/ "$out"/ab-stress/*/ \
  > "$out/combined.json"
```

联合审计同时输出逐场结果和按种子分组的补充检验（seed_blocks）。组别按四张表预先指定。每个种子先把组内不同方向、拓扑下的 B 交接数减去 A 交接数，得到一个差值。假设零效应下各独立种子的差值关于零对称，固定绝对值后对整个种子共同翻转符号。用整数卷积枚举所有符号组合，双侧尾包含与观测值同样极端的结果。组内同一分配序列的两个方向可能相关，不能当作两份独立证据。只读体检不参加。组级与逐场各自进行 Holm 校正，并列报告，不能用组级结果覆盖某一场景的退化。各表单独运行时校正仅限本表。

`--prior-m2` 与 `--m1` 互斥，用于早期构建的独立消融，不能计入上述分母。两臂均为未修改的生产模式二进制。分别比较采样间隔、移动目标分配、突变时重测、窗口内的候选排序、跨协议预测过期与错峰上线。对比参数和种子范围见协议 RFC 的实测记录。错峰上线的 `standby-8`、`standby-10`、`standby-12` 分别让第二端延后 8、10、12 秒，验收上线前的租约、映射请求和媒体候选数，并记录后续 36 秒内能否完成交接。与 `warm` 的双方已在线空闲测试分开。

跨轮换块使用同一 M2 程序，独立于四组正式分母。两端先见 64 端口块，一端在首轮候选期间改用相邻块。必须完成真实的 130 秒冷却和清表验证。第二轮只改变一端的六份新观测，媒体分配顺序保持不变。`spill-same` 不扩块，`spill-parent` 仅有证据的一端可采用 128 端口对齐父块，`spill-outside` 两端都必须拒绝。三者不能用来估计公网成功率。

每份正式清理记录核对启动与等候退出的应用子进程数、命名空间持有进程数、强制终止次数、父命名空间身份和 veth、规则集、命名空间列表。匿名命名空间另查 `/proc` 里的引用。进程未收完或需要 SIGKILL 时不通过正式汇总。

## 正式构建与打包

在 Windows 使用 MSVC x64 和 Windows SDK，在专用 WSL2 使用支持 musl 目标的 Linux Rust 工具链、`musl-gcc` 和 `rust-lld`。两边需要分别准备好锁文件对应的离线依赖，包括 `transport/phantun` 工作区。临时目录与缓存只在对应进程中设置。`M2` 指向源码工作树的父目录，所有命令从源码根目录执行。两边按顺序构建，每次启动编译前执行空闲检查。

Windows 先保留控制台版，再构建托盘与服务版。将 `$DependencyRoot` 指向包含官方 Wintun、WinDivert 2.2.2-A 和 XDP 1.4.0 的只读缓存。`$Distro` 是专用构建发行版名称。

```powershell
$env:CARGO_HOME = "$M2\cargo-home"
$env:CARGO_TARGET_DIR = "$M2\win-target"
$env:TEMP = $env:TMP = "$M2\tmp"
cargo build --manifest-path rust/Cargo.toml --workspace --release --features production,local-install,desktop-cli --locked --offline -j1
if ($LASTEXITCODE) { throw '控制台版构建失败' }
New-Item -Path "$M2\win-target\console" -ItemType Directory -Force | Out-Null
Copy-Item -LiteralPath "$M2\win-target\release\conwu.exe" -Destination "$M2\win-target\console\conwu.exe"
cargo build --manifest-path rust/Cargo.toml --workspace --release --features production,local-install --locked --offline -j1
if ($LASTEXITCODE) { throw '托盘版构建失败' }
cargo build --manifest-path transport/phantun/Cargo.toml --workspace --release --locked --offline -j1
```

Linux 的 `M2` 采用同一目录的 WSL 绝对路径。静态目标需通过 ELF 依赖检查。

```sh
set -eu
export CARGO_HOME="$M2/linux-cargo-home" CARGO_TARGET_DIR="$M2/linux-target" TMPDIR="$M2/linux-tmp"
export CC_x86_64_unknown_linux_musl=musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
export RUSTFLAGS='-C target-feature=+crt-static -C link-self-contained=yes'
export CONWU_LINK_NO_MMAP=1
cargo build --manifest-path rust/Cargo.toml --workspace --release --target x86_64-unknown-linux-musl --features production,local-install --locked --offline -j1
cargo build --manifest-path transport/phantun/Cargo.toml --workspace --release --target x86_64-unknown-linux-musl --locked --offline -j1
```

验收使用上述正式程序。核对源码已提交且工作树干净，`release` 目录尚不存在后，在 Windows 执行打包。脚本检查架构、子系统、发行功能标记、驱动摘要、包内权限与解压后内容。不会安装驱动、调用安装器或发布到远端。

```powershell
python -B rust/package-conwutun.py --artifacts "$M2" --dependency-root "$DependencyRoot" --distro "$Distro"
```

## 双端高负载的建表前保护

`moving-25`、`moving-50`、`moving-race` 与 `moving-closed` 同时有两端背景分配。每个隔离网关保留原有 64 次/秒、突发 64 的分配限速。在连接跟踪之前，按发往实验对端的 SYN 逐包计数，含重传在内最多放行 248 个，其余在建表前丢弃。留给竞争源最多 6 个同时在途请求，再留 2 个位置给控制连接。该分配依据是两端取得六点回执后才可能发出候选。独立记录防火墙收到的首包、放行数、丢弃数、转换后计数和全网关 TCP `UNREPLIED` 采样。未完成首个交互的连接不能用累计分配数代替。这里的限额只对一次性实验网关生效，不要求用户修改路由器。

每端每秒 50 次是竞争源计划速率。背景流和连续 17 ms 候选持续叠加时，理想总速率近 109 次/秒，约 1.43 秒就能耗尽初始的 64 个令牌。实验用连接分配计数估算剩余量。低于 32 时，或历史待回复峰值达到 216 时，暂停背景新建连接。每次放行许可最多 200 ms，过期后跳过，不在恢复时补发。保留原候选节拍与网关硬限制。用 `loads[].offered`、`paused`、`offered_hz` 和 `actual_hz` 核验整个观测期间的计划量与实际量。两臂采用相同保护策略，实际速率可能不同。发生拦截时应单列受影响试次，即使另一臂成功，也不能直接据此推算同负载下预测算法的增益。详见[发布对照](../../../docs/rfcs/conwutun-protocol-design.md)。

## 独立复核　双端连续背景与相同建表限制

上一组在网关压力大时暂停背景连接。要分离这个干扰因素，另设 `moving-equal`，额外种子 7300–7347，采用同一套 M1、M2，限制两端网关各放行前 56 个对端 SYN。保留每秒 64 次、突发 64 的硬限制。背景发生器无暂停许可或跟随候选调整速率的逻辑，双端各计划每 20 ms 发起一次，最多 300 次。上限施加在实验网关，程序在未获回应时仍可能用满自身的发送预算。不能以此推断 256 个请求全部通过时的反事实结果。

先运行 `continuous.py` 核对离线模型。最小间隔为 17 ms 与 20 ms。假设一个闭区间内另有最多 16 次控制或观测分配，长度 t 毫秒的窗口内总需求按 `16 + min(q, 1+floor(t/17)) + 1+floor(t/20)` 估计。计算相对于 `64+0.064t` 的最小余量，在 8 的倍数中选择至少留 4 个令牌的最大 q。模型用于确定起始限制，实测还必须检查限速丢包和转换计数。终点是稳定完成交接与回显。两个版本逐端实际背景速率的中位数都要在 45 至 50.01 次/秒内，中位数之差不超过 1，且所有记录均未暂停。每对按种子比较，预先要求净增至少 8 对、双侧精确符号检验 p<0.05。单独报告受 56 个位置约束的次数。

```sh
python3 -B "$lab/continuous.py"
mkdir -p "$out/continuous"
# 每批 8 对。逐批确认空闲后将 first 依次设为 7300、7308、7316、7324、7332、7340
first=7300
python3 -B "$lab/matrix.py" --bin "$bin" --m1 "$BASELINE" --trials 8 --seed "$first" \
  --output "$out/continuous/continuous-$first" moving-equal
# 收齐后执行
python3 -B "$lab/continuous.py" --audit "$out/continuous"
```

## 补充配对实验　重复起流与空闲失联

本项独立于四张固定分母表。先不带参数运行 `sustain.py` 输出假设。两臂使用同一份正式 M2。普通模式每 100 ms 发起心跳、8 秒未收到有效回声判失联。开启预打洞的空闲路径每 10 秒发起心跳，到下次检查时若已连续 35 秒没有有效回声则结束本次会话。模型按每个心跳时钟点检查，假设回程时延为 40 ms。它描述传输循环的停留或退出，不依赖会话持有者重新发起协商。

D-Fast、D-Stealth 按种子奇偶交替。先核验 H、KK、同一会话和原 TUN，再关闭本次隔离协调器。六秒后在双方独立网关上同时丢弃发往对端的包。6200–6205 各丢弃 16 秒，6206 不丢包，6207 丢弃 44 秒。短中断包含第 10、20 秒两个低频心跳。若第 30 秒恢复有回声，预期只有低频模式保留原会话。长中断包含第 30 秒的心跳，两种模式均应在中断结束前因缺少认证回声而退出。显式传入有界运行时长以禁用自动重试，单独测量原会话。所有故障规则都位于匿名命名空间内，只覆盖实验对端。任何异常退出、授权次数增加或错误原因不符均使实验失败。

保留原会话的样本在第 44 秒发第一组六端口回显。统计随后 12 秒和再静默 11.2 秒的网关包数，再发第二组六端口回显，核验业务恢复、重新降频及第二次唤醒均沿用原映射和原网卡。每次结束复核网卡、抓包套接字、子进程、命名空间和规则集。以下为单对命令。依次取 `warm`、`warm-udp` 两个场景与 6200 至 6207 的组合，使用各自新的输出目录，运行前分别确认宿主空闲。收齐后审计工具会检查 16 对均存在，且二进制、种子与假设一致。

```sh
python3 -B "$lab/sustain.py"
mkdir -p "$out/sustain"
case_name=warm
seed=6200
python3 -B "$lab/sustain.py" --bin "$bin" --case "$case_name" --seed "$seed" \
  --output "$out/sustain/$case_name-$seed"
# 完成全部 16 对后执行
python3 -B "$lab/sustain.py" --audit "$out/sustain"
```

## 补充配对实验　紧凑随机块的剩余源端口

本项只改变同一已签目标上允许使用的本机源端口数。先运行 `python3 -B "$lab/compact.py"` 生成先验，不读实测结果。A 为每侧上限 240 的 M2，B 仅在纯 TCP IPv4 六点目录、首轮显式交互、没有移动预测、最大块宽不超过 256 且附加本机源端口全部合法时才允许 249。六个观测和一条控制占用七个位置。保留每块 `W−7` 的更低限制。并发待匹配上限 256，步进至少 17 ms，端口黑名单不变。双协议、增配 IPv6、重测、后台和预打洞没有新增名额。

假设 R256 块内无放回、独立均匀，六次观测后按最小对齐宽度 b 拟合。分配器用同一种子，两臂各自重新生成成员和计划。两个目标相同的概率为 `1/(b−6)`。设两臂的本机候选数为 n≤m，则 A 命中概率为 `n/250`。给定 A 命中，B 若选中同一目标则也命中，否则条件概率为 `(m−1)/249`。对最小块宽分布加权即可得到单侧的 A、B 与同时命中概率。双随机时分别取平方。该模型包括六点低估，不包括时限、丢包、非随机分配或认证失败。

预先固定 6400–6735 各跑 `delta reverse`，6800–7167 各跑 `r256`，合计 1040 对。奇偶交替先后顺序，每批不超过 16 对。两方向共享种子，按种子整组作双侧精确符号翻转，两组做 Holm 校正。保留条件为两组校正 p 均小于 0.05，前组完整交接率至少增加 2 个百分点，后组至少增加 4 个百分点，任一方向无净损失。每组共同成功样本的打开耗时配对差中位数不超过 +450 ms。还须通过原有全部安全、交接和清理检查，包括结果为失败的试次。禁止按部分结果提前结束或改种子。按以上模型的 10000 次模拟中，符号及收益两项联合检验的功效约为 91.05%，未把时延或门禁通过当作模拟结果。

每端每个批次只允许一个不同的对端端口。逐条复核双签 H 对应的计划、每侧实际发送、网关转换后的反向交点、Profile D 交接和完整回显。在原有对端表项计数之外，还采样含观测和控制的 TCP `UNREPLIED` 峰值。另报 NAT 首包规则的累计计数，它包括已经收到回复的控制、观测和收尾时重建的控制连接，不能直接当作并发待匹配数。以下为第一批与最后的总核验。A、B 都须为生产构建，目录不得混用。重复使用原输出路径会被拒绝。

```sh
mkdir -p "$out/compact"
python3 -B "$lab/matrix.py" --prior-m2 "$bin240" --bin "$bin249" \
  --output "$out/compact/compact-stride-6400" --seed 6400 --trials 8 --rounds 1 delta reverse
# 完成全部固定批次后
python3 -B "$lab/compact.py" --audit "$out/compact"
```

### 业务回显与中断留证

客户侧业务套接字使用隧道内地址。选择临时端口后、首次发包前，检查它至少为 1024 且避开两个受保护的管理端口 47990 和 48290。若内核分配了受保护端口，暂时持有该套接字，最多再申请两次。已发送的回显超时不会自动重试。失败时区分没有建立通道、通道瞬态关闭、已就绪但回显未完成三种情况。后者在 `opening.json` 留下打开阶段的计数，不能当作完整的 `result.json`。

`compact.py --audit` 要求每个固定单元都有完整记录。若另有因夹具中断而缺少计数的首次执行，应按原始日志另核算首次交接率，将未完成回显的单元计为失败，不能用补测覆盖首次结论或推算缺失的网关数值。本次种子 7049 的确切统计方法和两种结果见 [CT-001 第 10.7 节](../../../docs/rfcs/conwutun-protocol-design.md)。

## 大块低频路径在协调器退出后的复用

对 `stress.json` 已固定的三组不等宽预打洞共 96 对，额外核验每个实际命中样本。两臂都在双方各自报告 READY 后、开始空闲计时前关闭本次试验启动的协调器，并确认其进程正常退出。静默至少 11.2 秒，要求两端均有保活且 B 侧每端少于 15 个外发包，再进行与原设计相同的六端口满长回显、同一会话及网关映射检查。这个步骤不改变开通策略或种子。没有命中的试次保留在原分母，不为增加成功数追加运行。预期是已认证的直接承载在空闲期至少发送一次心跳，后续回显不需要新 H。若任何已就绪样本需要控制面转送才能继续，或出现额外候选授权，则不满足该条件。
