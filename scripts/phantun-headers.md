# Windows 双端 Phantun 首配包头对账

两台机器使用同一份 `phantun-headers.py`，需要 Python 3.9+、Npcap 和允许打开物理网卡的权限。脚本按对端公网 IPv4 和 TCP STUN 观测器的 IPv4:3478 过滤。它校验两条路由使用同一块物理网卡，在该卡上非混杂抓取最多 54 字节，保存方向、时间、端口、TCP 标志以及 SYN 序号是否为零。输出 JSON 省略 IP、序号、令牌和载荷。全程不写 pcap，不调整网卡、路由或服务。

## 在热点上采集一次

保持本次 IPv4 热点拓扑。两台 Windows 机器都在脚本所在目录打开管理员 PowerShell。若继续使用上一轮的热点出口，可直接沿用本机最近一次同角色 Phantun 首配所记录的对端和观测器。命令会显示采用的地址，抓取选定物理网卡上的包头。

笔记本建网端运行

```powershell
py -3 -B .\phantun-headers.py capture --role host --last-round --seconds 180 --out "host-$(Get-Date -Format yyyyMMdd-HHmmss).json"
```

台式机加入端运行

```powershell
py -3 -B .\phantun-headers.py capture --role guest --last-round --seconds 180 --out "guest-$(Get-Date -Format yyyyMMdd-HHmmss).json"
```

两边都显示“已就绪”后发起一次申请。看到“已保存轮次”后可结束。采第二次时在两端重新运行同一条命令，输出文件名自动区分。将同一完整 round ID 的两份 JSON 配对。若热点重连或公网地址变化，请按下文显式输入当前地址。对账时 `senderFilterCheck` 和 `receiverFilterCheck` 的 `peer`、`observer` 均应为 true；false 表示与本轮日志不符，null 表示缺少核验依据。

将脚本放到两端的工作目录，在各自的 PowerShell 里执行下面同一段命令。笔记本输入 `host`，台式机输入 `guest`。对端公网 IPv4 取对方在**本次热点出口**的 STUN 映射，观测器 IP 取本机配对观测器的实际 IPv4。请在两端均显示“已就绪”后申请加入一次。

```powershell
$role = Read-Host '本机角色 host 或 guest'
$peer = Read-Host '对端本次公网 IPv4'
$observer = Read-Host '本机本次 TCP STUN 观测器 IPv4'
$outputFile = Join-Path $PWD "$role.json"
py -3 -B .\phantun-headers.py capture --role $role --peer $peer --observer $observer --out $outputFile
```

默认从就绪起最多等 90 秒。两端根据本机新产生的首配日志选取第一轮。加入端到本轮摘要结束，主机到下一轮开始或本轮 33 秒上限。脚本关掉抓包句柄后最多再等 75 秒，收取同轮延迟落盘的工作器汇总。保留退出窗口中的脚本即可，无须保持失败房间。已有输出文件不会被覆盖。只想预检物理路由和 BPF 编译时，在命令末加 `--check`。

把两份 JSON 放到同一目录后运行下列命令。

```powershell
py -3 -B .\phantun-headers.py compare .\host.json .\guest.json
```

## 看三个结果

1. **是否到达物理网卡。** 在 `hostToGuest` 对照笔记本的 `outgoingInitialPhantunSynFromRoundPorts` 与台式机的 `inbound`。前者统计从本轮本地端口发出、flags 为 2 且初始序号为零的 SYN，包括重传。在入站表找相同特征 `initialPhantunShape=true`，再结合端口和时窗排除同一对端 IP 上其他连接。SYN+ACK 为 18，RST 位为 4。反方向看 `guestToHost`。先检查两侧 `captureLoss`、`receiverStunHeaders` 及物理出口。收方未见包，只能定位到两处观测点之间。网卡卸载、VLAN 或较长 IP 选项导致 54 字节内看不到 TCP 标志时，按采集不完整处理。
2. **端口偏差。** 接收 NIC 上的 `publicSource` 是对端实际映射后的源端口，`localDestination` 是入站转换后的本地端口。对照同一 attempt 的 `senderForecasts` 和接收端收到的 `expectedPorts`，`closestDelta` 为实际源端口减最近候选。接收端处于 burst 时单列 `matchesRegistered`。历史的 +342 是两个 STUN 锚点之差，复测时看 `anchorDelta`，与映射偏差分别核对。如果接收端没有包，从发送方笔记本网卡只能看到热点转换前的端口。
3. **为什么工作器仍报零。** 用 `destinationInRound` 检查入站目的端口，再看对应四元组的 `priorReverseSynMs` 和 `firstMs`。目的端口偏离、回应到达过早、源端口落在全部已拨候选之外，分别指向不同环节。Phantun Windows 客户端的过滤器限定对端 IP 和源端口，监听模式主要限定本地目的端口，并可限制对端 IP。工作器的 `response/rst` 计数发生在主动连接读到并解析报文后。一个走被动接收分支的 SYN 可以出现在物理网卡上，同时主动计数仍为零。若正确的反向四元组在有效握手窗内已出现而计数为零，两份包头只能把问题缩小到 NIC 与工作器之间，不能单独区分 WinDivert 过滤、队列丢弃或工作器生命周期。工作器汇总缺失在报告中显示为 null。

两份文件必须有相同的完整 round ID。对账按各端本地轮次起点和 attempt 标记归类，临近角色切换的包需结合两份原始 JSON 检查。两端时钟存在偏差时，请勿用绝对毫秒差推断单向时延。

在台式机入站表中看到与笔记本本轮对应的 SYN 时，可直接读取该包到达台式机的公网源端口，并核对 `matchesRegistered`。若源端口等于本次登记端口（历史样本为 50590），且台式机同一四元组有反向回复，可进一步查看笔记本网卡有无对应入站。若只有笔记本出站而台式机没有匹配入站，真实公网源端口仍未知。两端网卡看不到手机热点或运营商 NAT 的出口，此时无法单独判定热点丢弃、上游过滤、出口 IP 变化或 ECMP。端口与 STUN 观测不同可作为目标相关映射的线索，确认 ECMP 还需要独立的多目标或路径观测。
