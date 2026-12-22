# ConWU

> **M2 零中继直连分支**扩展了 M1 的第四种承载 `conwutun`。自建协调器负责签名信令与 TCP、UDP 独立观测，媒体由两端直送。本地便携包 `1.6.3-M2` 的配置见 [M2 部署与双机实网验收手册](docs/conwutun-m2-desktop.md)，适用拓扑和实测限制见 [CT-001](docs/rfcs/conwutun-protocol-design.md)。下方的发行链接、安装说明与直连码流程适用于原有承载。

1.6.3 改进了 Phantun、Mimic 和纯 TCP 的双机直连、断线恢复与切网。Windows 的 Projection 集成同窗串流、键鼠操作、双向文件互传和文本剪贴板同步。

ConWU 在两台设备间建立直连通道，可通过 Phantun、Mimic 或纯 TCP 承载远程串流。当前正式版为 1.6.3，支持 Windows 和 Linux。

首次连接只需分享 16 位直连码，由主机批准。从机会自动获取网络设置，之后继续发现和更新入口。

[下载最新版](https://github.com/MrSGSA/ConWU/releases/latest) · [Gitee 镜像](https://gitee.com/space4sgsa/ConWU/releases) · [版本说明](docs/releases/1.6.3.md) · [使用文档](docs/README.md)

| 系统 | 下载与安装 |
| --- | --- |
| Windows x64 | 下载 Release 中的 `.msi`，安装后从托盘打开 WebUI |
| Linux x86_64 | 下载静态 musl `.tar.gz`，解压后执行 `sudo ./install.sh`；安装需要 Python 3 与 systemd，提供 WebUI 和 CLI |

Android 从机仍处于旧版预览阶段。 [Android 测试版说明](docs/Android使用.md)

## 怎么连接

1. 主机打开“创建网络”，填写名称和网络设置，生成直连码。
2. 另一台设备在“加入网络”输入直连码，核对双方校验码，由主机批准。TCP STUN 列表在创建网络时配置，获批后随网络设置交付。
3. 直连成功后，Windows 上可在 ConWU 左上角切换到 Projection，选择设备并点击「串流」。使用独立串流软件时，可以填写对方的虚拟 IP。

直连码显示为 `XXXX-XXXX-XXXX-XXXX`，不区分大小写，有效五分钟。

## 选哪种入口

- **自主打洞**：新网络默认使用 PKARR 自动发现，也可选用协调服务器或仅直连码。选用协调时，在网络设置中填写已部署 ConWU 的 HTTPS 地址，由协调器交换候选地址和同步两端探测。业务由两台设备直接传输。
- **已有入口**：填写公网地址、路由器转发、第三方工具打通的地址或 HTTPS/TXT 订阅。后续自动查询保存的订阅；静态地址（非订阅可自主更新的地址）变化时需要重新生成直连码并填写。多主机订阅可用 `#streamlink1` 等标签区分不同主机的地址（如streamlink1=xxx.xxx.xxx.xx1 streamlink2=xxx.xxx.xxx.xx2）。

每个网络一主一从、通道双向。同一设备可以同时创建和加入多个网络.

加入的网络可以“断开连接／重新连接”：保留身份与必要的入口同步，恢复时无需配对。左侧“退出网络”永久删除本机记录，并通知主机清除本设备的从机信息；主机离线时自动重试通知。

## 功能说明

实际效果取决于两端 NAT 和实际限速策略，ConWU 不保证所有网络都能打通，也很难保证在复杂的限速策略下都有用。

新网络默认使用 Phantun，也可选择 Mimic 或纯 TCP。旧版退役协议的网络需要重新创建。

自主打洞优先尝试短期 UPnP 映射，处理外部端口占用与续租；端口设置中可选 PCP／NAT-PMP 后备。已有入口模式不申请映射或启动另一套打洞。路由器的 NAT1 等功能仍由用户设置，网关授权或 STUN 候选均需对端认证验证。

自主入口可复用网关映射；使用协调辅助时，从所选协议实际持有的源端口观察候选并安排探测。生成直连码时会显示入口准备阶段、耗时和失败原因，失败不会删除当前网络。多网络可分别选择、生成和复制直连码，设置错误显示在当前浮窗。Windows／Linux 设置页支持更新检测，Linux 也可运行 `conwu update check`。

Windows 左侧“UU远程”提供默认关闭的接管开关。已有 ConWU 网络直连后，开启接管并重新连接 UU 会话（成功后UU远程统计信息会显示UDP LAN），软件自动匹配已直连网络；主从机只需一端开启或两端均开启本功能；

纯 TCP 提供可选的“按流分离连接”，在网络设置的“连接方式”中开启。不同流使用独立连接，同一流保持顺序；不增加网络或重新配对，对端不支持时使用单连接。默认关闭。



## 开发与许可

主程序使用 Rust，构建与迁移见 [Rust 说明](rust/README.md)和[开发说明](docs/开发说明.md)。Android 预览保留 .NET 客户端和所用的共享核心。旧版 Windows 与 Linux 的 .NET 实现可在 [v1.4.5 源码](https://github.com/MrSGSA/ConWU/tree/v1.4.5)查阅。网络模型与后续方向见[产品与架构](docs/产品与架构.md)和[后续计划](docs/后续计划.md)。

主程序使用 [MIT 许可证](LICENSE)。Mimic 原生进程使用 GPL-2.0-only，其源码和构建依赖随包提供；其他第三方组件遵循各自许可证。
