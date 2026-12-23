# ConWU

ConWU是一款专注于在TCP环境下，利用phantun，mimic，TCP协议来进行组网与串流的开源工具，并提供高成功率的打洞功能，以便用户在UDP QoS严重的情况下仍可以高码率串流。

当前支持Windows端与Linux端，正在开发安卓端。

用户可以复用已有入口（公网地址，第三方打洞地址等）直接组网，也可以经由ConWU本身的打洞功能（目前支持到NAT3-可预测NAT4以及热点）进行打洞组网。

**1.6.4.1 更新了 Windows Projection。** 在设备旁开始串流，窗口会按画面比例缩放。按 `Ctrl+Alt+Shift+Z` 释放键鼠，即可展开控制栏、拖动性能统计或互传文件。点击侧栏底部的键盘图标即可修改快捷键，支持单键。窗口和全屏下捕获鼠标时，Win、Alt+Tab 等系统快捷键都交给对机。旧版更新器只识别三段版本号，请直接下载本次安装包升级。

**第四种承载 `conwutun`** 现在可以在新建网络时选择自主打洞或已有入口，再选择快速或隐蔽。两档均使用 TCP 格式的独立数据报。桌面组网采用直连码和双方校验码确认，沿用已有入口、端口和虚拟 IP 设置。协调器只处理信令和观测，媒体由双端直送。原有网络继续使用原来的承载和设置。详见 [双机部署手册](docs/conwutun-m2-desktop.md) 和 [协议与实测边界](docs/rfcs/conwutun-protocol-design.md)。

[下载最新版](https://github.com/MrSGSA/ConWU/releases/latest) · [Gitee 镜像](https://gitee.com/space4sgsa/ConWU/releases) · [版本说明](docs/releases/1.6.4.1.md) · [使用文档](docs/README.md)

| 系统 | 下载与安装 |
| --- | --- |
| Windows x64 | 下载 Release 中的 `.msi`，安装后从托盘打开 WebUI |
| Linux x86_64 | 下载静态 musl 包 `ConWU-1.6.4.1-linux-x64.tar.gz`，解压后执行 `sudo ./install.sh`。安装需要 Python 3 与 systemd，提供 WebUI 和 CLI |

## 原有三种承载怎么连接

1. 主机打开“创建网络”，填写名称和网络设置，生成直连码。（直连码显示为 `XXXX-XXXX-XXXX-XXXX`，不区分大小写，有效五分钟。）
2. 另一台设备在“加入网络”输入直连码，核对双方校验码，由主机批准。
3. 直连成功后，Windows 上可在 ConWU 左上角切换到 Projection，选择设备并点击「开始」。使用独立串流软件时，可以填写对方的虚拟 IP。

## 选哪种入口

- **自主打洞**：新网络默认使用协调服务器进行打洞，也可选用PKARR或仅直连码。选用协调时，在网络设置中填写已部署 ConWU 的 HTTPS 地址或公共地址，由协调器交换候选地址和同步两端探测。业务由两台设备直接P2P传输。
- **已有入口**：填写公网地址、路由器转发、第三方工具打通的地址或 HTTPS/TXT 订阅。后续自动查询保存的订阅；动态地址（非订阅可自主更新的地址）变化时需要重新生成直连码并填写。多主机订阅可用 `#conwu1` 等标签区分不同主机的地址（如conwu1=xxx.xxx.xxx.xx1 conwu2=xxx.xxx.xxx.xx2）。

每个网络一主一从、通道双向。同一设备可以同时创建和加入多个网络.

公共协调服务器 https://server.conwu.top 可用于桌面直连码组网。独立 `conwutun` 工具的签名协调模式需要独立的观测服务、成员文件和 Owner 公钥。

加入的网络可以“断开连接／重新连接”.
左侧“退出网络”永久删除本机记录，并通知主机清除本设备的从机信息.
主机离线时自动重试通知。

## 功能说明

实际效果取决于两端 NAT 和实际限速策略，ConWU 不保证所有网络都能打通，也很难保证在复杂的限速策略下都有用。

新网络默认使用 Phantun，也可选择 Mimic、纯 TCP 或 Conwutun。旧版退役协议的网络需要重新创建。

Windows／Linux 设置页支持更新检测，Linux 也可运行 `conwu update check`。

Windows 左侧“UU远程”提供默认关闭的接管开关。已有 ConWU 网络直连后，开启接管并重新连接 UU 会话（成功后UU远程统计信息会显示UDP LAN），软件自动匹配已直连网络；主从机只需一端开启或两端均开启本功能；

纯 TCP 提供可选的“按流分离连接”，在网络设置的“连接方式”中开启。不同流使用独立连接，同一流保持顺序；不增加网络或重新配对，对端不支持时使用单连接。默认关闭。

## 开发与许可

主程序使用 Rust，构建与迁移见 [Rust 说明](rust/README.md)和[开发说明](docs/开发说明.md)。Android 预览保留 .NET 客户端和所用的共享核心。旧版 Windows 与 Linux 的 .NET 实现可在 [v1.4.5 源码](https://github.com/MrSGSA/ConWU/tree/v1.4.5)查阅。网络模型与后续方向见[产品与架构](docs/产品与架构.md)和[后续计划](docs/后续计划.md)。

主程序使用 [MIT 许可证](LICENSE)。Mimic 原生进程使用 GPL-2.0-only，其源码和构建依赖随包提供；其他第三方组件遵循各自许可证。
