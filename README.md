# SZU 网络守护（Windows / macOS 通用）

深大校园网断线自动重连工具。单一代码库支持 macOS 与 Windows：业务逻辑共享，
平台差异收敛在适配层，运行时按系统自动分派（架构详见 `CROSSPLATFORM_PLAN.md`）。

轻量、安静地守护你的校园网连接：驻留在系统托盘 / 菜单栏，检测公共互联网，
掉线后按需重新完成校园网认证（深澜 SRun / ePortal）。**Wi-Fi 有 IP、校内网页
可达或门户返回认证成功，都不会单独被当成互联网恢复。**

## 下载使用（推荐）

### 方式一：下载 ZIP

1. 点击本页面绿色的 **Code** → **Download ZIP**，解压到任意文件夹
   （或者 `git clone https://github.com/HuangLM03/SZUReconnectingNetWork.git`）
2. 安装 [Python 3.10+](https://www.python.org/downloads/)（保持默认勾选即可，
   会自动带上 tkinter 并加入 PATH）
3. 双击 **`启动.command`**（macOS）或 **`启动.bat`**（Windows）：
   脚本会自动安装依赖并在托盘 / 菜单栏启动守护
4. 首次启动会自动弹出设置窗口，填入校园网账号密码即可

首次运行的常见提示（只出现一次）：

- macOS 若提示「来自身份不明的开发者」：右键 `启动.command` → 「打开」→ 再点「打开」
- Windows 若弹出 SmartScreen「已保护你的电脑」：点「更多信息」→「仍要运行」
- 首次安装依赖需要联网；之后日常使用可勾选「开机自动启动」

> 注意：请只从本仓库下载。这个工具需要你的校园网密码，二道贩子的副本可能被改过。

### 方式二：命令行

```bash
python3 -m pip install -r requirements.txt

# 启动托盘 / 菜单栏守护（首次会自动弹出设置窗口）
python3 main.py

# 仅检测，不做认证：输出整体、物理直连和系统应用路径的逐探针诊断
python3 main.py --detect

# 完整执行一轮「检测 + 按需认证 + 公网复查」
python3 main.py --check
```

`--detect` 只读，按优先级验证已有地址的接口，不登录、不调整网络或 VPN。
`--check` 会执行与后台监控相同的一轮恢复，可能重连网卡或切换系统出口，请勿和后台守护同时运行。
两者均以 JSON 输出结果；`link`、`interface` 表示已确认的链路，不是正在尝试的目标。

## 功能

- **双区域认证**：教学 / 办公区（深澜 SRun，`net.szu.edu.cn`）与宿舍区
  （ePortal），支持自动尝试；仅门户不可用时才尝试另一区域，明确拒绝不盲目重试
- **严格公网检测**：使用 Apple 固定成功页、百度首页和淘宝首页三个 HTTPS 探针；
  至少两个独立目标通过原主机 TLS、来源和响应内容校验才判定在线
- **双路径诊断**：分别检测绑定物理网卡的直连路径，以及应用实际使用的
  系统路由 / 代理 / TUN 路径，不再把某一个路径的可达性冒充设备整体恢复
- **强制直连**：macOS `IP_BOUND_IF` / Windows `IP_UNICAST_IF` 加源地址绑定；
  直连 DNS 只决定 TCP 目标，HTTPS 始终保留原域名的 SNI 和证书校验
- **Wi-Fi 链路自动重连**：接口没有 IPv4 时重新加入配置的 SSID；有 IP 不抢网络。
  重连或接口重置后，仍必须重新通过公网验证才可能变绿
- **有线 > Wi-Fi > 离线**：开启「强制直连」后，校园有线不能上公网就试 Wi-Fi，
  不需要先拔网线。Wi-Fi 正常时也会复查有线；有线通过验证后优先切回。
  在设置中填入 `SZU_WLAN` 等受管 SSID，才能在 Wi-Fi 关闭或未关联时自动加入。
- **Shadowrocket 暂停 / 恢复（可选，默认关闭）**：仅 macOS；断网后先暂时关闭
  Shadowrocket，在 VPN 关闭的状态下恢复校园网，校园网恢复后再重新开启并复测，
  避免它的代理 / TUN / DNS 状态干扰重连与判定
- **托盘 / 菜单栏常驻**：🟢 最近验证在线 / 🟡 检测中或受限 / 🟠 恢复中 /
  🔴 离线 / ⚪️ 停止。菜单显示上次健康结论的时间与延迟
- **安全凭据**：macOS 钥匙串 / Windows DPAPI，配置文件不落盘明文密码
- **开机自启**：macOS LaunchAgent，Windows 注册表 Run 键
- **本地日志**：逐探针、逐路径、接口、源 IP、目标 IP 和认证客户端 IP 诊断；
  不记录密码、challenge 或加密认证数据；按天保存并清理 7 天前日志
- **设置即时生效**：保存后由新监控代次接管，不沿用旧线程的停止事件或状态

## 环境要求

- macOS 13+（在 macOS 15 上开发验证）或 Windows 10+
- Python 3.10+（含 tkinter；python.org 官方安装包 / Anaconda 均可）
- requests 2.32+、urllib3 2.2+；其余依赖由启动脚本或 requirements 自动安装

## 状态语义：什么才算“互联网恢复”

以下四件事彼此独立，不能互相替代：

1. **链路**：Wi-Fi 已关联、接口获得 IPv4
2. **认证**：校园门户明确接受本次认证请求
3. **物理直连公网**：绑定物理接口的至少两个 HTTPS 探针严格通过
4. **系统应用公网**：系统代理 / TUN 路径的至少两个 HTTPS 探针严格通过

启用强制直连时，只有第 3、4 项都为在线，整体才是 🟢。
关闭强制直连时，只按系统应用路径判断整体是否在线。

- **仅校内网 / 认证成功**：不会显示为互联网恢复
- **直连通、系统代理 / TUN 不通**：🟡 受限，提示检查代理/TUN，不重复认证或重置 Wi-Fi
- **系统路径通、物理直连不通**：🟡 受限，不宣称校园物理链路恢复
- **只有一个公网探针通过**：🟡 受限，证据不足以宣称完全恢复
- **全部收到拦截/错误响应**：🔴 离线
- **全部超时或无法取得可信证据**：🔴 状态未知，仍不显示绿色

等待期间颜色表示**上次结论**，不是实时保证；菜单会显示该结论的实际检测时间。
周期等待中守护每 2 秒只读比较物理网卡/IP 指纹，断链或换 IP 会立即唤醒重新检测，
不必等完整间隔；也可点击「立即检测」主动刷新。恢复通知只在本轮或前一轮明确失败后、
新一轮严格验证整体在线时发送。

### 探针为什么不再使用旧实现

旧版使用明文微软 NCSI 和“百度页面回显随机 token”判断成功，直连时还把
HTTPS 主机改写成 IP 并关闭证书校验。这些逻辑可能把门户拦截、错误 DNS、
重定向或回显页面误认为公网成功，已完整删除。

新探针要求：原 HTTPS 主机、默认 CA 和证书主机名校验、禁止重定向、限定状态码、
内容类型与正文语义；公共连接拒绝私网、回环、fake-IP 等目标。
探针通过证明检测当时有严格验证的公共互联网通路，不承诺任意外网站点永远可用。

## 3.0 的选路和恢复

开启「强制直连」后，启动、定时检查、手动检查都遵循 **可用的校园有线 > 可用的校园 Wi-Fi > 离线**。每一轮都从有线开始，不读取旧版 `link-state.json`，Wi-Fi 在线也不会把守护锁在无线接口上。

| 实际情况 | 动作 |
|---|---|
| 网线已插且有校园 IPv4 | 先验证有线；不通时才按需认证。已经认证但仍不通、或直连无法建立时，限频重建一次有线服务，仍不通即试 Wi-Fi。 |
| 网线已插但无地址 | 给 DHCP 获取地址的机会；必要时只重启该有线服务。拿不到可用地址就跳过有线登录。 |
| 网线未插或不能上网 | 若 Wi-Fi 已有校园地址，独立检查和登录；否则按配置开启 Wi-Fi，加入已保存的 SSID，验证获得的地址后再认证。 |
| 两条都不可用 | 不记录虚假的成功出口，短间隔重查；网卡变化时提前唤醒。 |
| Wi-Fi 工作时有线恢复 | 即使原 IP 没变，也重新检测有线；验证成功后优先交给有线。无需关掉 Wi-Fi。 |

- 每个候选都固定**接口名和源 IPv4**。检测、直连 DNS、门户和认证后复测不能漂移到另一张卡。切换后不沿用上一张卡的登录结果。即使系统路径通过，某张物理网卡也必须独立通过验证。
- 校园地址范围按 `172.28/16`、`172.30/16`、`172.31/16` 识别。获取 IP 是链路证据，不是登录成功或互联网在线的证据。重新获取地址时允许 DHCP 分配原来的 IP。
- SSID 留空不自动加入 Wi-Fi。网络需要密码时请先手动连接一次让系统保存。不会强制抢占已识别的其他 SSID 或对手机热点提交校园凭据。macOS 可能隐藏 SSID。
- 关闭强制直连时沿用系统路径模式，不管理双网卡优先级。

### 检测和登录的频率不同

等待时每 2 秒读取一次物理连接和 IPv4 变化。每轮结束后，有线在线最多等待 90 秒、Wi-Fi 在线最多 30 秒、离线或受限最多 15 秒再检查；配置的检测间隔是上限。以上是等待时间，不包括 DHCP、认证、探测耗时。

没有具体原因的 `Authentication failed, but no error message is returned.`、BAS 超时等不等于密码错误。当前出口遇到这类失败时允许检查备用链路，限制相同接口和地址的重复登录。明确的密码错误、账户锁定或套餐到期则暂停该账号的登录 30 分钟，不换卡重复提交；仍检查已有公网连接。没有物理地址时不先等待整套公网请求超时。

### macOS 系统出口

脚本绑定网卡只影响自身请求。守护还读取 macOS 的默认接口；VPN 接管系统路由时，`scutil --nwi` 的首个物理接口只作为提示，不作为改写服务顺序的依据。

目标直连已通过而系统仍优先走另一条受管网络时，守护才尝试交换有线和 Wi-Fi 在网络服务顺序中的位置。不会禁用备用接口来强迫切换。只调整这两个槽位，不改变其他服务的相对顺序。`route-order.json` 记录本次调整，用于回切和重启后的安全还原。检测到手动修改、服务不明或权限不足时不强行覆盖，不调用 sudo。检查调整后的实际出口，必要时回滚；不能接管时仍会检查可用的备用链路，不能验证出口时不宣布切换成功。

### Shadowrocket 暂停与恢复

macOS 同时启用「强制直连」和 Shadowrocket 联动后：

1. 只读检查不主动开关隧道。需要登录、重建链路或调整出口时，先确认 Shadowrocket 已断开；未确认就不继续改网。经过隧道的现有连接（包括远程桌面）可能中断。
2. 一轮只做一次暂停和恢复。VPN 原本未连接就不代开；守护发出成功的停止请求后，用 `vpn-restore.pending` 记录应当恢复的配置。两路均失败时保留恢复责任，等待校园网恢复；若账号已被明确拒绝则尝试补开，不再盲目提交凭据。
3. 直连通过但系统没有默认网络时，限频尝试关闭 macOS 卡住的门户登录助手，再核对系统出口。恢复原 VPN 后等 5 秒再做完整复测；仅系统路径异常时不重复登录校园网，隧道重开后仍失败则 30 分钟内不反复开关。

## 跨平台架构

```
入口 main.py / settings_window.py（tkinter 双平台）
  └─ service.py 共享服务（监控生命周期 / 设置子进程 / 通知 / 日志）
       ├─ macOS：menubar.py（rumps）
       └─ Windows：wintray.py（pystray）
业务核心：monitor.py（调度） / recovery.py（候选验证与交接） / network.py / connectivity.py / srun.py / models.py
平台适配层（sys.platform 分派）：
  direct_network.py  网卡、严格 DNS、接口钉定、保留 TLS 主机名的直连连接池
  storage.py         凭据保护（钥匙串 ↔ DPAPI）
  startup.py         开机自启（LaunchAgent ↔ 注册表 Run 键）
  links.py           有线、无线物理链路与地址快照
  wifi.py            Wi-Fi 链路恢复（networksetup ↔ netsh wlan）
  wired.py           按设备定向恢复有线服务（networksetup ↔ netsh interface）
  vpn.py             macOS Shadowrocket NetworkExtension 关闭 / 开启与状态确认
  system_network.py  macOS 默认物理出口、可逆服务顺序调整和门户窗口处理
  safety.py          测试进程拒绝执行会改变真实网络状态的命令
```

配置目录：macOS `~/Library/Application Support/SZUNetworkGuardian/`；
Windows `%LOCALAPPDATA%\SZUNetworkGuardian\`（可用 `SZU_GUARDIAN_DATA_DIR` 覆盖）。
配置里的 `password_scheme` 标记保护方案，跨系统拷贝配置时会要求重新输入密码。

## 凭据保护说明

- macOS：登录钥匙串（服务名 `com.szu.network-guardian`，账户名 `szu-guardian`）；
  密码以 base64(UTF-8) 存储，以兼容任意 Unicode 和前导 `-` 密码
- Windows：DPAPI（CryptProtectData）按当前用户加密，密文存于 `password_dpapi` 字段
- ePortal 协议地址本身为 HTTP，提交凭据仅限明确的校园门户地址；公共互联网
  探针与校园门户使用完全隔离的连接池，公共探针绝不复用门户的安全策略

## 测试

```bash
python3 -m pytest tests/ -q
```

测试使用独立的有线和 Wi-Fi 客户端、模拟时钟及系统命令返回值，覆盖双向切换、同 IP 重插、离线恢复、认证限频、网卡漂移、VPN 归属、出口调整失败和安全回滚，以及 TLS、DNS、协议、线程生命周期和通知。`tests/conftest.py` 拦截外部进程、真实套接字连接和 HTTP 请求。测试不调用真实门户登录，不通过断开 VPN 或网卡来制造故障。

真实环境可用 `python3 main.py --detect` 只读检查。真实断线后的切换以当次日志为准。

## 已知限制

- 认证需要身处校园网内；宿舍区 `172.30.255.42` 仅校园网可达
- 系统通知需在系统设置中允许 Python / 终端发送通知
- 尚未提供独立 .app / .exe 安装包
- **Windows 侧尚未实机验证**：GetAdaptersAddresses、注册表、netsh、pystray
  尚未做实机联测。Windows 枚举器目前只能看见已获取可用 IPv4 的网卡；无地址网卡的自动恢复和系统服务优先级调整以 macOS 为准。
- 公共探针无法证明所有网站和所有应用永久可用；若显示 🟡，请按日志中的
  direct/system 路径诊断检查代理、TUN 或校园网，而不是只看认证是否成功
- 「关闭卡住的门户登录窗口」依据的是 macOS 系统日志中用户手动关闭窗口的行为；
  由脚本关闭后的效果尚待真实故障验证；仍无默认出口时请手动检查系统登录窗口
- 网线优先目前按「已知校园网段 + 链路状态」判断；如果学校更换宿舍有线地址段，
  需要同步更新 `direct_network.py` 的 `PREFERRED_CAMPUS_NETWORK`，
  否则新地址不会被当成可自动认证的校园网

## 许可与致谢

SRun 协议实现源自 MIT 许可的
[Sleepstars/SZU-login](https://github.com/Sleepstars/SZU-login) 与
[vidar-team/srun-login](https://github.com/vidar-team/srun-login)；
项目结构参考 MIT 许可的 [ackness/szu-autoconnect](https://github.com/ackness/szu-autoconnect)
与上游 [Georgeupup/szu-network-guardian](https://github.com/Georgeupup/szu-network-guardian)。
详见 `THIRD_PARTY_NOTICES.md`。
