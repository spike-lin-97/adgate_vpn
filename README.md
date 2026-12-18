# AdGate VPN

**AdGate 是一个支持 Active Directory 认证的自托管网络网关。** 管理员可以在同一套 Web 后台配置 OpenVPN、SOCKS5、SOCKS5H 和 HTTP 代理，查看在线用户、近 7 天的收发流量和服务器负载。没有域控时，可以用本地账户完成联调。

[GitHub](https://github.com/spike-lin-97/adgate_vpn) · [Gitee](https://gitee.com/lin-gouhi/adgate_vpn) · [安全说明](SECURITY.md) · [MIT 许可证](LICENSE)

| 接入方式 | 默认容器端口 | 适用场景 |
| --- | --- | --- |
| OpenVPN | UDP 1194 | 让整台设备按服务端下发的 IPv4 路由访问资源 |
| SOCKS5 | TCP 1080 | 支持代理的应用按需转发 TCP 连接 |
| SOCKS5H | TCP 1081 | 应用将域名交给网关，由指定 DNS 或出口网卡的 DNS 解析。需在后台开启 |
| HTTP | TCP 8088 | 普通 HTTP 转发和 HTTPS CONNECT 隧道 |
| Web | TCP 8000 | 管理后台、可选接入门户和健康检查 |

## 用 Docker Compose 启动

准备一台有 Docker Engine、Compose v2 和 TUN 设备的 Linux 主机。OpenVPN 容器需要 `NET_ADMIN`，部署前请确认主机允许这些权限。已经下载源码包的用户可以直接进入解压目录。

```bash
git clone https://github.com/spike-lin-97/adgate_vpn.git
cd adgate_vpn
# 也可使用 git clone https://gitee.com/lin-gouhi/adgate_vpn.git

docker compose version
test -c /dev/net/tun && echo "TUN OK"
ss -lntu | grep -E ':(8000|1080|1081|8088|1194)\b' || true
ip -4 route
docker network ls
```

确认端口空闲、Docker 子网 `172.30.250.0/24` 和 VPN 地址池 `10.77.0.0/24` 与现有网络不冲突。端口或 Docker 子网冲突时，复制 [环境示例](.env.example) 为 `.env`，按需修改。调整 Docker 子网时一起修改 `ADGATE_CONTAINER_IP`。VPN 地址池由容器防火墙和服务端共同使用，当前 Compose 版固定为上述网段。

```bash
mkdir -p bin
docker compose config --quiet
docker compose build adgate
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:8000/healthz
```

健康检查成功后，在服务器本机打开 [管理后台](http://127.0.0.1:8000/)。远程运维可先运行 `ssh -L 8000:127.0.0.1:8000 user@gateway.example.com`，将示例主机和用户名换成自己的。健康接口只检查 Web 服务，VPN 是否运行可在后台的「VPN」页确认。

### 首次登录

首次使用空数据卷会创建管理员 `admin` 并生成随机口令。请在私密终端读取，保存到密码管理器，确认能登录后删除初始凭据文件。

```bash
docker compose exec adgate cat /data/initial_admin_password.txt
# 确认已保存并成功登录后执行
docker compose exec adgate unlink /data/initial_admin_password.txt
```

重启会保留原有管理员。通过环境变量 `ADGATE_ADMIN_USER` 和 `ADGATE_ADMIN_PASSWORD` 注入首个账户时，需明确将变量传入容器。已存在管理员时这些变量不会重置密码。

### 验证首个连接

1. 进入「监听」，把认证方式切换为「本地账户」并保存。进入「本地账户」创建测试用户，例如 `alice`。代理与 VPN 使用接入账户，后台管理员单独登录。
2. 在服务器运行下面的命令，按提示输入测试用户密码。命令会访问外部示例站点，可替换为允许访问的测试地址。
3. 在「会话日志」确认账户、目标和收发字节。联调结束后，根据需要切回 AD 认证。

```bash
curl --proxy socks5://127.0.0.1:1080 --proxy-user alice https://example.com/
curl --proxy http://127.0.0.1:8088 --proxy-user alice https://example.com/
```

默认 Compose 只把端口发布到本机。需要让员工连接时，在 `.env` 中设置 `ADGATE_BIND` 为服务器实际的内网 IPv4，执行 `docker compose up -d`，再到后台填写代理和 VPN 的对外地址。后台仍只映射到本机。更改宿主机端口后请同步更新客户端连接参数，门户和下载的配置可能仍显示容器端口。

## 接入与认证

### Active Directory

在「Active Directory」中填写域控地址、域名、搜索范围和只读服务账户，保存后先测试目录连接，再用普通用户测试登录。建议使用 LDAPS 或 StartTLS，并让容器信任企业 CA，保留证书校验。

| 字段 | 示例 |
| --- | --- |
| 域控地址 | `ldaps://dc.corp.example.com:636` |
| 域名 | `corp.example.com` |
| Base DN | `DC=corp,DC=example,DC=com` |
| 服务账户 DN | `CN=svc-adgate,OU=Services,DC=corp,DC=example,DC=com` |

### OpenVPN

在「VPN」页填写客户端可达的服务器地址，保存并下载 `.ovpn`，再导入 OpenVPN 客户端，用接入账户登录。门户默认关闭，管理员可以直接下载配置。若在「接入」页开放门户，请只允许可信用户访问 `/portal`、`/api/public/info` 和下载路径，文件中含共享的 TLS 控制通道密钥。

| 路由策略 | 客户端行为 |
| --- | --- |
| 全部流量走 VPN | IPv4 默认流量进入隧道 |
| 仅公司内网走 VPN | 只下发指定公司网段，其余沿用本地路由 |
| 海外走 VPN，国内直连 | 默认进入隧道，国内 IPv4 网段和自定义直连网段走本地网关。先更新 APNIC 网段列表 |

「来源条件路由」可单独启用或暂停。对指定目标网段，来源命中本地列表时走本地网关，其他来源走 VPN。判断依据是 OpenVPN 看到的对端 IP，经过 NAT 或中转时可能是中转地址。国内网段聚合可能扩大直连范围。可在「路由生效检查」预览，再核对客户端实际路由表。需要限制访问时，请同时配置访问控制和防火墙。

VPN 智能 DNS 按域名把请求分配给内部或公共 DNS。需要解析内部域名时请同时填写内部 DNS 和域名后缀，避免内部查询进入公共解析器。VPN 配置变更可能重启 OpenVPN，在线用户需要重连。

### SOCKS5H 与本地客户端

在「监听」启用 SOCKS5H。单网卡部署可以在「SOCKS5H DNS 手动覆盖」填写可达的 DNS，每行一个 IPv4。留空时请先配置下一节的出口服务和 DNS 同步。自动模式没有取得网卡上游时，域名请求会失败。

```bash
curl --proxy socks5h://127.0.0.1:1081 --proxy-user alice https://example.com/
```

应用需要使用 `socks5h://` 或开启远端 DNS，直接提交 IP 时不会触发域名查询。独立入口当前通过 UDP 查询 IPv4 A 记录。SOCKS 支持 TCP CONNECT，不支持 UDP ASSOCIATE 或 BIND。

应用无法填写代理密码时，可运行 [Python 客户端](client/adgate_client.py)，按提示输入账户密码，再把应用的代理设为 `127.0.0.1:2080`。本地监听无需再次认证，请保持回环绑定。

```bash
python3 client/adgate_client.py --server gateway.example.com --port 1080 --username alice
```

## 可选功能

### 多网卡出口和网卡 DNS

默认使用系统路由。需要在「出口网卡」页选择出口时，先检查宿主机路由表和规则。出口服务使用宿主网络、策略表及优先级 `30137`、标记位 `0x4000000` 和 iptables。请在专用主机上操作，遇到已有同名策略时先排查冲突。若需保留一个内网的系统路由，在首次选择出口前设置 `ADGATE_LAN`，例如 `10.80.9.0/24`。

```bash
ip -4 rule show
ip -4 route show table all | grep 'table 30137' || true
mkdir -p runtime
docker compose --profile egress up -d
```

自动 DNS 需要宿主机上的 NetworkManager、`nmcli` 和 Python 3。用普通账户在项目根目录执行下方命令并保持运行。脚本每 30 秒向 `runtime/dns.json` 原子写入各网卡的 IPv4 DNS 列表。超过 90 秒未更新即失效。容器只读挂载该目录，无需访问宿主机 D-Bus。

```bash
python3 scripts/export_dns.py --watch
```

长期运行可参考 [systemd 示例](deploy/adgate-dns.service)，按实际安装路径、服务账户调整，并确保该账户可写 `runtime/`。后台选择出口并保存后，出口服务会在启动时恢复选择。切换前请安排维护窗口。更改保留网段或停用出口服务前，先在后台选回「跟随系统默认路由」并保存，确认策略已撤销，再停止服务。

### FRP 内网穿透

默认关闭。按需运行 `sh scripts/install_frpc.sh` 下载并校验独立的 frpc，或自行放置可信二进制到 `bin/frpc`。在后台填写容器路径 `/opt/adgate/bin/frpc`、frps 地址和随机令牌，按需勾选服务。公网端可参考 [frps 配置模板](deploy/frps.toml.example)，启动前设置非空的 `ADGATE_FRP_TOKEN`，两端使用同一个令牌。仅开放实际需要的远程端口。

| 服务 | 默认远程端口 |
| --- | --- |
| SOCKS5 / SOCKS5H | TCP 16080 / 16081 |
| HTTP | TCP 18088 |
| OpenVPN | UDP 1194 |

FRP 的隧道 TLS 只覆盖 frpc 与 frps 之间的链路。代理账户密码在客户端到代理入口这一段仍需要安全信道保护。请避免在公网直接暴露管理后台或明文认证代理。

## 运维和排查

- **后台健康但 VPN 离线**　检查 `docker compose logs --tail 60 vpn`、TUN 设备和数据卷权限。在容器内查看 `/data/openvpn/openvpn.log`，分享前先删除用户和地址信息。
- **修改访问规则后未生效**　代理规则对新连接生效。VPN 目标规则只支持 IPv4 和 CIDR，更改后执行 `docker compose restart vpn` 重新加载防火墙，现有会话会中断。
- **数据与升级**　SQLite、VPN 密钥和运行配置保存在 `data` 命名卷。升级前停服并加密备份数据及出口配置。旧版若使用宿主机目录，先确认项目名、卷、协议和地址池，再迁移。新建空卷会重新生成管理员和 VPN 证书。停服可用 `docker compose down`，避免使用会移除卷的 `-v`。
- **统计口径**　会话日志显示用户、来源、目标与传输量。近 7 天统计按北京时间汇总，SOCKS5H 与 SOCKS5 流量合并记录。

## 开发与打包

Linux 开发环境需要 Python 3.11 或更高版本、venv、OpenSSL、OpenVPN 和 Make。测试使用临时数据库和临时证书。源码直接启动时没有 Compose 的回环端口限制，请在隔离环境运行。

```bash
make venv PYTHON=python3.11
make test
# 在干净的 Git 工作区执行
make release
(cd dist && sha256sum -c SHA256SUMS)
```

打包脚本只读取当前 Git 提交，检查文件路径和常见敏感内容，生成 TAR.GZ、ZIP 和 SHA-256 清单。提交前仍需人工检查差异。项目使用 [MIT 许可证](LICENSE)。OpenVPN、FRP 等第三方组件遵循各自的许可证，源码包不含它们的二进制文件。
