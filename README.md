# AdGate

带 Web 后台的网络代理网关。用户用 AD 账户和密码连接服务端公布的地址、端口或 `adgate://` 链接，也可以下载服务端提供的客户端。服务端能作为 frpc，主动连到你自己的公网 frps，把代理端口穿透出去。

```mermaid
flowchart LR
  app[用户程序] --> local[本机客户端]
  app --> direct[地址和端口]
  local -->|AD 账户密码| gate[AdGate]
  direct -->|AD 账户密码| gate
  gate --> target[目标主机]
  gate -->|frpc| frps[公网 frps]
  frps --> remote[外网用户]
  admin[浏览器后台] --> gate
  gate --> ad[Active Directory]
```

代理协议是 SOCKS5 和 HTTP。用户程序把代理设置到这里，由服务端代为建立 TCP 连接：SOCKS5 支持 CONNECT（域名、IPv4、IPv6），HTTP 支持 CONNECT 隧道和普通 HTTP 转发。不支持 UDP ASSOCIATE 和 BIND。后台可以按用户和目标设置默认关闭的黑名单或白名单。

此外可以启用 OpenVPN。Windows、Linux、Android 和 iOS 导入门户下载的 `adgate.ovpn`，连接时输入 AD 账户和密码，即可让系统流量通过 AdGate 所在网络。生产部署推荐安装统一 systemd 服务：

```bash
sudo sh scripts/install_service.sh
```

安装后只需管理 `adgate.service`。启动、停止或重启它会同步管理 Web 后台、SOCKS5、HTTP 代理、frpc 和 OpenVPN：

```bash
sudo systemctl restart adgate
sudo systemctl status adgate
```

内部仍有一个由主服务依赖的 `adgate-openvpn.service`，用于隔离 OpenVPN 的 root 权限和防火墙操作；日常无需单独操作它。

## 运行要求

- Python 3.11 以上，服务端依赖 `fastapi`、`uvicorn`、`ldap3`（见 `requirements.txt`）。
- 客户端 `adgate-client.py` 只用 Python 标准库，可以直接拷走运行。
- 数据全部放在一个 SQLite 文件里（默认 `data/adgate.db`），无需外部数据库。

## 启动

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m adgate
```

也可以用 `make venv` 建环境、`make run` 启动、`make test` 跑测试。

首次启动会创建后台管理员 `admin`，密码打印在终端，并写入权限为 600 的 `data/initial_admin_password.txt`。确认记下后可以删除这个文件。想预先指定凭据，可在首次启动前设置环境变量：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `ADGATE_DATA_DIR` | `./data` | 数据目录，存 SQLite、`frpc.toml`、初始密码文件 |
| `ADGATE_ADMIN_USER` | `admin` | 首次启动创建的后台用户名 |
| `ADGATE_ADMIN_PASSWORD` | 随机生成 | 设置了就不再生成随机密码，也不写文件 |
| `ADGATE_LOG_LEVEL` | `INFO` | 日志级别，同时传给 uvicorn |
| `ADGATE_PASSWORD` | 无 | 只被客户端读取，避免把密码写进命令行 |

默认监听（均可在后台修改）：

| 端口 | 用途 | 默认绑定 |
| --- | --- | --- |
| `8090` | Web 后台和门户 | `0.0.0.0`，注意会暴露在所有网卡 |
| `1080` | SOCKS5 代理 | `0.0.0.0` |
| `8088` | HTTP 代理 | `0.0.0.0` |
| `2080` | 客户端本机代理 | `127.0.0.1`（在用户电脑上） |
| `16080` / `18088` / `18090` | frps 上的远程端口 | SOCKS / HTTP / 后台，在 frps 侧 |

本机访问后台：<http://127.0.0.1:8090/>，给用户看的接入门户：<http://127.0.0.1:8090/portal>。`GET /healthz` 可用作存活探测。

## Web 后台

登录后包含总览、接入、Active Directory、VPN、监听、访问控制、内网穿透、本地账户和会话日志。

- 总览显示代理监听状态、frpc 状态和当前活跃会话；接入页给出 `adgate://` 链接、下载客户端和门户设置。
- 监听页可以改认证方式（AD / LDAP 或本地账户）、对外地址（`advertise_host`，留空则用访问后台时的主机名）和两组代理的地址端口。保存后代理监听立即重载；后台自身的监听地址改后要重启进程。
- 会话日志（后台「会话日志」页）保留最近 5000 条：用户名、客户端 IP、目标、上下行字节和状态。访问控制拒绝记为 `policy_denied`；OpenVPN 还会记录 `active`、`closed` 和 `auth_failed`。
- 后台会话令牌有效期 12 小时，存在浏览器 `localStorage` 里，因此生产环境务必把 8090 放到带 TLS 的反代后面，或用防火墙限制到运维网段。后台登录接口本身没有限流，不要把它裸露在公网。
- 后台暂不提供修改管理员密码的入口。忘记时的恢复方法（会清空全部登录令牌）：

```bash
# 停止进程后执行，不需要额外装 sqlite3 命令行工具
.venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/adgate.db'); c.execute('DELETE FROM admins'); c.execute('DELETE FROM tokens'); c.commit()"
```

重启后会按 `ADGATE_ADMIN_USER` / `ADGATE_ADMIN_PASSWORD`，或随机生成一个新的 `admin`，随机时照旧打印并写入 `data/initial_admin_password.txt`。

## Active Directory

两种配法，每次登录都只对用户做一次绑定，避免连续试错把账户锁住：

1. 只填域控和 AD 域名。用户输入 `sAMAccountName` 时，服务端用 `用户名@域名` 绑定。用户如果直接输入 `用户名@域名` 或 `CORP\用户名`，就按原样绑定。
2. 再填写服务账户 DN、密码和 Base DN。用户只输入 `sAMAccountName` 时，服务端先搜索，再对找到的 DN 绑定一次。

域控地址支持 `ldaps://dc01.corp.example.com:636`、`ldap://dc01:389`、裸主机名，IPv6 写成 `[2001:db8::1]:389`。内部自签证书可以暂时关掉「校验 TLS 证书」，需要明文端口起 TLS 就打开 StartTLS。「测试连通」验证服务账户或匿名可达性，「测试登录」用真实凭据走一遍完整流程，两者的密码都不会保存。用户密码不会写入数据库，本地账户密码用 scrypt 加盐存储。

没有域控时，在「监听」里把认证方式改成「本地账户」，再到「本地账户」页创建联调用户（密码至少 8 位）。正式使用改回 AD / LDAP。

无论哪种模式，同一个来源 IP 5 分钟内失败 8 次会被拒绝 10 分钟，防止在线爆破。

## 访问控制

后台「访问控制」中的两组策略默认都关闭，升级后不会改变现有用户和流量。

用户访问控制同时作用于 AD、本地账户、SOCKS5、HTTP 和 OpenVPN：

- 黑名单：拒绝列表中的用户，其他用户允许。
- 白名单：只允许列表中的用户。
- 每行一个用户名，忽略大小写。`alice` 可以匹配 `CORP\\alice` 和 `alice@example.com`。
- 以 `#` 开头的行视为注释。

目标访问控制支持以下规则，每行一条：

```text
10.0.0.0/8
192.0.2.10
.example.com
*.internal.example.com
example.com:443
```

- SOCKS5 和 HTTP 支持域名、IPv4、IPv6、CIDR 和可选端口。
- `.example.com` 匹配根域名及子域名；`*.example.com` 只匹配子域名。
- OpenVPN 在网络层只能执行不带端口的 IPv4/CIDR 规则，域名、IPv6和端口规则不会写入 VPN 防火墙。
- 启用 VPN 目标白名单时，必须至少填写一个 IPv4/CIDR；否则 VPN 流量会全部被拒绝。
- 保存访问控制后 SOCKS5/HTTP 和新认证立即生效。VPN 目标规则生成到 `data/openvpn/access.rules`，执行 `sudo systemctl restart adgate` 统一应用。

用户白名单属于认证前置策略。把管理员本人遗漏在白名单之外不会影响 Web 后台登录，但会拒绝该账户连接代理和 VPN。

## OpenVPN

推荐使用 UDP。移动网络经 frp UDP 转发时可能出现乱序，服务端和下载的客户端配置默认使用 `tun-mtu 1400`、`mssfix 1360` 和扩大后的 replay window，以降低分片和突发乱序导致的卡顿或中断。

修改 VPN 协议、端口、地址池或访问控制后，先保存后台设置，再重启统一服务：

```bash
sudo systemctl restart adgate
```

协议或对外地址发生变化时，客户端需要重新下载并导入 `adgate.ovpn`。OpenVPN 日志位于 `data/openvpn/openvpn.log`，在线状态位于 `data/openvpn/status.log`。

### 基础分流

关闭「全局流量走 VPN」后，在「分流网段」中每行填写一个公司 IPv4 网段。AdGate 只向客户端下发这些路由，其他互联网流量继续使用终端自己的 Wi-Fi、宽带或移动网络。例如：

```text
192.168.8.0/24
192.168.9.0/24
```

对应路线为：

```text
192.168.8.0/24、192.168.9.0/24 -> OpenVPN -> AdGate -> 公司内网
其他地址                         -> 终端本地网络直接访问
```

这不是“本地访问失败后再走 VPN”，而是在发包前按目标 IP 匹配路由。分流设置由服务端在连接时下发，修改后重启 OpenVPN 并让客户端重新连接即可；只修改分流网段时通常不必重新导入 `.ovpn`。

## 客户端

门户或后台的「接入」页可以下载 `adgate-client.py`。典型用法：

```bash
python3 adgate-client.py --server 10.0.0.8 --port 1080 --username alice
```

也可以粘贴 `adgate://`、`socks5://`、`http://` 链接；链接里即使带了密码也会被丢掉：

```bash
python3 adgate-client.py "adgate://10.0.0.8:1080?proto=socks5" --username alice
```

默认在 `127.0.0.1:2080` 提供一个本机 SOCKS5，应用程序指向这个地址，不需要再填密码；AD 密码只留在客户端进程里。常用选项：

- `--listen 127.0.0.1:2080`：本机监听地址。默认只允许回环，监听非本机地址要加 `--allow-lan`。
- `--listen-mode socks5|http`：本机代理协议，必须和服务端协议一致。
- `--password` 或环境变量 `ADGATE_PASSWORD`：跳过交互输入，仅联调时使用。

已经支持代理认证的程序可以不跑客户端，直接连服务端。SOCKS5 用户名密码要这样写，`curl` 会在终端提示输入密码：

```bash
curl -x socks5h://10.0.0.8:1080 --proxy-user alice https://example.com
```

注意不要把用户名塞进 `--socks5-hostname alice@10.0.0.8:1080` 这种写法，`curl` 不会因此提示密码，会直接以匿名认证失败。HTTP 代理走 `Proxy-Authorization: Basic`，同样是 AD 账户和密码，`-U` 只给用户名时也会提示输入密码：

```bash
curl -x http://10.0.0.8:8088 -U alice https://example.com
```

账户和密码都写进命令就不会提示，但会留在 shell 历史里，建议只在联调时这样用：

```bash
curl -x socks5h://alice:密码@10.0.0.8:1080 https://example.com
```

## frpc 穿透

在有公网地址的机器上运行官方 [frps](https://github.com/fatedier/frp)，示例配置见 `deploy/frps.toml.example`（记得把 `allowPorts` 配成要暴露的远程端口）。

在 AdGate 这台机器上安装 frpc（脚本从 GitHub 下载官方发行包，校验 SHA256 后装到 `bin/frpc`，可用 `FRP_VERSION` 指定版本，默认 0.72.0）：

```bash
sh scripts/install_frpc.sh
```

后台「内网穿透」填写：

- frpc 程序：默认在 PATH 里找 `frpc`，也可填 `/opt/adgate/bin/frpc` 这样的绝对路径
- frps 地址和端口（默认 7000）
- 与 frps 相同的令牌
- 公网访问地址，也就是用户实际连接的主机名，留空则用 frps 地址
- 要暴露的远程端口（默认 SOCKS `16080`、HTTP `18088`、后台 `18090`）

默认穿透 SOCKS 和 HTTP，不穿透后台。保存后服务端写出 600 权限的 `data/frpc.toml` 并启动 `frpc`，后台能看到 frpc 的 PID、最近日志和退出错误。保存「内网穿透」立即重写配置并重载；改动代理或后台端口时，若已启用穿透也会一并重载。frpc 连不上只在状态里报错，不影响本地代理。外网用户连接的是 `公网地址:远程端口`，认证方式仍然是 AD 账户密码。

frp 0.50 之后默认开启 TLS。后台的 TLS 开关对应 `transport.tls.enable`，需要和 frps 一致。

## 目录结构

```text
adgate/
  app.py        应用装配、启动与关闭
  store.py      SQLite：设置、后台账户、令牌、本地账户、连接日志
  auth.py       AD/LDAP 与本地账户认证、失败限制
  sessions.py   活跃会话统计与日志落库
  endpoints.py  对外接入信息、adgate:// 链接和客户端命令
  frp.py        生成 frpc.toml、启停 frpc 进程
  proxy/        SOCKS5、HTTP 代理监听与双向转发
  web/          FastAPI 路由与后台、门户静态页面
client/adgate_client.py   用户侧客户端，仅标准库
deploy/                   systemd 单元与 frps 示例配置
scripts/install_frpc.sh   下载并安装官方 frpc
scripts/install_service.sh 安装统一 systemd 服务
scripts/package_release.sh 生成不含运行数据的开源发布包
tests/                    pytest 自动化测试
```

## API 速览

除 `/healthz`、`/portal`、`/api/public/info`、`/download/adgate-client.py` 外，其余接口都需要 `Authorization: Bearer <令牌>`（先 `POST /api/login`）。

```text
POST   /api/login                     登录换取令牌
POST   /api/logout                    注销当前令牌
GET    /api/me                        当前后台用户
GET    /api/overview                  总览：监听、frpc、接入点、活跃会话
GET    /api/settings                  全部设置（敏感字段已脱敏）
PUT    /api/settings/{proxy|web|ad|vpn|access|frp|portal}  保存设置
POST   /api/ad/probe                  测试域控连通
POST   /api/ad/test                   用真实账户测试登录
GET    /api/local-users               本地账户列表
POST   /api/local-users               创建/更新本地账户
DELETE /api/local-users/{username}    删除本地账户
GET    /api/sessions                  活跃会话
GET    /api/logs                      最近连接日志
GET    /api/public/info               门户公开信息（关闭门户时 404）
GET    /download/adgate-client.py     下载客户端（受门户开关控制）
```

保存设置时服务端会校验：端口范围、监听地址冲突、启用穿透必填 frps 地址和令牌、用户过滤器必须含 `{username}` 等，不合法返回 400 和中文提示。

## 测试

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -q
```

覆盖 SOCKS5/HTTP 认证与转发、用户及目标访问控制、OpenVPN 配置与会话日志、客户端链路、链接密码剔除、LDAP 目标解析与身份拼装、frpc 配置渲染与令牌脱敏、设置校验、Web 登录与门户开关。

## systemd 部署

先安装 Python 依赖、OpenVPN 和 frpc，再安装统一服务：

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
sh scripts/install_frpc.sh
sudo sh scripts/install_service.sh
```

安装器会根据项目当前绝对路径、执行 sudo 的用户和后台中的 VPN 网段生成两个 systemd 单元。`adgate.service` 是唯一日常入口，OpenVPN 子服务通过 `Requires` 和 `PartOf` 跟随它启停。常用命令：

```bash
sudo systemctl start adgate
sudo systemctl stop adgate
sudo systemctl restart adgate
sudo systemctl status adgate
sudo journalctl -u adgate -u adgate-openvpn -f
```

旧的 `scripts/install_openvpn_service.sh` 保留为兼容入口，内部会调用统一安装器。

## GitHub 开源发布

不要直接把正在运行的项目目录整体上传。`data/` 中可能包含 AD 服务账户密码、frps 令牌、管理员口令哈希、本地账户、连接日志、OpenVPN CA 私钥和服务器私钥；`bin/` 中是下载的二进制文件。这些目录已写入 `.gitignore`。

生成去敏发布目录和压缩包：

```bash
sh scripts/package_release.sh
```

输出位于：

```text
dist/adgate-open-source/
dist/adgate-open-source.tar.gz
```

发布脚本仅复制源码、测试、文档和配置模板，并排除 `data/`、`bin/`、`.venv/`、缓存和日志。上传前仍应检查压缩包内容，并确认 Git 历史中从未提交过真实密码、令牌、数据库或私钥。项目采用 MIT License。

## 其他部署方式

- Docker：`docker-compose.yml` 映射 8090/1080/8088；镜像不含 frpc，需要把 `bin/frpc` 挂到 `/usr/local/bin/frpc`。
- 备份迁移至少需要 `adgate.db`。如需保留既有 VPN 客户端信任关系，还必须备份 `data/openvpn/`；丢失 CA 私钥后需要重新签发并让客户端重新导入配置。
- 后台建议置于 Nginx/Caddy 等反代之后并启用 TLS；服务端会读 `X-Forwarded-Host` 生成接入链接。修改后台监听地址后需重启进程，代理端口和 frpc 保存后立即重载。

## 部署注意

- 默认关闭访问控制时，持有有效账户的人可以访问这台服务器能够访问的目标。生产环境建议启用用户白名单或用户黑名单，并按业务需要配置目标规则。
- 后台默认绑定 `0.0.0.0:8090`。如果只给运维本机用，先在「监听」里把后台地址改成 `127.0.0.1` 再重启。
- 后台密码、AD 密码、frps 令牌是三件不同的凭据，分别保管。
- 进程重启会丢掉活跃会话计数，但历史连接日志仍在 SQLite 里。
#   a d g a t e _ v p n 
 
 
