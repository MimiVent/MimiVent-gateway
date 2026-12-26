# MimiVent Gateway 部署与恢复

适用于使用仓库标准挂载的 Linux 单机 Docker Compose。依赖 Python 3.9+、Docker Compose v2、OpenSSL 1.1.1+。在部署主机本地运行。NAS 与 Remote 使用独立目录和项目名。脚本不依赖 pip，不输出 Compose 展开后的环境变量。

## 首次部署家庭 NAS

在新版本源码目录执行。将示例地址替换成 NAS 的固定局域网 IPv4，UID 和 GID 使用实际运行网关的非 root 账号。首次安装要求已有父目录、可用的 Docker 以及 Mosquitto 2.0.22 镜像。请不要将示例路径指向现有项目。

```sh
sudo python3 scripts/ops.py nas prepare /opt/mimivent-nas --ip 192.168.2.65 --uid 1000 --gid 1001
```

该命令在全新目录生成随机 MQTT 密码、哈希密码文件、IP 证书和运行目录。生成目录仅管理员可进入。重复执行会拒绝覆盖。若宿主机使用普通账号运行时间健康提供器，请为它准备可写的时间健康目录，参照 [README](README.md) 配置服务。不要扩大证书私钥的读取权限。

以下命令在管理员终端执行。已导入同版本镜像时去掉 `--build`，避免在线构建。

```sh
cd /opt/mimivent-nas
python3 scripts/ops.py nas check
python3 scripts/ops.py nas install --build
python3 scripts/ops.py nas doctor
```

首次启动前会尝试绑定并监听端口，允许复用已关闭连接留下的 TIME_WAIT 地址。仍有服务监听时检查会失败。已存在两个运行中的标准容器时，install 仅检查，不重新构建。停止状态或项目不完整时请先核对原因。检查通过后在同一局域网用浏览器打开输出的 /setup 页面。二维码包含 MQTT 凭据，只向管理员展示。添加其他手机使用成员邀请。

## Remote 部署

先按 [README 中的 Remote 部署步骤](README.md) 准备域名、证书链、私钥、CA、账号、目录属主和时间健康服务。在该独立目录运行以下命令。

```sh
python3 scripts/ops.py remote check
python3 scripts/ops.py remote install --build
python3 scripts/ops.py remote doctor
```

远程管理端口使用 8444。公网 MQTT 仅使用 TLS。配置码由管理员在对应项目的受控终端运行以下命令生成，不要在日志、工单或共享屏幕中保留输出。

```sh
docker compose --env-file .env.remote -f compose.remote.yaml exec gateway npm run setup:qr
```

若部署时指定了项目名，脚本加 `--project`，例如 `python3 scripts/ops.py remote --project mimivent-remote doctor`。所有直接调用 docker compose 的命令也要使用相同的 `-p`。不支持自定义覆盖文件、命名卷、外部挂载或远程 Docker 上下文的自动备份。

## 如何判断故障

| 观察 | 处理 |
|---|---|
| check 报证书问题 | 核对系统时间、证书期限、SAN、私钥以及远程 CA 链。已有手机固定了证书指纹，不要直接重建 |
| 无法绑定端口 | 确认地址属于本机，再检查端口使用者和运行权限。不要自动停止占用端口的服务 |
| doctor 无法连接 | 核对容器状态、域名解析、内网回环访问、证书。脚本从部署主机访问公开地址，手机侧还需单独验证 |
| MQTT 未连接 | 核对 Broker、密码文件和证书。检查仅验证密码文件含账号，实际账号认证依赖运行时 |
| 时间未就绪 | 核对宿主机校时和 time-health.json 更新。install 可能已启动容器，修复后重新执行 doctor |
| 镜像标签不一致 | 核对 package.json、镜像和三个挂载源码的 SHA-256。更换镜像不会替换宿主机源码 |

## 冷备、恢复与升级预演

在维护窗口操作，停止服务期间手机网关控制中断。提前保存当前镜像及其摘要，保留原部署目录。提前创建备份父目录，确保空间足够。目标必须是部署目录之外的新目录。备份包含明文凭据、私钥、授权库、Broker 持久数据、部署文件与挂载代码。请离线保密保存，勿提交 Git。镜像、宿主机服务配置、日志与时间快照需另行处理。

恢复时请使用完整冷备目录。SQLite 的最新授权可能仍在 `gateway.sqlite-wal` 中，单独复制 `gateway.sqlite` 可能导致授权缺失。需要检查数据库时，先复制整个数据目录到临时位置，再在副本中打开数据库，避免改动备份清单中的文件。

### 运行中的标准部署

**以下两条备份命令会中断网关服务。只执行与当前部署对应的一条。** 在待备份的部署目录中运行。旧部署可先更新该目录下的 `scripts/ops.py`，不要直接在新版本目录操作旧容器。

```sh
python3 scripts/ops.py nas backup /backup/mimivent-nas-01 --restart
python3 scripts/ops.py remote --project mimivent-remote backup /backup/mimivent-remote-01 --restart
```

项目名以实际部署为准。脚本要求本机 Unix 套接字、两个运行中的标准容器、正确的挂载和通过预检的配置。检测到 Docker 环境覆盖、目标已存在或同目录另有脚本在备份时，会在停机前退出。不要在维护期间切换 Docker 上下文或用其他工具操作容器。

脚本先停 Gateway，再停 Broker。停机后核对容器身份，复制并校验数据。即使复制失败或按一次 Ctrl+C 中断，脚本也会尝试按原容器 ID 先启动 Broker，再启动 Gateway，并复查服务。不会创建新容器或切换镜像。

- 只有命令成功退出且显示原服务已恢复，才能认定备份和服务检查都通过。
- 如果强制结束进程、主机断电或恢复失败，请先核对下方的容器列表，确认是原项目后启动原服务，再执行 `doctor`。备份目录已存在时可单独运行 `verify`，不要直接覆盖。
- 如需保持停机进行最终切换，使用下面的手动方式。

### 手动冷备

以下为 NAS 示例，Remote 替换为 remote、.env.remote 和 compose.remote.yaml，并带上实际项目名。

```sh
docker compose --env-file .env -f compose.yaml ps
docker compose --env-file .env -f compose.yaml stop gateway mosquitto
python3 scripts/ops.py nas backup /backup/mimivent-01
docker compose --env-file .env -f compose.yaml start mosquitto gateway
python3 scripts/ops.py nas doctor
```

逐行执行。未传 `--restart` 时，脚本只接受已停止的容器，不负责启停。**备份失败也要启动原服务并复查。**

### 离线校验和恢复

```sh
python3 scripts/ops.py nas verify /backup/mimivent-nas-01
python3 scripts/ops.py remote verify /backup/mimivent-remote-01
```

`verify` 无需 Docker。新版清单会核对文件内容，以及环境文件、证书、Broker 目录与持久数据的属主、权限和空目录。跨主机转移时保留数字 UID/GID 和权限。旧版清单仍可恢复，但无法核对原始属主及权限。SHA-256 只能检测内容变化，请只使用自己保管的可信备份。

以下沿用手动冷备示例的路径。使用自动冷备时请替换为对应目录。

```sh
python3 scripts/ops.py nas restore /backup/mimivent-01 /opt/mimivent-rehearsal
# 在新版本源码目录执行下一行
python3 scripts/ops.py nas upgrade /backup/mimivent-01 /opt/mimivent-candidate
```

restore 使用备份中的代码。upgrade 使用当前源码和备份中的运行数据、证书、Broker 配置及环境变量。两者都先核对写入副本后的运行数据和权限，再生成新目录，不启动服务。旧 .env.remote 中的 GATEWAY_IMAGE 仍然保留，需在候选副本中核对并改为目标版本。按实际目录重设时间健康服务，核对 UID/GID、挂载和证书，进入新目录执行 check。

隔离演练请在独立测试主机或隔离网络中进行，避免重复占用生产端口和连接同一设备。切换前重新停机制作最终快照，避免丢失预演期间新增的授权。验证新实例的 doctor、旧手机读取、授权与统计后再结束维护。若需回退，先停候选实例，使用保留的原目录、原镜像和对应数据启动，不能直接让旧代码打开新版迁移后的库。移除容器时用对应项目的 compose down，保留持久目录，脚本不提供删除数据操作。
