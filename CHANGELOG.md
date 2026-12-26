# 更新记录

## MimiVent Gateway v0.2.2

- 控制回执链路补充测试（test/control_ack.test.mjs），覆盖 ready/applied 阶段的共享校验与未知结果保留。
- 调整重置守卫与控制请求的交互，重置期间并发控制请求先查原请求阶段。
- 运维脚本补充双环境检查项，OPERATIONS.md 同步。
- 已在线上 Remote 部署实测：/api/timed 控制 ready 174ms、applied 887ms，httpStatus 200。

## MimiVent Gateway v0.2.1

- 改进凭据迁移、设备重置与在途控制的处理。设备离线通知到达时，及时结束该设备正在等待的只读查询。
- 新增重置完成回执，供 App 在网关重启或成功响应丢失后安全核对。
- 支持独立 Remote MQTT TLS 部署；WiFi/路由器断网恢复未验收。

## P3 Remote 开发验收收尾（2026-12-02，未发布）

- Remote 实机链路复核：设备经 MQTT TLS 恢复在线，控制和 OTA 后统计查询通过；Broker 重启两轮后分别约 15 秒、5 秒恢复。并发控制按预期一条返回 200、另一条返回 409 `DEVICE_CONTROL_BUSY`，拒绝项未发布到设备。
- Gateway 集成与配置测试 20/20 通过；远程部署继续使用独立 Compose，不改变 NAS 部署配置。
- WiFi/路由器断网恢复未验收；Remote 仍是开发验证结果，未作为正式 Gateway 发布，跨类型 OTA 属于 P4。

## Remote 独立部署开发验证（2026-11-25，未发布）

- 新增独立 `compose.remote.yaml`：MQTT TLS Broker 与 Remote Gateway 分开部署，无明文 MQTT 公网端口、无 NAS Broker 依赖；保留 NAS Compose 原有路径。
- Gateway 支持 MQTT TLS 根 CA/服务器名验证、远程二维码配置串，并允许关闭公开配置页。
- 增加 Remote Docker 模拟：TLS 设备连接、状态读取、两阶段控制 ACK、统计查询及配置页关闭均通过；Gateway 集成测试 17 项、配置 URI 测试 2 项通过。
- Mosquitto 密码文件及 ACL 部署权限收紧。Remote 尚未完成真实 ESP32-C3 压力验收，不可作为正式远程服务发布。
- 2026-12-01 复核：本机测试证书过期后增加可重复生成脚本；续期并重启隔离 Docker 验证栈后，TLS、状态、控制、查询和关闭配置页冒烟测试通过。

## MimiVent NAS Gateway v0.2.0（2026-11-21）

- 数据库 schema v2：新增 `devices`、`phone_credentials`、`setup_sessions`；迁移使用 `CREATE TABLE IF NOT EXISTS`，可重复执行。
- 首配协议：`POST /api/v1/setup/sessions` 创建会话（Gateway 生成 `transactionId`/`serviceId`）；`POST .../service` 接收设备生成的服务 token；`POST .../verify` 用设备上报的 `service` 字段做无副作用核验；`POST .../complete` 签发手机凭据。
- 中断配置可用原会话令牌续期；保留未完成事务所需的服务凭据，允许在已激活/已核验阶段补存同一凭据后恢复。
- 手机凭据管理：`GET/POST /api/v1/devices/:id/phones`、`DELETE .../phones/:phoneId`；每台设备最多 32 部手机（代码固定上限）；最后一部手机不能自撤。
- 手机权限不再区分管理员：所有已加入手机均可查看成员、生成邀请并撤销成员；升级时把旧管理员角色归一为普通成员。
- 访问鉴权：Bearer 改为 Gateway 签发的手机凭据，并使用 `X-App-Instance-Id` 标识当前 App 实例；控制时服务 token 由 Gateway 从数据库读取，不再由手机携带。
- 保留旧模型兼容：手机凭据表无匹配时仍接受设备绑定 token，已有 NAS 配置继续工作。
- 修复：`GET /api/v1/devices` 对无效凭据返回 401（此前返回空列表 200）；`phoneId` 与 token 必须匹配同一设备，禁止跨设备混用凭据。
- 配置恢复：会话令牌有效性不依赖原 24 小时 TTL；中断后可续期恢复，保留未完成事务所需的候选服务凭据。
- 验证：Gateway 集成测试 17/17 通过；NAS 部署后续期路由、HTTPS 配置页和 HTTP 首配页已确认可用。
- 发布附带 `linux/amd64` Docker 镜像归档，供 x86-64 NAS 离线导入；ARM64 用户可从源码构建对应架构镜像。

## MimiVent NAS Gateway v0.1.0（2026-11-13）

- 首次公开发布。
- 固定 MQTT 查询分片确认与查询槽生命周期，最后一片确认后可立即开始下一页，发送期间 ACK 回调不会被互斥锁阻塞。
- 控制 ACK 等待默认值为 6 秒，允许按配置调整至 10 秒；控制结果未知时保留原 requestId，不自动重发。
- 持久化 NAS 状态快照并标记重启后的缓存状态；保留 HTTP 首配页面、二维码导入、SQLite 数据卷及 NAS 时间健康检查。
