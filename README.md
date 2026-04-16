## 说明

这是一个用 Go 编写的“动态 DNS 更新”小服务：**每 10 分钟检查一次公网 IP**，如果发生变化，就调用 **阿里云 AliDNS** 接口把指定解析记录更新为最新 IP。

## 准备工作

- **你需要先在阿里云 DNS 解析里创建好记录**，并拿到该记录的 `RecordId`
  - 控制台里一般能看到；也可以用 AliDNS 的查询接口自行查（本项目为简单起见直接使用 `RecordId` 更新）
- 阿里云 AccessKey（示例可用 `xxxxxxxxx` 代替）

## 配置（配置文件）

配置文件为 JSON，示例见 `config.example.json`。字段说明：

- **accessKeyId**：例如 `xxxxxxxxx`
- **accessKeySecret**：例如 `xxxxxxxxx`
- **regionId**：默认 `cn-hangzhou`
- **domainName**：主域名（例如 `linuxx.asia`）。如果不填 `recordId`，程序会用 `domainName + rr + type` 自动查找对应记录
- **recordId**：要更新的记录 ID（可选）。如果你一条 RR/类型下有多条记录，建议直接填 `recordId`
- **rr**：主机记录（必填），例如 `@` / `www` / `home`
- **type**：默认 `A`，可选 `A` / `AAAA`
- **interval**：默认 `10m`（Go duration），例如 `10m` / `30s`
- **stateFile**：保存上次 IP 的文件路径；默认 `./state/last_ip.txt`
- **email**：IP 变化后发邮件（可选）
  - **enabled**：是否启用（true/false）
  - **host**：SMTP 地址
  - **port**：SMTP 端口（常见 587/465）
  - **username/password**：SMTP 账号密码（如无需鉴权可留空 username）
  - **from**：发件人地址
  - **to**：收件人数组
  - **subject**：邮件标题
  - **useTLS465**：若你的服务商要求 465 直连 TLS，设为 true（或直接把 port 设为 465 也行）

## 运行

在本目录执行：

```bash
cp config.example.json config.json
go run . -config ./config.json
```

你会看到类似日志：

- `公网IP未变化: ...`
- `公网IP变化: ... -> ...，开始更新DNS记录`
- `更新完成，当前公网IP: ...`
- 若 IP 发生变化且更新成功：`已发送IP变更邮件通知: old -> new`

## 常见问题

- **为什么要传 `RecordId`？**
  - AliDNS 的 `UpdateDomainRecord` 主要通过 `RecordId` 定位要更新的解析记录；这样实现最简单、也最稳定。

## 作为 systemd 服务运行（systemctl）

1) 编译并安装二进制：

```bash
go build -o dns-updater .
sudo install -m 0755 ./dns-updater /usr/local/bin/dns-updater
```

2) 安装配置文件：

```bash
sudo mkdir -p /etc/dns-updater
sudo cp ./config.example.json /etc/dns-updater/config.json
sudoedit /etc/dns-updater/config.json
```

建议把 `stateFile` 配到 `/var/lib/dns-updater/last_ip.txt`（与本仓库提供的 service 文件一致）。

3) 安装并启动服务：

```bash
sudo cp ./dns-updater.service /etc/systemd/system/dns-updater.service
sudo systemctl daemon-reload
sudo systemctl enable --now dns-updater
```

4) 查看状态/日志：

```bash
systemctl status dns-updater
journalctl -u dns-updater -f
```

