# 安装与配置指南 (PostQ-Tunnel)

## 0. 环境要求
- Go 1.24 或更高版本（推荐 Go 1.26）。
- 拥有独立公网 IP 的 VPS 服务器。
- 已将 A 记录指向 VPS IP 的域名（例如 `yourdomain.com`），并配置泛域名解析 `*.yourdomain.com`，以便隧道按需挂载子域名（例如 `api.yourdomain.com`）。

## 1. 编译二进制文件
项目由纯 Go 编写，不依赖外部运行时组件：

```bash
# 编译公共边缘节点 (部署于 VPS)
go build -o qtunnel ./cmd/server/main.go

# 编译本地客户端代理 (运行于本地 PC/Mac)
go build -o qtun ./cmd/qtun/main.go
```

## 2. 配置 VPS 边缘网关
将编译生成的 `qtunnel` 上传至云服务器并启动：
```bash
export QTUN_DOMAIN="tunnels.yourdomain.com"
export QTUN_EMAIL="admin@yourdomain.com" # 用于自动申请 HTTPS 证书

# 启动服务器 (绑定 80 和 443 需要 root 权限)
sudo -E ./qtunnel
```
在服务器防火墙中放行以下端口：
- `80` 和 `443`：面向浏览器与外部请求的 HTTP/HTTPS 端口。
- `4443`：供本地代理连接的 PQC TLS 控制端口。
- `9090`：可选的监控与健康检查端口。

## 3. 在本地启动隧道
将本地开发中的 React 服务映射到公网子域名：
```bash
./qtun -server 您的VPS_IP:4443 -sub react -local localhost:3000
```
启动后即可通过 `https://react.tunnels.yourdomain.com` 访问。

开启 Basic Auth 密码认证：
```bash
./qtun -server 您的VPS_IP:4443 -sub admin-panel -local localhost:8080 -auth "admin:12345"
```
