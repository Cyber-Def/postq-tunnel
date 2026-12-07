# 常见使用场景

## 1. 本地自动化服务接收外部 Webhook (n8n, Langflow)
在本地运行 n8n 或 Langflow 时，往往需要接收来自 Stripe 或 Telegram 的回调请求，但直接将管理后台暴露到公网容易遭到自动化扫描。可以通过网段白名单与密码同时限制管理端访问：
```bash
./qtun -sub n8n -local localhost:5678 -allow-ip "198.51.100.0/24" -auth "admin:superHardPass"
```
不在白名单内或未提供密码的请求会在边缘节点直接被拒绝。

## 2. 外出时访问家用大模型界面 (Ollama / Open WebUI)
如果家里的机器运行着 Llama 3 与 Open WebUI，希望在手机上通过移动网络使用，又不想让外部爬虫占用显卡算力，可以在启动隧道时加上密码：
```bash
./qtun -sub mygpt -local localhost:3000 -auth "aimaster:secureai"
```

## 3. 临时开放内网管理后台
当企业内网中的测试库管理界面（例如运行在 `localhost:8081` 的 pgAdmin 或 Adminer）位于严格 NAT 之后时，可从内网主动发起到边缘节点的 HTTPS 隧道，供外部协作工程师凭密码临时访问，无需在内网防火墙上开放入站端口。

## 4. 移动设备真机预览前端页面
前端开发时可将本地 `localhost:5173` 的 React 或 Vite 页面临时映射出来，在手机 4G/5G 网络下检查排版与动画效果。测试结束后按 `Ctrl+C` 退出进程，服务端会立即卸载对应路由。
