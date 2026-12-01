# agentbox

给 agent 用的 Linux 多用户沙箱：每个用户一个常驻 box，以用户自己的 uid 执行命令与文件操作，并能经 gRPC 远程调用。

```
go get github.com/ymic-ai/agentbox
```

## 包

| 包 | 内容 |
|---|---|
| `sandbox` | 核心。每个用户一个常驻 box（首次调用时建）：mount、pid、net、ipc、uts namespace，seccomp，cgroup（v1/v2）限内存、pids、CPU，veth + nftables 的网络策略（`none` / `allow` / `public`，pod 级底线 `InstallFloor`），xfs 项目配额，共享区（`Shared`，`WatchShared` 放开权限），超长输出存盘（`Spill`），后台调用与转后台（`Detacher`），本次调用私有的 overlay，box 里 HTTP 请求回到调用方处理（`Request.Serve`，凭据不进沙箱）。文件操作用 `Handle` 注册，在降权后的子进程里执行 |
| `boxd` | 把 `sandbox.Sandbox` 经 gRPC 提供出去（`Server`），以及对应的客户端（`Client`：uid 申领、agent 配置随调用带过去、`Serve` 的请求经 `Proxy` 转回）；`Remote` 只做执行，给非托管的执行器（如用户自己的机器）用；错误跨进程保持 `errors.Is`；每日清理 spill 与久未使用的用户目录 |
| `boxpb` | 协议：`Sandbox`（`Info`、`Exec`、`Spill`）与 `Managed`（`SetAgent`、`ClearUser`、`Proxy`） |

## 用法

进程入口第一件事调 `sandbox.Init()`：box 的 1 号进程与每次调用都是本二进制自己（环境变量 `AGENTBOX_INIT`），执行完直接退出。文件操作要在 `init()` 里 `sandbox.Handle` 注册。

```go
func main() {
	sandbox.Init()
	sb := sandbox.New(sandbox.Config{Root: "/data", SpillDir: ".spill", MaxConcurrent: 8, Quota: true, Log: log})
	if err := sb.Err(); err != nil { /* 每次调用都会拒绝（fail closed） */ }
	ln, _ := net.Listen("tcp", boxd.DefaultListen)
	boxd.NewServer(sb, "/data", boxd.Options{State: "/data/agent.pb", SpillDir: ".spill"}).Serve(ctx, ln, token, 20*time.Second)
}
```

客户端：

```go
c, _ := boxd.Dial("sandbox:7070", token, uids, errDown) // uids 实现 UIDSource，须跨重启稳定
c.SetAgent(ctx, sandbox.Agent{Master: "boss", Net: sandbox.Net{Mode: sandbox.NetNone}})
r, err := c.Run(ctx, sandbox.Request{User: "u1", Command: "ls -la", Timeout: 30 * time.Second, OutCap: 64 << 10})
```

要求：root，能力 `SYS_ADMIN`、`NET_ADMIN`、`CHOWN`、`DAC_OVERRIDE`、`FOWNER`、`SETUID`、`SETGID`、`KILL`（配额另要 `MKNOD`）；网络模式要先在 privileged 环境里跑 `InstallFloor`（写 nftables 表 `agentbox` 并打开转发）。运行时目录 `/run/agentbox`，cgroup 子目录 `agentbox`。

## 测试

集成测试要 root 的 Linux 容器（`docker run --privileged --sysctl net.ipv4.ip_forward=1`），`go test -c` 后在容器里跑：

- `AGENTBOX_TEST_SANDBOX=1`
- `AGENTBOX_TEST_NET="公网 ip:port|内网 ip:port|平台 ip:port"`
- `AGENTBOX_TEST_QUOTA_ROOT`：挂了 prjquota 的 xfs 上的目录

## 许可

Apache-2.0，见 LICENSE。
