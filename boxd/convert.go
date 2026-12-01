package boxd

import (
	"net/netip"
	"time"

	pb "github.com/ymic-ai/agentbox/boxpb"
	"github.com/ymic-ai/agentbox/sandbox"
)

// MapSlice 逐个转换，nil 仍为 nil。
func MapSlice[T, U any](in []T, f func(T) U) []U {
	if in == nil {
		return nil
	}
	out := make([]U, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

func requestPB(r sandbox.Request, m *pb.ManagedRequest) *pb.Request {
	return &pb.Request{User: r.User, Command: r.Command, Op: r.Op, Input: r.Input, Env: r.Env, TimeoutMs: r.Timeout.Milliseconds(),
		OutCap: int32(r.OutCap), OutLines: int32(r.OutLines), Spill: r.Spill, Stream: r.Stream != nil, Stdin: r.Stdin != nil,
		Background: r.Background, Detach: r.Detach != nil, Managed: m}
}

func managedPB(r sandbox.Request, uid int, a *pb.Agent) *pb.ManagedRequest {
	m := &pb.ManagedRequest{Uid: int32(uid), Argv: r.Argv, Limits: limitsPB(r.Limits), Agent: a, Long: r.Long, Overlay: overlayPB(r.Overlay)}
	if r.Serve != nil {
		m.ServeToken = r.ServeToken
	}
	return m
}

// RequestFrom 不填 Stream、Stdin、Detach、Serve，由服务端按标志位接到流上。
func RequestFrom(r *pb.Request) sandbox.Request {
	m := r.GetManaged()
	return sandbox.Request{User: r.User, Command: r.Command, Op: r.Op, Input: r.Input, Env: r.Env,
		Timeout: time.Duration(r.TimeoutMs) * time.Millisecond, OutCap: int(r.OutCap), OutLines: int(r.OutLines), Spill: r.Spill,
		Background: r.Background, UID: int(m.GetUid()), Argv: m.GetArgv(), Limits: limitsFrom(m.GetLimits()), Long: m.GetLong(), Overlay: overlayFrom(m.GetOverlay())}
}

func overlayPB(o *sandbox.Overlay) *pb.Overlay {
	if o == nil {
		return nil
	}
	return &pb.Overlay{Dir: o.Dir,
		Files: MapSlice(o.Files, func(f sandbox.File) *pb.OverlayFile { return &pb.OverlayFile{Path: f.Path, Data: f.Data} }),
		Links: MapSlice(o.Links, func(l sandbox.Link) *pb.OverlayLink {
			return &pb.OverlayLink{Path: l.Path, Target: l.Target, Old: l.Old, Need: l.Need}
		})}
}

func overlayFrom(o *pb.Overlay) *sandbox.Overlay {
	if o == nil {
		return nil
	}
	return &sandbox.Overlay{Dir: o.GetDir(),
		Files: MapSlice(o.GetFiles(), func(f *pb.OverlayFile) sandbox.File { return sandbox.File{Path: f.GetPath(), Data: f.GetData()} }),
		Links: MapSlice(o.GetLinks(), func(l *pb.OverlayLink) sandbox.Link {
			return sandbox.Link{Path: l.GetPath(), Target: l.GetTarget(), Old: l.GetOld(), Need: l.GetNeed()}
		})}
}

func ResultPB(r sandbox.Result) *pb.Result {
	return &pb.Result{Exit: int32(r.Exit), Output: r.Output, Truncated: r.Truncated, Spill: r.Spill, TimedOut: r.TimedOut, DurationMs: r.Duration.Milliseconds()}
}

func resultFrom(r *pb.Result) sandbox.Result {
	return sandbox.Result{Exit: int(r.Exit), Output: r.Output, Truncated: r.Truncated, Spill: r.Spill, TimedOut: r.TimedOut,
		Duration: time.Duration(r.DurationMs) * time.Millisecond}
}

func limitsPB(l sandbox.Limits) *pb.Limits {
	return &pb.Limits{Memory: l.Memory, Pids: int32(l.Pids), CpuPercent: int32(l.CPUPercent)}
}

func limitsFrom(l *pb.Limits) sandbox.Limits {
	return sandbox.Limits{Memory: l.GetMemory(), Pids: int(l.GetPids()), CPUPercent: int(l.GetCpuPercent())}
}

func AgentPB(a sandbox.Agent) *pb.Agent {
	return &pb.Agent{Master: a.Master, MasterUid: int32(a.MasterUID), MaxBoxes: int32(a.MaxBoxes), BoxLimits: limitsPB(a.BoxLimits),
		UserQuotaBytes: a.UserQuota.Bytes, UserQuotaFiles: a.UserQuota.Files, RetentionDays: int32(a.Retention),
		Net: &pb.Net{Mode: string(a.Net.Mode), Dns: a.Net.DNS, Allow: MapSlice(a.Net.Allow, func(d sandbox.Dest) *pb.Dest {
			return &pb.Dest{Prefix: d.Prefix.String(), Port: int32(d.Port)}
		})},
		Shared: MapSlice(a.Shared, func(sh sandbox.Shared) *pb.Shared {
			return &pb.Shared{Name: sh.Name, Mounts: MapSlice(sh.Mounts, func(m sandbox.Mount) *pb.Mount { return &pb.Mount{Src: m.Src, Dst: m.Dst} }),
				QuotaBytes: sh.Quota.Bytes, QuotaFiles: sh.Quota.Files}
		})}
}

func AgentFrom(a *pb.Agent) (sandbox.Agent, error) {
	out := sandbox.Agent{Master: a.GetMaster(), MasterUID: int(a.GetMasterUid()), MaxBoxes: int(a.GetMaxBoxes()), BoxLimits: limitsFrom(a.GetBoxLimits()),
		UserQuota: sandbox.Quota{Bytes: a.GetUserQuotaBytes(), Files: a.GetUserQuotaFiles()}, Retention: int(a.GetRetentionDays()),
		Net: sandbox.Net{Mode: sandbox.NetMode(a.GetNet().GetMode()), DNS: a.GetNet().GetDns()},
		Shared: MapSlice(a.GetShared(), func(sh *pb.Shared) sandbox.Shared {
			return sandbox.Shared{Name: sh.GetName(), Mounts: MapSlice(sh.GetMounts(), func(m *pb.Mount) sandbox.Mount { return sandbox.Mount{Src: m.GetSrc(), Dst: m.GetDst()} }),
				Quota: sandbox.Quota{Bytes: sh.GetQuotaBytes(), Files: sh.GetQuotaFiles()}}
		})}
	for _, d := range a.GetNet().GetAllow() {
		p, err := netip.ParsePrefix(d.Prefix)
		if err != nil {
			return out, err
		}
		out.Net.Allow = append(out.Net.Allow, sandbox.Dest{Prefix: p, Port: int(d.Port)})
	}
	return out, nil
}
