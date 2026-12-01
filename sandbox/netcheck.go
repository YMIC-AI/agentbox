package sandbox

import (
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"
)

// netcheckUser 是启动自检用的用户，uid 取范围的最后一个（申领从 MinUID 往上发，碰不到）。
const (
	netcheckUser = "_netcheck"
	netcheckUID  = MaxUID
)

func init() {
	Handle("_netcheck", func(in []byte) (string, error) {
		var addrs []string
		if err := json.Unmarshal(in, &addrs); err != nil {
			return "", err
		}
		ok := make([]bool, len(addrs))
		var wg sync.WaitGroup
		for i, a := range addrs {
			// REJECT 回 ECONNREFUSED；超时、解析失败同样算连不上。
			wg.Go(func() {
				if c, err := net.DialTimeout("tcp", a, 3*time.Second); err == nil {
					c.Close()
					ok[i] = true
				}
			})
		}
		wg.Wait()
		var reachable []string
		for i, a := range addrs {
			if ok[i] {
				reachable = append(reachable, a)
			}
		}
		return strings.Join(reachable, ","), nil
	})
}
