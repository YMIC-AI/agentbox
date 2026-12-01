package boxd

import (
	"context"
	"crypto/subtle"
	"errors"
	"strconv"

	"github.com/ymic-ai/agentbox/sandbox"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// sentinelKey 是 trailer 里 sandbox.Errors 的下标，客户端据此还原 errors.Is。
const sentinelKey = "x-sandbox-error"

// ErrStatus 把服务端的错误转成 gRPC status，sandbox.Errors 里的另在 trailer 带下标。
func ErrStatus(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	for i, e := range sandbox.Errors {
		if errors.Is(err, e) {
			grpc.SetTrailer(ctx, metadata.Pairs(sentinelKey, strconv.Itoa(i)))
			return status.Error(codes.FailedPrecondition, err.Error())
		}
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, err.Error())
	}
	return status.Error(codes.Unknown, err.Error())
}

type remoteError struct {
	sentinel error
	msg      string
}

func (e *remoteError) Error() string { return e.msg }
func (e *remoteError) Unwrap() error { return e.sentinel }

// ClientErr 把调用失败还原成客户端的错误：连不上为 down，ctx 结束为 ctx.Err()。
func ClientErr(ctx context.Context, trailer metadata.MD, err error, down error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	st := status.Convert(err)
	switch st.Code() {
	case codes.Unavailable, codes.Canceled:
		// 调用方没取消却报 Canceled，是连接被关了。
		return down
	case codes.FailedPrecondition:
		if v := trailer.Get(sentinelKey); len(v) == 1 {
			if i, err := strconv.Atoi(v[0]); err == nil && i >= 0 && i < len(sandbox.Errors) {
				return &remoteError{sentinel: sandbox.Errors[i], msg: st.Message()}
			}
		}
	}
	return errors.New(st.Message())
}

const authKey = "authorization"

// tokenCreds 让每次调用带上共享令牌；明文，传输层的保护由部署方负责（如 NetworkPolicy）。
type tokenCreds string

func (t tokenCreds) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{authKey: "Bearer " + string(t)}, nil
}

func (tokenCreds) RequireTransportSecurity() bool { return false }

func checkToken(ctx context.Context, token string) error {
	md, _ := metadata.FromIncomingContext(ctx)
	v := md.Get(authKey)
	if len(v) != 1 || subtle.ConstantTimeCompare([]byte(v[0]), []byte("Bearer "+token)) != 1 {
		return status.Error(codes.Unauthenticated, "bad token")
	}
	return nil
}

func authInterceptors(token string) []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			if err := checkToken(ctx, token); err != nil {
				return nil, err
			}
			return h(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if err := checkToken(ss.Context(), token); err != nil {
				return err
			}
			return h(srv, ss)
		}),
	}
}
