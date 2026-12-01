//go:build !linux

package sandbox

import (
	"context"
	"errors"
	"log/slog"
)

func WatchShared(ctx context.Context, dir string, log *slog.Logger) error {
	return errors.ErrUnsupported
}
