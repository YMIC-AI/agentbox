//go:build !linux

package sandbox

import (
	"context"
	"errors"
)

type Sandbox struct{}

func New(Config) *Sandbox { return &Sandbox{} }

func (s *Sandbox) Err() error { return errors.New("only supported on linux") }

func (s *Sandbox) Run(context.Context, Request) (Result, error) {
	return Result{}, ErrUnavailable
}

func Init() {}

func InstallFloor(Floor) error { return errors.New("only supported on linux") }

func (s *Sandbox) Hold(string, func() error) error { return ErrUnavailable }

func (s *Sandbox) SetAgent(Agent) error { return nil }

func (s *Sandbox) QuotaShared([]Shared) error { return nil }

func (s *Sandbox) Recycle(...string) []string { return nil }

func (s *Sandbox) Close() {}

func (s *Sandbox) Spill(context.Context, string, int, string) (string, error) {
	return "", ErrUnavailable
}
