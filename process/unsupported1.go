//go:build !linux

package process

import (
	"errors"
	"os/exec"

	"github.com/pyke369/golang-support/ustr"
)

type TASK struct {
}

func Task(in string) (out []*TASK) {
	return
}

func Affinity(pids, cores []int) error {
	return ustr.Wrap(errors.ErrUnsupported, "process")
}

func capabilities(cmd *exec.Cmd, names []string) error {
	return ustr.Wrap(errors.ErrUnsupported, "process")
}
