//go:build !linux

package process

import (
	"errors"
	"os/exec"

	"github.com/pyke369/golang-support/ustr"
)

type TASK struct {
	Pid      int
	Threads  []int
	Names    map[int]string
	Captures []string
}

func Self() string {
	return ""
}

func Exec(command string, params []string, extra ...map[string]any) (out []string, cmd *exec.Cmd, err error) {
}

func Task(in string) (out []*TASK) {
	return
}

func Affinity(pids, cores []int) error {
	return ustr.Wrap(errors.ErrUnsupported, "process")
}

func capabilities(cmd *exec.Cmd, caps string) error {
	return ustr.Wrap(errors.ErrUnsupported, "process")
}
