//go:build windows

package process

import (
	"errors"
	"os/exec"

	"github.com/pyke369/golang-support/ustr"
)

func Exec(command string, params []string, extra ...map[string]any) (out []string, cmd *exec.Cmd, err error) {
	return nil, nil, ustr.Wrap(errors.ErrUnsupported, "process")
}
