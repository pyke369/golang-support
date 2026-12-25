//go:build !windows

package process

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	u "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pyke369/golang-support/file"
	"github.com/pyke369/golang-support/rcache"
	"github.com/pyke369/golang-support/ustr"
	"golang.org/x/sys/unix"
)

var (
	envMatcher  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	userMatcher = regexp.MustCompile(`^(\d+)(?::(\d+))?$`)
)

func Self() string {
	if path, err := os.Executable(); err == nil {
		return path
	}

	return ""
}

type writer struct {
	size    int
	discard bool
	buffer  bytes.Buffer
}

func (w *writer) Write(p []byte) (n int, err error) {
	if w.discard {
		return len(p), nil
	}
	if w.buffer.Len()+len(p) > w.size {
		n, _ = w.buffer.Write(p[:w.size-w.buffer.Len()])
		return n, ustr.Wrap(io.ErrShortWrite, "process")
	}

	return w.buffer.Write(p)
}
func (w *writer) Bytes() []byte {
	return w.buffer.Bytes()
}

func Exec(command string, params []string, extra ...map[string]any) (out []string, cmd *exec.Cmd, err error) {
	var (
		matcher *regexp.Regexp
		writer  = &writer{size: 4 << 20}
	)

	if command = strings.TrimSpace(command); command == "" || !filepath.IsAbs(command) {
		return nil, nil, errors.New("process: invalid command")
	}

	background, timeout := false, 10*time.Second
	if len(extra) > 0 {
		if value, ok := extra[0]["background"].(bool); ok {
			background = value
		}
		if value, ok := extra[0]["timeout"].(int); ok {
			timeout = time.Duration(max(1, min(600, value))) * time.Second
		}
		if value, ok := extra[0]["size"].(int); ok {
			writer.size = max(4<<10, min(16<<20, value))
		}
		if value, ok := extra[0]["discard"].(bool); ok {
			writer.discard = value
		}
	}
	if background {
		cmd = exec.Command(command, params...)

	} else {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd = exec.CommandContext(ctx, command, params...)
		cmd.Cancel = func() error {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
	}
	cmd.Env, cmd.WaitDelay, cmd.SysProcAttr = []string{}, time.Second, &unix.SysProcAttr{Setpgid: true}

	combined, options, capture, separator := false, 0, false, ""
	if len(extra) > 0 {
		if value, ok := extra[0]["stdin"].(io.Reader); ok {
			cmd.Stdin = value
		}

		if value, ok := extra[0]["stdout"].(io.Writer); ok {
			cmd.Stdout = value
		}

		if value, ok := extra[0]["stderr"].(io.Writer); ok {
			cmd.Stderr = value
		}

		if value, ok := extra[0]["env"].(map[string]string); ok {
			for key, value := range value {
				if !envMatcher.MatchString(key) || strings.Contains(value, "\x00") {
					return nil, nil, errors.New("process: invalid environment")
				}
				cmd.Env = append(cmd.Env, key+"="+value)
			}
		}

		if value, ok := extra[0]["dir"].(string); ok {
			value, lerr := file.Abs(value)
			if lerr != nil {
				return nil, nil, ustr.Wrap(lerr, "process")
			}
			info, lerr := os.Stat(value)
			if lerr != nil {
				return nil, nil, ustr.Wrap(lerr, "process")
			}
			if !info.IsDir() {
				return nil, nil, errors.New("process: invalid directory")
			}
			cmd.Dir = value
		}

		if value, ok := extra[0]["wait"].(int); ok {
			cmd.WaitDelay = time.Duration(max(1, min(10, value))) * time.Second
		}

		if _, exists := extra[0]["user"]; exists {
			if value, ok := extra[0]["user"].(string); ok {
				captures := userMatcher.FindStringSubmatch(value)
				if captures == nil {
					return nil, nil, errors.New("process: invalid user")
				}

				value, lerr := strconv.ParseUint(captures[1], 10, 32)
				if lerr != nil {
					return nil, nil, errors.New("process: invalid uid")
				}
				uid, gid := int(value), -1

				if captures[2] != "" {
					value, lerr := strconv.ParseUint(captures[2], 10, 32)
					if lerr != nil {
						return nil, nil, errors.New("process: invalid gid")
					}
					gid = int(value)

				} else {
					user, lerr := u.LookupId(strconv.Itoa(uid))
					if lerr != nil {
						return nil, nil, errors.New("process: missing gid")
					}
					value, lerr := strconv.ParseUint(user.Gid, 10, 32)
					if lerr != nil {
						return nil, nil, errors.New("process: invalid gid")
					}
					gid = int(value)
				}

				cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}

			} else {
				return nil, nil, errors.New("process: invalid user")
			}
		}

		if value, ok := extra[0]["caps"].([]string); ok {
			if lerr := capabilities(cmd, value); lerr != nil {
				return nil, nil, ustr.Wrap(lerr, "process")
			}
		}

		if value, ok := extra[0]["combined"].(bool); ok {
			combined = value
		}

		if value, ok := extra[0]["options"].(string); ok {
			options = ustr.Options(value)
		}

		if value, ok := extra[0]["match"].(string); ok {
			matcher, err = rcache.Get(strings.TrimSpace(value))
			if err != nil {
				return nil, nil, ustr.Wrap(err, "process")
			}
			if value, ok := extra[0]["separator"].(string); ok {
				capture, separator = true, value
			}
		}
	}

	switch {
	case background:
		if err = cmd.Start(); err != nil {
			return nil, nil, ustr.Wrap(err, "process")
		}
		return

	case combined:
		if cmd.Stdout == nil {
			cmd.Stdout = writer
		}
		if cmd.Stderr == nil {
			cmd.Stderr = writer
		}

	default:
		if cmd.Stdout == nil {
			cmd.Stdout = writer
		}
	}

	err = cmd.Run()
	content := writer.Bytes()

	if options&ustr.OptionJson != 0 {
		var data any

		if lerr := json.Unmarshal(content, &data); lerr != nil {
			return nil, nil, ustr.Wrap(lerr, "process")
		}
		content, lerr := json.MarshalIndent(data, "", "  ")
		if lerr != nil {
			return nil, nil, ustr.Wrap(lerr, "process")
		}
		return strings.Split(string(content), "\n"), nil, ustr.Wrap(err, "process")
	}

	if len(content) != 0 {
		for _, line := range strings.Split(strings.TrimRight(string(content), "\n"), "\n") {
			line = ustr.Transform(line, options)
			if line == "" && options&ustr.OptionEmpty != 0 {
				continue
			}
			if matcher != nil {
				captures := matcher.FindStringSubmatch(line)
				if captures == nil {
					continue
				}
				if capture && len(captures) > 1 {
					line = strings.Join(captures[1:], separator)
				}
			}
			out = append(out, line)
			if len(out) != 0 && options&ustr.OptionFirst != 0 {
				return out, nil, ustr.Wrap(err, "process")
			}
		}
	}

	return out, nil, ustr.Wrap(err, "process")
}
