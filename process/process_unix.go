//go:build !windows

package process

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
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

func Exec(command string, params []string, extra ...map[string]any) (out []string, cmd *exec.Cmd, err error) {
	var (
		matcher *regexp.Regexp
		content []byte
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
			timeout = time.Duration(max(1, min(60, value))) * time.Second
		}
	}
	if background {
		cmd = exec.Command(command, params...)

	} else {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd = exec.CommandContext(ctx, command, params...)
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
			value, err := file.Abs(value)
			if err != nil {
				return nil, nil, ustr.Wrap(err, "process")
			}
			info, err := os.Stat(value)
			if err != nil {
				return nil, nil, ustr.Wrap(err, "process")
			}
			if !info.IsDir() {
				return nil, nil, errors.New("process: invalid directory")
			}
			cmd.Dir = value
		}

		if value, ok := extra[0]["wait"].(int); ok {
			cmd.WaitDelay = time.Duration(max(1, min(10, value))) * time.Second
		}

		if value, ok := extra[0]["user"].(string); ok {
			captures := userMatcher.FindStringSubmatch(value)
			if captures == nil {
				return nil, nil, errors.New("process: invalid user")
			}
			value, err := strconv.ParseUint(captures[1], 10, 32)
			if err != nil {
				return nil, nil, errors.New("process: invalid uid")
			}
			if user := int(value); user != os.Getuid() {
				cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(user), Gid: uint32(os.Getgid())}
			}
			if captures[2] != "" {
				value, err := strconv.ParseUint(captures[2], 10, 32)
				if err != nil {
					return nil, nil, errors.New("process: invalid gid")
				}
				if group := int(value); group != os.Getgid() {
					if cmd.SysProcAttr.Credential == nil {
						cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(os.Getuid())}
					}
					cmd.SysProcAttr.Credential.Gid = uint32(group)
				}
			}
		}

		if value, ok := extra[0]["caps"].([]string); ok {
			if err := capabilities(cmd, value); err != nil {
				return nil, nil, ustr.Wrap(err, "process")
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
		if content, err = cmd.CombinedOutput(); err != nil {
			return nil, nil, ustr.Wrap(err, "process")
		}

	default:
		if content, err = cmd.Output(); err != nil {
			return nil, nil, ustr.Wrap(err, "process")
		}
	}

	if options&ustr.OptionJson != 0 {
		var data any

		if err := json.Unmarshal(content, &data); err != nil {
			return nil, nil, ustr.Wrap(err, "process")
		}
		content, err := json.MarshalIndent(data, "", "  ")
		if err != nil {
			return nil, nil, ustr.Wrap(err, "process")
		}
		return strings.Split(string(content), "\n"), nil, nil
	}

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
			return out, nil, nil
		}
	}

	return out, nil, nil
}
