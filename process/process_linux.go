package process

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pyke369/golang-support/rcache"
	"github.com/pyke369/golang-support/ustr"

	"golang.org/x/sys/unix"
	caps "kernel.org/pub/linux/libs/security/libcap/cap"
)

type TASK struct {
	Pid      int
	Threads  []int
	Names    map[int]string
	Captures []string
}

func Task(in string) (out []*TASK) {
	matcher, err := rcache.Get(in)
	if err != nil {
		return
	}

	if entries, err := filepath.Glob("/proc/[0-9]*"); err == nil {
		for _, entry := range entries {
			if content, err := os.ReadFile(filepath.Join(entry, "cmdline")); err == nil && len(content) != 0 {
				if captures := matcher.FindSubmatch(bytes.ReplaceAll(content, []byte{0}, []byte{' '})); captures != nil {
					pid, _ := strconv.Atoi(filepath.Base(entry))
					task := &TASK{Pid: pid}
					if len(captures) > 1 {
						for _, value := range captures[1:] {
							task.Captures = append(task.Captures, string(value))
						}
					}
					if entries, err := filepath.Glob(entry + "/task/[0-9]*"); err == nil {
						for _, entry := range entries {
							if value, err := strconv.Atoi(filepath.Base(entry)); err == nil && value != 0 {
								if value != pid {
									task.Threads = append(task.Threads, value)
								}
								if content, err := os.ReadFile(filepath.Join(entry, "comm")); err == nil {
									if task.Names == nil {
										task.Names = map[int]string{}
									}
									task.Names[value] = strings.TrimSpace(string(content))
								}
							}
						}
					}
					out = append(out, task)
				}
			}
		}
	}
	return
}

func Affinity(pids, cores []int) error {
	set := unix.CPUSet{}
	for _, core := range cores {
		set.Set(core)
	}
	for _, pid := range pids {
		if err := unix.SchedSetaffinity(pid, &set); err != nil {
			return ustr.Wrap(err, "process")
		}
	}

	return nil
}

func capabilities(cmd *exec.Cmd, names []string) error {
	for _, name := range names {
		name = strings.ToLower(name)
		if !strings.HasPrefix(name, "cap_") {
			name = "cap_" + name
		}
		value, err := caps.FromName(name)
		if err != nil {
			return err
		}
		cmd.SysProcAttr.AmbientCaps = append(cmd.SysProcAttr.AmbientCaps, uintptr(value))
	}

	return nil
}
