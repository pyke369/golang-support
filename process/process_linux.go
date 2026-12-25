package process

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pyke369/golang-support/file"
	"github.com/pyke369/golang-support/rcache"
	"github.com/pyke369/golang-support/ustr"

	"golang.org/x/sys/unix"
	caps "kernel.org/pub/linux/libs/security/libcap/cap"
)

type TASK struct {
	Pid      int
	Name     string
	Captures []string
	User     int
	Group    int
	Threads  []*TASK
	Children []*TASK
}

func status(path string) (uid, gid int) {
	uid, gid = -1, -1
	if content, err := os.ReadFile(filepath.Join(path, "status")); err == nil {
		for _, line := range bytes.Split(content, []byte{'\n'}) {
			if bytes.HasPrefix(line, []byte("Uid:")) {
				if parts := bytes.Fields(line); len(parts) > 1 {
					if value, err := strconv.ParseUint(string(parts[1]), 10, 32); err == nil {
						uid = int(value)
					}
				}

			} else if bytes.HasPrefix(line, []byte("Gid:")) {
				if parts := bytes.Fields(line); len(parts) > 1 {
					if value, err := strconv.ParseUint(string(parts[1]), 10, 32); err == nil {
						gid = int(value)
					}
				}
			}
			if uid != -1 && gid != -1 {
				break
			}
		}
	}

	return
}

func Task(in string) (out []*TASK) {
	var matcher *regexp.Regexp

	expr := "[0-9]*"
	if _, err := strconv.Atoi(in); err == nil {
		expr = in

	} else {
		value, err := rcache.Get(in)
		if err != nil {
			return
		}
		matcher = value
	}

	if entries, err := filepath.Glob(filepath.Join(file.Sep+"proc", expr)); err == nil {
		for _, entry := range entries {
			if content, err := os.ReadFile(filepath.Join(entry, "cmdline")); err == nil && len(content) != 0 {
				var captures [][]byte

				name := bytes.TrimSpace(bytes.ReplaceAll(content, []byte{0}, []byte{' '}))
				if matcher != nil {
					captures = matcher.FindSubmatch(name)
				}
				if matcher == nil || captures != nil {
					if pid, err := strconv.Atoi(filepath.Base(entry)); err == nil {
						uid, gid := status(entry)
						task := &TASK{Pid: pid, Name: string(name), User: uid, Group: gid}
						if len(captures) > 1 {
							for _, value := range captures[1:] {
								task.Captures = append(task.Captures, string(value))
							}
						}

						if entries, err := filepath.Glob(entry + "/task/[0-9]*"); err == nil {
							for _, entry := range entries {
								if tid, err := strconv.Atoi(filepath.Base(entry)); err == nil && tid != 0 {
									if tid != pid {
										name := ""
										if content, err := os.ReadFile(filepath.Join(entry, "comm")); err == nil {
											name = string(bytes.TrimSpace(content))
										}
										uid, gid := status(entry)
										task.Threads = append(task.Threads, &TASK{Pid: tid, Name: name, User: uid, Group: gid})
									}

									if content, err := os.ReadFile(filepath.Join(entry, "children")); err == nil {
										for _, child := range bytes.Fields(content) {
											child := string(child)
											if pid, err := strconv.Atoi(child); err == nil {
												path := filepath.Join(file.Sep+"proc", child)
												if content, err := os.ReadFile(filepath.Join(path, "cmdline")); err == nil && len(content) != 0 {
													name := bytes.TrimSpace(bytes.ReplaceAll(content, []byte{0}, []byte{' '}))
													uid, gid := status(path)
													ctask := &TASK{Pid: pid, Name: string(name), User: uid, Group: gid}
													task.Children = append(task.Children, ctask)
												}
											}
										}
									}
								}
							}
						}

						out = append(out, task)
					}
				}
			}
		}
	}
	return
}

func Affinity(pids, cores []int) error {
	set := unix.CPUSet{}
	for _, core := range cores {
		if core < 0 || core >= 1024 {
			return errors.New("process: invalid core index")
		}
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
