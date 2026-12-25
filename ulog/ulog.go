package ulog

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"encoding/json"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pyke369/golang-support/file"
	j "github.com/pyke369/golang-support/jsonrpc"
	p "github.com/pyke369/golang-support/process"
	"github.com/pyke369/golang-support/ustr"
)

const (
	TIME_NONE int = iota
	TIME_DATETIME
	TIME_MSDATETIME
	TIME_TIMESTAMP
	TIME_MSTIMESTAMP
)

const (
	LOG_EMERG int = iota
	LOG_ALERT
	LOG_CRIT
	LOG_ERR
	LOG_WARNING
	LOG_NOTICE
	LOG_INFO
	LOG_DEBUG
)

const (
	LOG_KERN int = iota << 3
	LOG_USER
	LOG_MAIL
	LOG_DAEMON
	LOG_AUTH
	LOG_SYSLOG
	LOG_LPR
	LOG_NEWS
	LOG_UUCP
	LOG_CRON
	LOG_AUTHPRIV
	LOG_FTP
	_
	_
	_
	_
	LOG_LOCAL0
	LOG_LOCAL1
	LOG_LOCAL2
	LOG_LOCAL3
	LOG_LOCAL4
	LOG_LOCAL5
	LOG_LOCAL6
	LOG_LOCAL7
)

type ULog struct {
	root            string
	mu              sync.RWMutex
	syslog          bool
	file            bool
	console         bool
	syslogRemote    string
	syslogName      string
	syslogFacility  int
	syslogHandle    *syslogWriter
	filePath        string
	fileTime        int
	fileSeverity    bool
	fileFacility    int
	fileOutputs     map[string]*list.Element
	lru             *list.List
	consoleTime     int
	consoleSeverity bool
	consoleColors   bool
	consoleHandle   *os.File
	optionUTC       bool
	optionLevel     int
	purgePath       string
	purgeAge        time.Duration
	purgeCount      int
	compressPath    string
	compressAge     time.Duration
	done            chan struct{}
	content         []byte
	prefix          []byte
	fields          map[string]any
	order           []string
}

type fileOutput struct {
	path   string
	active time.Time
	handle *os.File
}

type colorizer struct {
	matcher *regexp.Regexp
	replace []byte
}

var (
	facilities = map[string]int{
		"user":   LOG_USER,
		"daemon": LOG_DAEMON,
		"local0": LOG_LOCAL0,
		"local1": LOG_LOCAL1,
		"local2": LOG_LOCAL2,
		"local3": LOG_LOCAL3,
		"local4": LOG_LOCAL4,
		"local5": LOG_LOCAL5,
		"local6": LOG_LOCAL6,
		"local7": LOG_LOCAL7,
	}
	severities = map[string]int{
		"error":   LOG_ERR,
		"warning": LOG_WARNING,
		"info":    LOG_INFO,
		"debug":   LOG_DEBUG,
	}
	severityLabels = map[int]string{
		LOG_ERR:     "ERRO ",
		LOG_WARNING: "WARN ",
		LOG_INFO:    "INFO ",
		LOG_DEBUG:   "DBUG ",
	}
	severityColors = map[int]string{
		LOG_ERR:     "\x1b[31m",
		LOG_WARNING: "\x1b[33m",
		LOG_INFO:    "\x1b[36m",
		LOG_DEBUG:   "\x1b[32m",
	}
	colorizers = []*colorizer{
		&colorizer{regexp.MustCompile(`"(err(:?or)?|reason)":`), []byte("\"\x1b[31m$1\x1b[m\":")},
		&colorizer{regexp.MustCompile(`"(warn(:?ing)?)":`), []byte("\"\x1b[33m$1\x1b[m\":")},
		&colorizer{regexp.MustCompile(`"([^"]+)":`), []byte("\"\x1b[38;5;250m$1\x1b[m\":")},
		&colorizer{regexp.MustCompile(`"([^"]+)"([,}\]])`), []byte("\"\x1b[34m$1\x1b[m\"$2")},
		&colorizer{regexp.MustCompile(`([\-.\d]+)([,}\]])`), []byte("\x1b[36m$1\x1b[m$2")},
		&colorizer{regexp.MustCompile(`true([,}\]])`), []byte("\x1b[32mtrue\x1b[m$1")},
		&colorizer{regexp.MustCompile(`false([,}\]])`), []byte("\x1b[33mfalse\x1b[m$1")},
		&colorizer{regexp.MustCompile(`null([,}\]])`), []byte("\x1b[35mnull\x1b[m$1")},
	}
	entryMatcher    = regexp.MustCompile(`(file|console|syslog|option|purge|compress)\s*\(([^\)]*)\)`)
	optionMatcher   = regexp.MustCompile(`([^:=,\s]+)\s*[:=]\s*([^,\s]+)`)
	templateMatcher = regexp.MustCompile(`\{\{\s*[^\s\}]+\s*\}\}`)
	nameMatcher     = regexp.MustCompile(`[^a-zA-Z0-9._-]`)
)

func New(target, root string) *ULog {
	root = filepath.Clean(root)
	if value, err := file.Abs(root); err == nil {
		root = value
	}
	l := &ULog{
		root:        root,
		fileOutputs: map[string]*list.Element{},
		lru:         list.New(),
		done:        make(chan struct{}),
		content:     make([]byte, 4<<10),
		prefix:      make([]byte, 32),
	}

	go func(l *ULog) {
		ticker, last := time.NewTicker(10*time.Second), time.Now()
		for {
			select {
			case <-ticker.C:

			case <-l.done:
				ticker.Stop()
				return
			}

			go func() {
				l.mu.Lock()
				for path, element := range l.fileOutputs {
					output := element.Value.(*fileOutput)
					if time.Since(output.active) >= time.Minute {
						output.handle.Close()
						delete(l.fileOutputs, path)
						l.lru.Remove(element)
					}
				}
				l.mu.Unlock()
			}()

			if time.Since(last) < 10*time.Minute {
				continue
			}
			last = time.Now()

			go func() {
				l.mu.RLock()

				go func(sroot, purge string, age time.Duration, count int) {
					if purge == "" || (age <= 0 && count <= 0) {
						return
					}

					root, err := os.OpenRoot(sroot)
					if err != nil {
						return
					}
					defer root.Close()
					purge = filepath.Clean(purge)
					if value, err := file.Abs(purge); err == nil {
						purge = value
					}
					purge = strings.TrimPrefix(purge, sroot+file.Sep)
					paths, err := fs.Glob(root.FS(), purge)
					if err != nil {
						return
					}
					paths = paths[:min(1000, len(paths))]

					entries := []*fileOutput{}
					for _, path := range paths {
						if info, err := root.Stat(path); err == nil && info.Mode().IsRegular() {
							entries = append(entries, &fileOutput{active: info.ModTime(), path: path})
						}
					}
					sort.Slice(entries, func(i, j int) bool {
						return entries[i].active.After(entries[j].active)
					})

					for index, entry := range entries {
						if (age > 0 && time.Since(entry.active) >= age) || (count > 0 && index >= count) {
							root.Remove(entry.path)
						}
					}
				}(l.root, l.purgePath, l.purgeAge, l.purgeCount)

				go func(sroot, compress string, age time.Duration) {
					if compress == "" || age <= 0 {
						return
					}

					root, err := os.OpenRoot(sroot)
					if err != nil {
						return
					}
					defer root.Close()
					compress = filepath.Clean(compress)
					if value, err := file.Abs(compress); err == nil {
						compress = value
					}
					compress = strings.TrimPrefix(compress, sroot+file.Sep)
					paths, err := fs.Glob(root.FS(), compress)
					if err != nil {
						return
					}
					paths = paths[:min(1000, len(paths))]

					start := time.Now()
					for _, path := range paths {
						if info, err := root.Stat(path); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) >= age {
							ok := false
							if source, err := root.Open(path); err == nil {
								if target, err := root.OpenFile(path+".gz", os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600); err == nil {
									gzwriter := gzip.NewWriter(target)
									_, err1 := io.Copy(gzwriter, source)
									err2 := gzwriter.Close()
									target.Close()
									if err1 == nil && err2 == nil {
										if err := root.Chtimes(path+".gz", time.Time{}, info.ModTime()); err == nil {
											ok = true
										}
									}
								}
								source.Close()
							}
							if ok {
								root.Remove(path)

							} else {
								root.Remove(path + ".gz")
							}
						}

						if time.Since(start) >= 5*time.Minute {
							break
						}
					}
				}(l.root, l.compressPath, l.compressAge)

				l.mu.RUnlock()
			}()
		}
	}(l)

	return l.Load(target)
}

func (l *ULog) Load(target string) *ULog {
	l.mu.Lock()
	defer l.mu.Unlock()

	select {
	case <-l.done:
		return l

	default:
	}

	l.syslog = false
	l.file = false
	l.console = false

	name := os.Args[0]
	if value, err := os.Executable(); err == nil {
		name = value
	}
	l.syslogRemote = ""
	l.syslogName = ustr.Strip(name, "\r\n\t<>[] \x00")
	l.syslogFacility = LOG_DAEMON

	l.filePath = ""
	l.fileTime = TIME_DATETIME
	l.fileSeverity = true
	l.fileFacility = 0

	l.consoleTime = TIME_DATETIME
	l.consoleSeverity = true
	l.consoleColors = true
	l.consoleHandle = os.Stderr

	l.optionUTC = false
	l.optionLevel = LOG_INFO

	l.purgePath = ""
	l.purgeAge = 0
	l.purgeCount = 0
	l.compressPath = ""
	l.compressAge = 0

	if l.syslogHandle != nil {
		l.syslogHandle.Close()
		l.syslogHandle = nil
	}
	for path, element := range l.fileOutputs {
		element.Value.(*fileOutput).handle.Close()
		delete(l.fileOutputs, path)
	}
	l.lru = l.lru.Init()

	for _, target := range entryMatcher.FindAllStringSubmatch(target, -1) {
		switch strings.ToLower(target[1]) {
		case "syslog":
			l.syslog = true
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				switch strings.ToLower(option[1]) {
				case "remote":
					l.syslogRemote = option[2]
					if _, _, err := net.SplitHostPort(l.syslogRemote); err != nil {
						l.syslogRemote += ":514"
					}

				case "name":
					l.syslogName = ustr.Strip(option[2], "\r\n\t<>[] \x00")

				case "facility":
					l.syslogFacility = facilities[strings.ToLower(option[2])]
				}
			}

		case "file":
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				switch strings.ToLower(option[1]) {
				case "path":
					l.filePath, l.file = option[2], true

				case "time":
					option[2] = strings.ToLower(option[2])
					switch {
					case option[2] == "datetime":
						l.fileTime = TIME_DATETIME

					case option[2] == "msdatetime":
						l.fileTime = TIME_MSDATETIME

					case option[2] == "stamp" || option[2] == "timestamp":
						l.fileTime = TIME_TIMESTAMP

					case option[2] == "msstamp" || option[2] == "mstimestamp":
						l.fileTime = TIME_MSTIMESTAMP

					case !j.Boolean(option[2]):
						l.fileTime = TIME_NONE
					}

				case "severity":
					l.fileSeverity = j.Boolean(option[2])

				case "facility":
					l.fileFacility = facilities[strings.ToLower(option[2])]
				}
			}

		case "console":
			l.console = true
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				option[2] = strings.ToLower(option[2])
				switch strings.ToLower(option[1]) {
				case "time":
					switch {
					case option[2] == "datetime":
						l.consoleTime = TIME_DATETIME

					case option[2] == "msdatetime":
						l.consoleTime = TIME_MSDATETIME

					case option[2] == "stamp" || option[2] == "timestamp":
						l.consoleTime = TIME_TIMESTAMP

					case option[2] == "msstamp" || option[2] == "mstimestamp":
						l.consoleTime = TIME_MSTIMESTAMP

					case !j.Boolean(option[2]):
						l.consoleTime = TIME_NONE
					}

				case "severity":
					l.consoleSeverity = j.Boolean(option[2])

				case "colors":
					l.consoleColors = j.Boolean(option[2])

				case "output":
					if option[2] == "stdout" {
						l.consoleHandle = os.Stdout
					}
				}
			}

		case "option":
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				option[2] = strings.ToLower(option[2])
				switch strings.ToLower(option[1]) {
				case "utc":
					l.optionUTC = j.Boolean(option[2])

				case "level":
					if value, exists := severities[option[2]]; exists {
						l.optionLevel = value
					}
				}
			}

		case "purge":
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				switch strings.ToLower(option[1]) {
				case "path":
					l.purgePath = strings.TrimSpace(option[2])

				case "age":
					l.purgeAge = j.Duration(option[2], 0)
					if l.purgeAge != 0 {
						l.purgeAge = max(10*time.Minute, l.purgeAge)
					}

				case "count":
					if value, err := strconv.Atoi(option[2]); err == nil {
						l.purgeCount = max(0, value)
					}
				}
			}

		case "compress":
			for _, option := range optionMatcher.FindAllStringSubmatch(target[2], -1) {
				switch strings.ToLower(option[1]) {
				case "path":
					l.compressPath = strings.TrimSpace(option[2])

				case "age":
					l.compressAge = j.Duration(option[2], 0)
					if l.compressAge != 0 {
						l.compressAge = max(10*time.Minute, l.compressAge)
					}
				}
			}
		}
	}

	if l.console {
		if info, err := l.consoleHandle.Stat(); err == nil {
			if info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice|os.ModeCharDevice {
				l.consoleColors = false
			}
		}
	}

	return l
}

func (l *ULog) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()

	select {
	case <-l.done:
		return

	default:
	}
	close(l.done)

	if l.syslogHandle != nil {
		l.syslogHandle.Close()
	}
	for _, element := range l.fileOutputs {
		element.Value.(*fileOutput).handle.Close()
	}
}

func (l *ULog) SetLevel(level string) {
	l.mu.Lock()
	level = strings.ToLower(level)
	switch level {
	case "error":
		l.optionLevel = LOG_ERR

	case "warning":
		l.optionLevel = LOG_WARNING

	case "info":
		l.optionLevel = LOG_INFO

	case "debug":
		l.optionLevel = LOG_DEBUG
	}
	l.mu.Unlock()
}

func (l *ULog) SetField(key string, value any) {
	l.mu.Lock()
	if l.fields == nil {
		l.fields = map[string]any{}
	}
	l.fields[key] = value
	l.mu.Unlock()
}

func (l *ULog) SetFields(fields map[string]any) {
	l.mu.Lock()
	for key, value := range fields {
		if l.fields == nil {
			l.fields = map[string]any{}
		}
		l.fields[key] = value
	}
	l.mu.Unlock()
}

func (l *ULog) ClearFields() {
	l.mu.Lock()
	l.fields = nil
	l.mu.Unlock()
}

func (l *ULog) SetOrder(names []string) {
	l.mu.Lock()
	l.order = slices.Clone(names)
	l.mu.Unlock()
}

func (l *ULog) ClearOrder() {
	l.mu.Lock()
	l.order = nil
	l.mu.Unlock()
}

func (l *ULog) Log(now time.Time, severity int, in any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.optionLevel < severity || (!l.syslog && !l.file && !l.console) {
		return
	}
	select {
	case <-l.done:
		return

	default:
	}

	l.content = l.content[:0]
	templates, structured := map[string]any{}, false
	if structure, ok := in.(map[string]any); ok {
		structure, structured = maps.Clone(structure), true
		for key, value := range l.fields {
			if _, exists := structure[key]; !exists {
				structure[key] = value
			}
		}

		sorder := slices.Clone(l.order)
		for okey, value := range structure {
			key := strings.TrimSpace(okey)
			if strings.HasPrefix(key, "{{") && strings.HasSuffix(key, "}}") {
				delete(structure, okey)
				key = strings.ToLower(strings.TrimSpace(key[2 : len(key)-2]))
				if key == "order" {
					if value, ok := value.(string); ok {
						norder := strings.Fields(value)
						for _, field := range norder {
							if index := slices.Index(sorder, field); index >= 0 {
								sorder = slices.Delete(sorder, index, index+1)
							}
						}
						sorder = append(sorder, norder...)
					}

				} else {
					templates[key] = value
				}
			}
		}
		for key, value := range templates {
			if value, ok := value.(string); ok {
				if strings.HasPrefix(value, "{{") && strings.HasSuffix(value, "}}") {
					if value = strings.ToLower(strings.TrimSpace(value[2 : len(value)-2])); value != key {
						if value, ok := templates[value]; ok {
							templates[key] = value

						} else {
							delete(templates, key)
						}
					}
				}
			}
		}

		for key, value := range structure {
			if value, ok := value.(string); ok {
				if strings.HasPrefix(value, "{{") && strings.HasSuffix(value, "}}") {
					value = strings.ToLower(strings.TrimSpace(value[2 : len(value)-2]))
					switch {
					case value == "datetime" && templates[value] == nil:
						templates[value] = ustr.Strftime("%F %T", now).String()

					case value == "msdatetime" && templates[value] == nil:
						templates[value] = ustr.Strftime("%F %T.%=", now).String()

					case value == "timestamp" && templates[value] == nil:
						templates[value] = ustr.Strftime("%s", now).String()

					case value == "mstimestamp" && templates[value] == nil:
						templates[value] = ustr.Strftime("%s%=", now).String()

					case value == "callsite" && templates[value] == nil:
						if stack := p.Stack(1, []string{"ulog/ulog.go"}); len(stack) != 0 {
							templates[value] = stack[0]
						}
					}
					if value, ok := templates[value]; ok {
						structure[key] = value

					} else {
						delete(structure, key)
					}
				}
			}
		}

		if value, ok := templates["payload"].(string); ok {
			l.content = append(l.content,
				bytes.TrimSpace(bytes.Map(func(r rune) rune {
					if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
						return -1
					}
					return r
				}, []byte(value)))...,
			)

		} else {
			buffer := bytes.NewBuffer([]byte{'{'})
			if len(structure) != 0 {
				encoder := json.NewEncoder(buffer)
				encoder.SetEscapeHTML(false)
				for _, key := range sorder {
					if _, exists := structure[key]; exists {
						if value, err := json.Marshal(key); err == nil {
							buffer.Write(value)
							buffer.WriteByte(':')
							encoder.Encode(structure[key])
							buffer.Truncate(buffer.Len() - 1)
							buffer.WriteByte(',')
						}
					}
				}
				for _, key := range j.MapKeys(structure) {
					if !slices.Contains(sorder, key) {
						if value, err := json.Marshal(key); err == nil {
							buffer.Write(value)
							buffer.WriteByte(':')
							encoder.Encode(structure[key])
							buffer.Truncate(buffer.Len() - 1)
							buffer.WriteByte(',')
						}
					}
				}
				if buffer.Len() > 1 {
					buffer.Truncate(buffer.Len() - 1)
				}
			}
			buffer.WriteByte('}')
			l.content = append(l.content, buffer.Bytes()...)
		}
	}

	if value, ok := in.(string); ok {
		l.content = append(l.content,
			bytes.TrimSpace(bytes.Map(func(r rune) rune {
				if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
					return -1
				}
				return r
			}, []byte(value)))...,
		)
	}

	if len(l.content) == 0 {
		return
	}

	if l.syslog {
		if l.syslogHandle == nil {
			protocol := ""
			if l.syslogRemote != "" {
				protocol = "udp"
			}
			if handle, err := dialSyslog(protocol, l.syslogRemote, l.syslogFacility, l.syslogName); err == nil {
				l.syslogHandle = handle
			}
		}
		if l.syslogHandle != nil {
			switch severity {
			case LOG_ERR, LOG_CRIT, LOG_ALERT, LOG_EMERG:
				l.syslogHandle.Err(string(l.content))

			case LOG_WARNING:
				l.syslogHandle.Warning(string(l.content))

			case LOG_INFO, LOG_NOTICE:
				l.syslogHandle.Info(string(l.content))

			case LOG_DEBUG:
				l.syslogHandle.Debug(string(l.content))
			}
		}
	}

	l.content = append(l.content, '\n')
	if l.optionUTC {
		now = now.UTC()

	} else {
		now = now.Local()
	}

	if l.file {
		path := ustr.Strftime(l.filePath, now).String()
		if structured {
			path = templateMatcher.ReplaceAllStringFunc(path, func(key string) string {
				key = strings.ToLower(strings.TrimSpace(key[2 : len(key)-2]))
				if value, ok := templates[key]; ok {
					if value, ok := value.(string); ok {
						if value := nameMatcher.ReplaceAllString(value, "_"); value != "." && value != ".." && !strings.HasPrefix(value, ".") {
							return value
						}
					}
				}
				return ""
			})
		}

		if value, err := file.Abs(path); err == nil {
			path = value
		}
		if ext := filepath.Ext(path); ext == "" || ext != filepath.Base(path) {
			if output, exists := l.fileOutputs[path]; !exists {
				if os.MkdirAll(l.root, 0o700) == nil {
					if root, err := os.OpenRoot(l.root); err == nil {
						rpath := strings.TrimPrefix(path, l.root+file.Sep)
						if root.MkdirAll(filepath.Dir(rpath), 0o700) == nil {
							if handle, err := root.OpenFile(rpath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NONBLOCK, 0o600); err == nil {
								if len(l.fileOutputs) >= 256 {
									if value := l.lru.Back(); value != nil {
										if value := l.lru.Remove(value); value != nil {
											output := value.(*fileOutput)
											output.handle.Close()
											delete(l.fileOutputs, output.path)
										}
									}
								}
								l.fileOutputs[path] = l.lru.PushFront(&fileOutput{path: path, active: p.Now(), handle: handle})
							}
						}
						root.Close()
					}
				}

			} else {
				l.lru.MoveToFront(output)
			}

			if element, exists := l.fileOutputs[path]; exists {
				output := element.Value.(*fileOutput)
				l.prefix = l.prefix[:0]
				if l.fileFacility != 0 {
					l.prefix = append(l.prefix, '<')
					l.prefix = append(l.prefix, strconv.Itoa(l.fileFacility|severity)...)
					l.prefix = append(l.prefix, '>')
					l.prefix = append(l.prefix, now.Format(time.Stamp)...)
					l.prefix = append(l.prefix, ' ')
					l.prefix = append(l.prefix, l.syslogName...)
					l.prefix = append(l.prefix, '[')
					l.prefix = append(l.prefix, strconv.Itoa(os.Getpid())...)
					l.prefix = append(l.prefix, []byte{']', ':', ' '}...)

				} else {
					switch l.fileTime {
					case TIME_DATETIME:
						l.prefix = ustr.Strftime("%F %T", now, l.prefix)

					case TIME_MSDATETIME:
						l.prefix = ustr.Strftime("%F %T.%=", now, l.prefix)

					case TIME_TIMESTAMP:
						l.prefix = ustr.Strftime("%s", now, l.prefix)

					case TIME_MSTIMESTAMP:
						l.prefix = ustr.Strftime("%s%=", now, l.prefix)
					}
					if len(l.prefix) != 0 {
						l.prefix = append(l.prefix, ' ')
					}
					if l.fileSeverity {
						l.prefix = append(l.prefix, severityLabels[severity]...)
					}
				}
				_, _ = output.handle.Write(l.prefix)
				_, _ = output.handle.Write(l.content)
				output.active = p.Now()
			}
		}
	}

	if l.console {
		l.prefix = l.prefix[:0]
		if l.consoleTime != TIME_NONE {
			if l.consoleColors {
				l.prefix = append(l.prefix, "\x1b[38;5;250m"...)
			}
			switch l.consoleTime {
			case TIME_DATETIME:
				l.prefix = ustr.Strftime("%F %T", now, l.prefix)

			case TIME_MSDATETIME:
				l.prefix = ustr.Strftime("%F %T.%=", now, l.prefix)

			case TIME_TIMESTAMP:
				l.prefix = ustr.Strftime("%s", now, l.prefix)

			case TIME_MSTIMESTAMP:
				l.prefix = ustr.Strftime("%s%=", now, l.prefix)
			}
			if l.consoleColors {
				l.prefix = append(l.prefix, "\x1b[m"...)
			}
			l.prefix = append(l.prefix, ' ')
		}
		if l.consoleSeverity {
			if l.consoleColors {
				l.prefix = append(l.prefix, severityColors[severity]...)
			}
			l.prefix = append(l.prefix, severityLabels[severity]...)
			if l.consoleColors {
				l.prefix = append(l.prefix, "\x1b[m"...)
			}
		}

		if structured && l.consoleColors && len(l.content) <= 4<<10 {
			for _, colorizer := range colorizers {
				l.content = colorizer.matcher.ReplaceAll(l.content, colorizer.replace)
			}
		}
		l.consoleHandle.Write(l.prefix)
		l.consoleHandle.Write(l.content)
	}
}

func (l *ULog) Error(in any) {
	l.Log(p.Now(), LOG_ERR, in)
}
func (l *ULog) Warn(in any) {
	l.Log(p.Now(), LOG_WARNING, in)
}
func (l *ULog) Info(in any) {
	l.Log(p.Now(), LOG_INFO, in)
}
func (l *ULog) Debug(in any) {
	l.Log(p.Now(), LOG_DEBUG, in)
}
func (l *ULog) ErrorTime(now time.Time, in any) {
	l.Log(now, LOG_ERR, in)
}
func (l *ULog) WarnTime(now time.Time, in any) {
	l.Log(now, LOG_WARNING, in)
}
func (l *ULog) InfoTime(now time.Time, in any) {
	l.Log(now, LOG_INFO, in)
}
func (l *ULog) DebugTime(now time.Time, in any) {
	l.Log(now, LOG_DEBUG, in)
}
