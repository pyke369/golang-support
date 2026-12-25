package dynacert

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pyke369/golang-support/rcache"
	"github.com/pyke369/golang-support/ustr"
)

type cert struct {
	public   string
	private  string
	match    string
	matcher  *regexp.Regexp
	modified atomic.Int64
	cert     atomic.Pointer[tls.Certificate]
}

type dynacert struct {
	mu     sync.RWMutex
	closed atomic.Bool
	certs  []*cert
	done   chan struct{}
	exited chan struct{}
}

var (
	sniMatcher = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

func load(public, private string) (cert *tls.Certificate, err error) {
	info, err := os.Stat(filepath.Dir(private))
	if err != nil {
		return nil, ustr.Wrap(err, "dynacert")
	}
	if info.Mode()&0o077 != 0 {
		return nil, errors.New("dynacert: invalid key directory mode")
	}

	handle, err := os.Open(private)
	if err != nil {
		return nil, ustr.Wrap(err, "dynacert")
	}
	defer handle.Close()
	info, err = handle.Stat()
	if err != nil {
		return nil, ustr.Wrap(err, "dynacert")
	}
	if info.Mode()&0o077 != 0 {
		return nil, errors.New("dynacert: invalid key file mode")
	}
	pkey, err := io.ReadAll(handle)
	if err != nil {
		return nil, ustr.Wrap(err, "dynacert")
	}

	pcert, err := os.ReadFile(public)
	if err != nil {
		return nil, ustr.Wrap(err, "dynacert")
	}

	value, err := tls.X509KeyPair(pcert, pkey)
	if err != nil {
		return nil, err
	}
	if len(value.Certificate) == 0 {
		return nil, errors.New("dynacert: empty certificate")
	}
	if value.Leaf == nil && len(value.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(value.Certificate[0]); err == nil {
			value.Leaf = leaf
		}
	}

	return &value, nil
}

func New() (d *dynacert) {
	d = &dynacert{done: make(chan struct{}), exited: make(chan struct{})}
	go func(d *dynacert) {
		ticker := time.NewTicker(10 * time.Second)
		for {
			select {
			case <-ticker.C:

			case <-d.done:
				ticker.Stop()
				close(d.exited)
				return
			}

			d.mu.RLock()
			certs := slices.Clone(d.certs)
			d.mu.RUnlock()
			for _, entry := range certs {
				if entry.public != "" && entry.private != "" {
					if info, err := os.Stat(entry.public); err == nil {
						if info.ModTime().UnixNano() != entry.modified.Load() {
							if loaded, err := load(entry.public, entry.private); err == nil {
								entry.modified.Store(info.ModTime().UnixNano())
								entry.cert.Store(loaded)
							}
						}
					}
				}
			}
		}
	}(d)

	return
}

func (d *dynacert) Close() {
	if !d.closed.Swap(true) {
		close(d.done)
		<-d.exited
	}
	d.Clear()
}

func (d *dynacert) add(match, public, private string, certificate *tls.Certificate) (err error) {
	var matcher *regexp.Regexp

	if d.closed.Load() {
		return errors.New("dynacert: closed")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	match, public, private = strings.TrimSpace(match), filepath.Clean(public), filepath.Clean(private)
	if match == "" || match == "*" {
		match = "*"
	}

	// ~ match patterns are raw regexps and dots should be escaped
	if strings.HasPrefix(match, "~") {
		rmatch := strings.TrimSpace(strings.TrimPrefix(match, "~"))
		if rmatch == "" || len(rmatch) > 256 {
			return errors.New("dynacert: invalid regexp")
		}
		matcher, err = rcache.Get("^(?:" + strings.TrimRight(strings.TrimLeft(rmatch, "^"), "$") + ")$")
		if err != nil {
			return ustr.Wrap(err, "dynacert")
		}

	} else {
		match = strings.ToLower(match)
	}

	exists := -1
	for index, entry := range d.certs {
		if entry.match == match {
			exists = index
			break
		}
	}

	if certificate == nil {
		if exists >= 0 {
			if d.certs[exists].public != public || d.certs[exists].private != private {
				if loaded, err := load(public, private); err == nil {
					d.certs[exists] = &cert{public: public, private: private, match: match, matcher: matcher}
					d.certs[exists].cert.Store(loaded)

				} else {
					return err
				}
			}

		} else {
			add := &cert{public: public, private: private, match: match, matcher: matcher}
			if loaded, err := load(public, private); err == nil {
				add.cert.Store(loaded)

			} else {
				return err
			}
			d.certs = append(d.certs, add)
		}

	} else {
		value := &cert{match: match, matcher: matcher}
		value.cert.Store(certificate)
		if exists >= 0 {
			d.certs[exists] = value

		} else {
			d.certs = append(d.certs, value)
		}
	}

	return nil
}

func (d *dynacert) Add(match, public, private string) error {
	return d.add(match, public, private, nil)
}

func (d *dynacert) Inline(match string, public, private []byte) error {
	value, err := tls.X509KeyPair(public, private)
	if err != nil {
		return ustr.Wrap(err, "dynacert")
	}
	if value.Leaf == nil && len(value.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(value.Certificate[0]); err == nil {
			value.Leaf = leaf
		}
	}

	return d.add(match, "", "", &value)
}

func (d *dynacert) Clear() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.certs = nil
}

func (d *dynacert) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()

	return len(d.certs)
}

func valid(c *tls.Certificate) bool {
	if c == nil || c.Leaf == nil {
		return false
	}
	now := time.Now()
	return !now.Before(c.Leaf.NotBefore) && !now.After(c.Leaf.NotAfter)
}

func (d *dynacert) GetCertificate(hello *tls.ClientHelloInfo) (out *tls.Certificate, err error) {
	var fallback *cert

	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.certs) == 0 {
		return nil, errors.New("dynacert: no certificate loaded")
	}

	name := ""
	if hello != nil && hello.ServerName != "" {
		name = strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
		if !sniMatcher.MatchString(name) || len(name) > 253 {
			return nil, errors.New("dynacert: invalid sni")
		}
	}
	for pass := 1; pass <= 2; pass++ {
		for _, entry := range d.certs {
			if entry.match == "*" {
				fallback = entry
			}
			if name == "" {
				continue
			}
			if (pass == 1 && entry.matcher == nil && name == entry.match) ||
				(pass == 2 && entry.matcher != nil && entry.matcher.MatchString(name)) {
				if value := entry.cert.Load(); valid(value) {
					return value, nil
				}
			}
		}
	}
	if fallback != nil {
		if value := fallback.cert.Load(); valid(value) {
			return value, nil
		}
	}

	return nil, errors.New("dynacert: no matching certificate")
}

func (d *dynacert) MatchCertificate(name string) error {
	_, err := d.GetCertificate(&tls.ClientHelloInfo{ServerName: name})

	return err
}

func (d *dynacert) TLSConfig(in ...*tls.Config) (out *tls.Config) {
	if len(in) > 0 && in[0] != nil {
		out = in[0].Clone()
		out.Certificates, out.MaxVersion = nil, 0
		if gcfc := out.GetConfigForClient; gcfc != nil {
			out.GetConfigForClient = func(hello *tls.ClientHelloInfo) (config *tls.Config, err error) {
				config, err = gcfc(hello)
				if err == nil && config != nil {
					config = config.Clone()
					config.Certificates, config.MinVersion, config.MaxVersion, config.GetCertificate = nil, tls.VersionTLS13, 0, d.GetCertificate
				}
				return
			}
		}

	} else {
		out = &tls.Config{}
	}
	out.MinVersion, out.GetCertificate = tls.VersionTLS13, d.GetCertificate
	return
}
