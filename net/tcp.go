package net

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pyke369/golang-support/uhash"
	"github.com/pyke369/golang-support/ustr"
)

var (
	sniMatcher  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	proxyHeader = []byte{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a}
)

type TCPAddr struct {
	addr string
	port string
}

func (a TCPAddr) Network() string {
	return "tcp"
}

func (a TCPAddr) String() string {
	return net.JoinHostPort(a.addr, a.port)
}

type ProxyState int

const (
	ProxyValidatePeer ProxyState = iota
	ProxyValidateAddresses
	ProxyValidateAttributes
)

type TCPOptions struct {
	ReuseAddr   bool
	ReusePort   bool
	ReadBuffer  int
	WriteBuffer int
	MaxConn     int
	Callback    func(net.Conn)
	Proxy       func(*TCPConn, ProxyState) bool
	TLS         func(*TCPConn, string, []byte) bool
}

type TCPConn struct {
	options   *TCPOptions
	conn      *net.TCPConn
	listener  *TCPListener
	closeOnce sync.Once
	proxied   atomic.Bool
	tlsed     atomic.Bool
	hijacked  atomic.Bool
	local     atomic.Pointer[TCPAddr]
	remote    atomic.Pointer[TCPAddr]
	attrs     atomic.Pointer[map[int][]byte]
}

func (c *TCPConn) Read(b []byte) (n int, err error) {
	n, err = c.conn.Read(b)
	if n == 0 && err != nil {
		return 0, err
	}

	// PROXYv2
	if c.options.Proxy != nil && !c.proxied.Swap(true) {
		if n >= 16 && bytes.Equal(b[:12], proxyHeader) {
			size, offset := 16+int(binary.BigEndian.Uint16(b[14:])), 16
			if size > len(b) || n < size || (b[12] != 0x20 && b[12] != 0x21) || (b[12] == 0x21 && b[13] != 0x11 && b[13] != 0x21) {
				c.Close()
				return 0, net.ErrClosed
			}
			if !c.options.Proxy(c, ProxyValidatePeer) {
				c.Close()
				return 0, net.ErrClosed
			}

			if b[12] == 0x21 {
				switch {
				case b[13] == 0x11 && offset <= size-12: // ipv4
					c.remote.Store(&TCPAddr{
						addr: net.IPv4(b[offset], b[offset+1], b[offset+2], b[offset+3]).String(),
						port: ustr.Int(int(binary.BigEndian.Uint16(b[offset+8:]))),
					})
					c.local.Store(&TCPAddr{
						addr: net.IPv4(b[offset+4], b[offset+5], b[offset+6], b[offset+7]).String(),
						port: ustr.Int(int(binary.BigEndian.Uint16(b[offset+10:]))),
					})
					offset += 12

				case b[13] == 0x21 && offset <= size-36: // ipv6
					c.remote.Store(&TCPAddr{
						addr: net.IP(b[offset : offset+16]).String(),
						port: ustr.Int(int(binary.BigEndian.Uint16(b[offset+32:]))),
					})
					c.local.Store(&TCPAddr{
						addr: net.IP(b[offset+16 : offset+32]).String(),
						port: ustr.Int(int(binary.BigEndian.Uint16(b[offset+34:]))),
					})
					offset += 36

				default:
					c.Close()
					return 0, net.ErrClosed
				}
				if !c.options.Proxy(c, ProxyValidateAddresses) {
					c.Close()
					return 0, net.ErrClosed
				}

				var attrs map[int][]byte

				for offset <= size-3 { // tlvs
					if offset+3 > size {
						c.Close()
						return 0, net.ErrClosed
					}
					key, length := int(b[offset]), int(binary.BigEndian.Uint16(b[offset+1:]))
					if offset+3+length > size {
						c.Close()
						return 0, net.ErrClosed
					}
					if key != 4 { // NOOP
						if attrs == nil {
							attrs = map[int][]byte{}
						}
						value := make([]byte, length)
						copy(value, b[offset+3:offset+3+length])
						attrs[key] = value
						if key == 3 { // CRC32C
							if length != 4 {
								c.Close()
								return 0, net.ErrClosed
							}
							copy(b[offset+3:], []byte{0, 0, 0, 0})
						}
					}
					offset += 3 + length
				}
				if attrs != nil {
					if value, exists := attrs[3]; exists && len(value) == 4 { // CRC32C
						delete(attrs, 3)
						if uhash.Sum32(b[:size]) != binary.BigEndian.Uint32(value) {
							c.remote.Store(nil)
							c.local.Store(nil)
							attrs = nil
							c.Close()
							return 0, net.ErrClosed
						}
					}
					c.attrs.Store(&attrs)
				}

				if !c.options.Proxy(c, ProxyValidateAttributes) {
					c.Close()
					return 0, net.ErrClosed
				}
			}

			if n > size {
				copy(b, b[size:n])
			}
			n -= size
		}
	}

	if n == 0 {
		n, err = c.conn.Read(b)
		if err != nil {
			return 0, err
		}
	}

	// TLS
	if !c.tlsed.Swap(true) && c.options.TLS != nil {
		if n >= 44 && b[0] == 0x16 && b[1] == 3 && b[2] >= 1 { // TLS1.0+ handshake
			if b[5] == 1 { // ClientHello message
				if b[9] == 3 && b[10] >= 1 { // TLS1.0+ client
					offset := 43
					if length := int(b[43]); offset+1+length <= n { // ignore session-id
						offset += 1 + length
						if offset+2 <= n {
							if length := int(binary.BigEndian.Uint16(b[offset:])); length%2 == 0 && offset+2+length < n { // ignore cyphers
								offset += 2 + length
								if length := int(b[offset]); offset+1+length < n-1 { // ignore compression
									offset += 1 + length
									end := min(offset+2+int(binary.BigEndian.Uint16(b[offset:])), n)
									offset += 2
									for offset < end-4 { // extensions
										if length < 0 || offset+4+length > end {
											break
										}
										key, length := int(binary.BigEndian.Uint16(b[offset:])), int(binary.BigEndian.Uint16(b[offset+2:]))
										if key == 0x0000 { // SNI
											if length < 5 || offset+4+length > end {
												break
											}
											sni := b[offset+4 : offset+4+length]
											if int(binary.BigEndian.Uint16(sni)) != length-2 || sni[2] != 0 || int(binary.BigEndian.Uint16(sni[3:])) != length-5 {
												break
											}
											name := strings.TrimSuffix(strings.ToLower(string(sni[5:])), ".")
											if !sniMatcher.MatchString(name) || len(name) > 253 {
												c.Close()
												return 0, net.ErrClosed
											}
											c.hijacked.Store(true)
											if c.options.TLS(c, name, bytes.Clone(b[:n])) {
												return 0, net.ErrClosed
											}
											c.hijacked.Store(false)
											break
										}
										offset += 4 + length
									}
								}
							}
						}
					}
				}
			}
		}
	}

	return n, err
}

func (c *TCPConn) Write(b []byte) (n int, err error) {
	return c.conn.Write(b)
}

func (c *TCPConn) Close() error {
	if c.hijacked.Load() {
		return nil
	}

	err := c.conn.Close()
	c.closeOnce.Do(func() {
		if c.listener.accept != nil {
			<-c.listener.accept
		}
	})

	return err
}

// if true is returned by the TLS() callback, Close() above is a no-op. the
// new owner of the connection must call CloseHijacked() when done with it.
func (c *TCPConn) CloseHijacked() error {
	if !c.hijacked.Load() {
		return nil
	}

	err := c.conn.Close()
	c.closeOnce.Do(func() {
		if c.listener.accept != nil {
			<-c.listener.accept
		}
	})

	return err
}

func (c *TCPConn) LocalAddr() net.Addr {
	if value := c.local.Load(); value != nil {
		return *value
	}

	return c.conn.LocalAddr()
}

func (c *TCPConn) PeerAddr() net.Addr {
	return c.conn.RemoteAddr()
}
func (c *TCPConn) RemoteAddr() net.Addr {
	if value := c.remote.Load(); value != nil {
		return *value
	}

	return c.PeerAddr()
}

func (c *TCPConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *TCPConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *TCPConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *TCPConn) Attrs() map[int][]byte {
	if attrs := c.attrs.Load(); attrs != nil {
		return maps.Clone(*attrs)
	}

	return nil
}

func (c *TCPConn) Attr(attr int) []byte {
	if attrs := c.attrs.Load(); attrs != nil {
		return (*attrs)[attr]
	}

	return nil
}

type TCPListener struct {
	options   *TCPOptions
	listener  *net.TCPListener
	accept    chan struct{}
	closeOnce sync.Once
	closed    chan struct{}
}

func NewTCPListener(network, address string, extra ...*TCPOptions) (listener *TCPListener, err error) {
	options := &TCPOptions{}
	if len(extra) != 0 && extra[0] != nil {
		options = extra[0]
	}
	config := net.ListenConfig{
		Control: func(network, address string, conn syscall.RawConn) (err error) {
			cerr := conn.Control(func(handle uintptr) {
				if options.ReuseAddr {
					if rerr := reuseAddr(handle); rerr != nil {
						err = rerr
					}
				}
				if err == nil {
					if options.ReusePort {
						if rerr := reusePort(handle); rerr != nil {
							err = rerr
						}
					}
				}
			})
			if cerr != nil {
				return cerr
			}
			return
		},
	}
	clistener, err := config.Listen(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	tlistener, ok := clistener.(*net.TCPListener)
	if !ok {
		return nil, errors.New("invalid listener")
	}

	listener = &TCPListener{options: options, listener: tlistener, closed: make(chan struct{})}
	maxconn := options.MaxConn
	if maxconn <= 0 {
		maxconn = 4 << 10
	}
	listener.accept = make(chan struct{}, min(4<<10, maxconn))

	return
}

func (l *TCPListener) Close() error {
	err := l.listener.Close()
	l.closeOnce.Do(func() { close(l.closed) })

	return err
}

func (l *TCPListener) Accept() (net.Conn, error) {
	if l.accept != nil {
		select {
		case <-l.closed:
			for {
				c, err := l.listener.AcceptTCP()
				if err != nil {
					return nil, err
				}
				c.Close()
			}

		case l.accept <- struct{}{}:
		}
	}
	conn, err := l.listener.AcceptTCP()
	if err != nil {
		if l.accept != nil {
			<-l.accept
		}
		return nil, err
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	conn.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3})
	if l.options != nil {
		if l.options.ReadBuffer > 0 {
			conn.SetReadBuffer(l.options.ReadBuffer)
		}
		if l.options.WriteBuffer > 0 {
			conn.SetWriteBuffer(l.options.WriteBuffer)
		}
		if l.options.Callback != nil {
			l.options.Callback(conn)
		}
	}

	return &TCPConn{options: l.options, conn: conn, listener: l}, nil
}

func (l *TCPListener) Addr() (addr net.Addr) {
	return l.listener.Addr()
}

type TCPFuzzer struct {
	conn *net.TCPConn
}

func NewTCPFuzzer(conn *net.TCPConn) (fuzzer *TCPFuzzer, err error) {
	if conn == nil {
		return nil, errors.New("conn is nil")
	}
	if err := conn.SetNoDelay(true); err != nil {
		return nil, err
	}

	return &TCPFuzzer{conn: conn}, nil
}

func (f *TCPFuzzer) Close() error {
	return f.conn.Close()
}
func (f *TCPFuzzer) CloseRead() error {
	return f.conn.CloseRead()
}
func (f *TCPFuzzer) CloseWrite() error {
	return f.conn.CloseWrite()
}
func (f *TCPFuzzer) File() (file *os.File, err error) {
	return f.conn.File()
}
func (f *TCPFuzzer) LocalAddr() net.Addr {
	return f.conn.LocalAddr()
}
func (f *TCPFuzzer) MultipathTCP() (bool, error) {
	return f.conn.MultipathTCP()
}
func (f *TCPFuzzer) Read(b []byte) (int, error) {
	return f.conn.Read(b)
}
func (f *TCPFuzzer) ReadFrom(r io.Reader) (int64, error) {
	return f.conn.ReadFrom(r)
}
func (f *TCPFuzzer) RemoteAddr() net.Addr {
	return f.conn.RemoteAddr()
}
func (f *TCPFuzzer) SetDeadline(t time.Time) error {
	return f.conn.SetDeadline(t)
}
func (f *TCPFuzzer) SetKeepAlive(keepalive bool) error {
	return f.conn.SetKeepAlive(keepalive)
}
func (f *TCPFuzzer) SetKeepAliveConfig(config net.KeepAliveConfig) error {
	return f.conn.SetKeepAliveConfig(config)
}
func (f *TCPFuzzer) SetKeepAlivePeriod(d time.Duration) error {
	return f.conn.SetKeepAlivePeriod(d)
}
func (f *TCPFuzzer) SetLinger(sec int) error {
	return f.conn.SetLinger(sec)
}
func (f *TCPFuzzer) SetNoDelay(noDelay bool) error {
	return nil
}
func (f *TCPFuzzer) SetReadBuffer(size int) error {
	return f.conn.SetReadBuffer(size)
}
func (f *TCPFuzzer) SetReadDeadline(t time.Time) error {
	return f.conn.SetReadDeadline(t)
}
func (f *TCPFuzzer) SetWriteBuffer(size int) error {
	return f.conn.SetWriteBuffer(size)
}
func (f *TCPFuzzer) SetWriteDeadline(t time.Time) error {
	return f.conn.SetWriteDeadline(t)
}
func (f *TCPFuzzer) SyscallConn() (syscall.RawConn, error) {
	return f.conn.SyscallConn()
}
func (f *TCPFuzzer) Write(b []byte) (int, error) {
	return f.conn.Write(b)
}
func (f *TCPFuzzer) WriteTo(w io.Writer) (int64, error) {
	return f.conn.WriteTo(w)
}
