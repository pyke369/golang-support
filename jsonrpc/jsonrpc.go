package jsonrpc

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/http/httputil"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pyke369/golang-support/rcache"
	"github.com/pyke369/golang-support/ustr"
	"github.com/pyke369/golang-support/uuid"
)

const (
	LOW_RESERVED_CODE             = -32768
	HIGH_RESERVED_CODE            = -32000
	PARSE_ERROR_CODE              = -32700
	PARSE_ERROR_MESSAGE           = "parse error"
	INVALID_REQUEST_CODE          = -32600
	INVALID_REQUEST_MESSAGE       = "invalid request"
	METHOD_NOT_FOUND_CODE         = -32601
	METHOD_NOT_FOUND_MESSAGE      = "method not found"
	METHOD_NOT_AUTHORIZED_CODE    = -32601
	METHOD_NOT_AUTHORIZED_MESSAGE = "method not authorized"
	INVALID_PARAMS_CODE           = -32602
	INVALID_PARAMS_MESSAGE        = "invalid params"
	INTERNAL_ERROR_CODE           = -32603
	INTERNAL_ERROR_MESSAGE        = "internal error"
	TIMEOUT_ERROR_CODE            = -32070
	TIMEOUT_ERROR_MESSAGE         = "timeout"
)

type CONTEXT_KEY string

type CALL struct {
	Method       string
	Params       any
	Notification bool
	Result       any
	Error        *ERROR
	Id           string
	id           string
	paired       bool
}

type TRANSPORT_OPTIONS struct {
	URL       string
	Headers   map[string]string
	Timeout   time.Duration
	Context   any
	Tracer    *os.File
	Colorize  bool
	Transport *http.Transport
}

type TRANSPORT func([]byte, any) ([]byte, error)

type REQUEST struct {
	JSONRPC string
	Id      any
	Method  string `json:"method"`
	Params  any
}

type RESPONSE struct {
	Id     any
	Result any
	Error  *ERROR
}

type ERROR struct {
	Code    int
	Message string
	Data    any
}

type ROUTE struct {
	Handler HANDLER
	Context any
}

type HANDLER func(map[string]any, any) (any, *ERROR)

var (
	httpDefaultTransport *http.Transport
	templateMatcher      = regexp.MustCompile(`\{\{\s*([^\}\s]+)\s*\}\}`)
	sizeMatcher          = regexp.MustCompile(`^(\d+(?:\.\d*)?)\s*([KMGTP]?)(B?)$`)
	durationMatcher      = regexp.MustCompile(`^(\d+)(Y|MO|D|H|MN|S|MS|US)?$`)
	timeMatcher          = regexp.MustCompile(`^(?:(\d+):)?(\d{2}):(\d{2})(?:\.(\d{1,3}))?$`)
)

func init() {
	httpDefaultTransport = http.DefaultTransport.(*http.Transport).Clone()
	httpDefaultTransport.MaxIdleConnsPerHost = 16
	httpDefaultTransport.IdleConnTimeout = 15 * time.Second
	httpDefaultTransport.DisableCompression = true
	httpDefaultTransport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13}
}

func DefaultTransport(in []byte, tcontext any) (out []byte, err error) {
	options, ok := tcontext.(TRANSPORT_OPTIONS)
	if !ok {
		return nil, errors.New(`jsonrpc: invalid context`)
	}
	if !strings.HasPrefix(options.URL, "http://") && !strings.HasPrefix(options.URL, "https://") {
		return nil, errors.New(`jsonrpc: invalid URL in default transport options`)
	}
	if options.Timeout == 0 {
		options.Timeout = 10 * time.Second
	}
	options.Timeout = min(60*time.Second, max(100*time.Millisecond, options.Timeout))
	if options.Transport == nil {
		options.Transport = httpDefaultTransport
	}
	if options.Tracer != nil {
		if info, err := options.Tracer.Stat(); err == nil {
			if info.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice|os.ModeCharDevice {
				options.Colorize = false
			}

		} else {
			options.Colorize = false
		}
	}
	if request, err := http.NewRequest("POST", options.URL, bytes.NewBuffer(in)); err == nil {
		if options.Context != nil {
			request = request.WithContext(context.WithValue(request.Context(), CONTEXT_KEY("jsonrpc"), options.Context))
		}
		for key, value := range options.Headers {
			request.Header.Set(key, value)
		}
		request.Header.Set("Content-Type", "application/json")
		if options.Tracer != nil {
			// the whole request (incl. body) is passed verbatim to the tracer Write() function (when provided),
			// with potential sensitive information: it should not be directly wired to production logs.
			if content, err := httputil.DumpRequestOut(request, true); err == nil {
				if options.Colorize {
					content = append([]byte("\x1b[32m▶\x1b[m "), bytes.ReplaceAll(content, []byte("\n"), []byte("\n\x1b[32m▶\x1b[m "))...)

				} else {
					content = append([]byte("▶ "), bytes.ReplaceAll(content, []byte("\n"), []byte("\n▶ "))...)
				}
				content = append(bytes.ReplaceAll(content, []byte{'\r'}, []byte{}), "\n\n"...)
				options.Tracer.Write(content)
			}
		}

		client := &http.Client{
			Transport: options.Transport,
			Timeout:   options.Timeout,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		if response, err := client.Do(request); err == nil {
			if options.Tracer != nil {
				// the whole response (excl. body) is passed verbatim to the tracer Write() function (when provided),
				// with potential sensitive information: it should not be directly wired to production logs.
				if content, err := httputil.DumpResponse(response, false); err == nil {
					if options.Colorize {
						content = append([]byte("\x1b[31m◀\x1b[m "), bytes.ReplaceAll(content, []byte("\n"), []byte("\n\x1b[31m◀\x1b[m "))...)

					} else {
						content = append([]byte("◀ "), bytes.ReplaceAll(content, []byte("\n"), []byte("\n◀ "))...)
					}
					content = append(bytes.ReplaceAll(content, []byte{'\r'}, []byte{}), "\n\n"...)
					options.Tracer.Write(content)
				}
			}

			out, err = io.ReadAll(io.LimitReader(response.Body, 256<<10))
			response.Body.Close()
			if err != nil {
				return nil, ustr.Wrap(err, "jsonrpc")
			}
			if response.StatusCode/100 != 2 {
				return nil, errors.New("jsonrpc: HTTP error " + strconv.Itoa(response.StatusCode))
			}
			if mtype, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mtype != "application/json" {
				return nil, errors.New("jsonrpc: invalid content type")
			}

		} else {
			return nil, ustr.Wrap(err, "jsonrpc")
		}

	} else {
		return nil, ustr.Wrap(err, "jsonrpc")
	}

	return
}

func Request(calls []*CALL) (payload []byte, err error) {
	payload = make([]byte, 0, 128)
	if len(calls) > 1 {
		payload = append(payload, '[')
	}
	for index, call := range calls {
		if call.Method == "" {
			return nil, errors.New("jsonrpc: invalid method for call #" + strconv.Itoa(index))
		}
		call.id = call.Id
		if call.Notification {
			call.id = ""

		} else if call.Id == "" {
			call.id = uuid.New().String()
		}
		payload = append(payload, `{"jsonrpc":"2.0","method":`...)
		if value, err := json.Marshal(call.Method); err == nil {
			payload = append(payload, value...)
		}
		if !call.Notification {
			payload = append(payload, `,"id":`...)
			value, err := json.Marshal(call.id)
			if err != nil {
				return nil, ustr.Wrap(err, "jsonrpc")
			}
			payload = append(payload, value...)
		}
		if call.Params != nil {
			value, err := json.Marshal(call.Params)
			if err != nil {
				return nil, ustr.Wrap(err, "jsonrpc")
			}
			payload = append(payload, `,"params":`...)
			if len(value) > 0 && value[0] != '[' && value[0] != '{' {
				payload = append(payload, '[')
				payload = append(payload, value...)
				payload = append(payload, ']')

			} else {
				payload = append(payload, value...)
			}
		}
		payload = append(payload, '}')
		if index < len(calls)-1 {
			payload = append(payload, ',')
		}
	}
	if len(calls) > 1 {
		payload = append(payload, ']')
	}

	return
}

func Response(payload []byte, calls []*CALL) (results []*CALL, err error) {
	if payload == nil {
		payload = []byte("[]")
	}
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 {
		return nil, errors.New("jsonrpc: empty payload")
	}
	if len(payload) > 256<<10 {
		return nil, errors.New("jsonrpc: payload too large")
	}

	if payload[0] != '[' {
		payload = append([]byte("["), payload...)
		payload = append(payload, ']')
	}
	responses, ids := []RESPONSE{}, map[string]*CALL{}
	if err := json.Unmarshal(payload, &responses); err != nil {
		return nil, ustr.Wrap(err, "jsonrpc")
	}
	if calls == nil {
		calls = []*CALL{}
	}
	for _, call := range calls {
		if call.id != "" {
			ids[call.id] = call
		}
	}
	for _, response := range responses {
		id := String(response.Id)
		if value := Number(response.Id); value != 0 {
			id = strconv.FormatInt(int64(value), 10)
		}
		if len(ids) != 0 {
			if call, exists := ids[id]; exists {
				call.Result, call.Error, call.paired = response.Result, response.Error, true
			}

		} else {
			calls = append(calls, &CALL{Id: id, Result: response.Result, Error: response.Error})
		}
	}
	if len(ids) != 0 {
		for _, call := range calls {
			if !call.Notification && !call.paired {
				call.Error = &ERROR{Code: INTERNAL_ERROR_CODE, Message: INTERNAL_ERROR_MESSAGE}
			}
		}
	}

	return calls, nil
}

func Call(calls []*CALL, transport TRANSPORT, tcontext any) (results []*CALL, err error) {
	if len(calls) == 0 {
		return nil, errors.New(`jsonrpc: no call provided`)
	}
	if transport == nil {
		if _, ok := tcontext.(TRANSPORT_OPTIONS); !ok {
			return nil, errors.New(`jsonrpc: invalid context for default transport`)
		}
		transport = DefaultTransport
	}
	in, err := Request(calls)
	if err != nil {
		return nil, ustr.Wrap(err, "jsonrpc")
	}
	out, err := transport(in, tcontext)
	if err != nil {
		return nil, ustr.Wrap(err, "jsonrpc")
	}

	return Response(out, calls)
}

func Handle(in []byte, routes map[string]*ROUTE, extra ...any) (out []byte) {
	var fatal *RESPONSE

	in, out = bytes.TrimSpace(in), []byte{}
	batch := true
	requests, responses := []REQUEST{}, map[any]*RESPONSE{}
	if len(in) == 0 || len(in) > 256<<10 {
		fatal = &RESPONSE{Error: &ERROR{Code: PARSE_ERROR_CODE, Message: PARSE_ERROR_MESSAGE}}

	} else {
		if in[0] != '[' {
			batch = false
			in = append([]byte{'['}, in...)
			in = append(in, ']')
		}
		if json.Unmarshal(in, &requests) != nil {
			fatal = &RESPONSE{Error: &ERROR{Code: PARSE_ERROR_CODE, Message: PARSE_ERROR_MESSAGE}}

		} else {
			concurrency := 1
			if len(extra) > 1 {
				if value := int(Number(extra[1])); value > 0 {
					concurrency = min(16, value)
				}
			}
			if len(requests) == 0 || len(requests) > concurrency {
				fatal = &RESPONSE{Error: &ERROR{Code: INVALID_REQUEST_CODE, Message: INVALID_REQUEST_MESSAGE}}

			} else {
				accepted, ids, running, sink := make([]REQUEST, 0, len(requests)), map[any]struct{}{}, 0, make(chan *RESPONSE, len(requests))
				for _, request := range requests {
					switch request.Id.(type) {
					case nil, string, float64:

					default:
						continue
					}
					if request.JSONRPC != "2.0" || request.Method == "" {
						if request.Id != nil {
							responses[request.Id] = &RESPONSE{Id: request.Id, Error: &ERROR{Code: INVALID_REQUEST_CODE, Message: INVALID_REQUEST_MESSAGE}}
						}
						continue
					}
					if request.Id != nil {
						if _, exists := ids[request.Id]; exists && fatal == nil {
							fatal = &RESPONSE{Error: &ERROR{Code: INVALID_REQUEST_CODE, Message: INVALID_REQUEST_MESSAGE}}
							break
						}
						ids[request.Id] = struct{}{}
					}
					accepted = append(accepted, request)
				}
				requests = accepted
				if fatal == nil {
					for _, request := range requests {
						if _, exists := responses[request.Id]; exists {
							continue
						}
						if routes == nil || routes[request.Method] == nil || routes[request.Method].Handler == nil {
							if request.Id != nil {
								responses[request.Id] = &RESPONSE{Id: request.Id, Error: &ERROR{Code: METHOD_NOT_FOUND_CODE, Message: METHOD_NOT_FOUND_MESSAGE}}
							}
							continue
						}

						if request.Params != nil {
							if kind := reflect.TypeOf(request.Params).Kind(); kind != reflect.Slice && kind != reflect.Map {
								if request.Id != nil {
									responses[request.Id] = &RESPONSE{Id: request.Id, Error: &ERROR{Code: INVALID_REQUEST_CODE, Message: INVALID_REQUEST_MESSAGE}}
								}
								continue

							} else if kind == reflect.Slice {
								params := map[string]any{}
								for index, value := range request.Params.([]any) {
									params["_"+strconv.Itoa(index)] = value
								}
								request.Params = params
							}

						} else {
							request.Params = map[string]any{}
						}

						running++
						go func(request REQUEST) {
							defer func() {
								if recover() != nil {
									sink <- &RESPONSE{Id: request.Id, Error: &ERROR{Code: INTERNAL_ERROR_CODE, Message: INTERNAL_ERROR_MESSAGE}}
								}
							}()

							ctx := routes[request.Method].Context
							if ctx == nil && len(extra) > 0 {
								ctx = extra[0]
							}
							if result, err := routes[request.Method].Handler(request.Params.(map[string]any), ctx); err != nil {
								sink <- &RESPONSE{Id: request.Id, Error: err}

							} else {
								sink <- &RESPONSE{Id: request.Id, Result: result}
							}
						}(request)
					}

					if running != 0 {
						timeout := time.NewTimer(8 * time.Second)
						defer timeout.Stop()

						for running > 0 {
							select {
							case response := <-sink:
								if response.Id != nil {
									responses[response.Id] = response
								}
								running--

							case <-timeout.C:
								for _, request := range requests {
									if request.Id != nil {
										if _, exists := responses[request.Id]; !exists {
											responses[request.Id] = &RESPONSE{Id: request.Id, Error: &ERROR{Code: TIMEOUT_ERROR_CODE, Message: TIMEOUT_ERROR_MESSAGE}}
										}
									}
								}
								running = 0
							}
						}
					}
				}
			}
		}
	}

	if fatal != nil && fatal.Error != nil {
		out = append(out, `{"jsonrpc":"2.0","error":{"code":`...)
		out = strconv.AppendInt(out, int64(fatal.Error.Code), 10)
		if value, err := json.Marshal(fatal.Error.Message); err == nil {
			out = append(out, `,"message":`...)
			out = append(out, value...)
		}
		if fatal.Error.Data != nil {
			if data, err := json.Marshal(fatal.Error.Data); err == nil {
				out = append(out, `,"data":`...)
				out = append(out, data...)
			}
		}
		out = append(out, `}}`...)
		return out
	}

	if len(responses) == 0 {
		return nil
	}

	if batch {
		out = append(out, '[')
	}
	index := 0
	for id, response := range responses {
		out = append(out, `{"jsonrpc":"2.0","id":`...)
		if value, ok := id.(float64); ok {
			out = strconv.AppendFloat(out, value, 'f', -1, 64)
		}
		if value, ok := id.(string); ok {
			if value, err := json.Marshal(value); err == nil {
				out = append(out, value...)
			}
		}
		out = append(out, ',')
		if response.Error != nil {
			out = append(out, `"error":{"code":`...)
			out = strconv.AppendInt(out, int64(response.Error.Code), 10)
			if value, err := json.Marshal(response.Error.Message); err == nil {
				out = append(out, `,"message":`...)
				out = append(out, value...)
			}
			if response.Error.Data != nil {
				if data, err := json.Marshal(response.Error.Data); err == nil {
					out = append(out, `,"data":`...)
					out = append(out, data...)
				}
			}
			out = append(out, '}')

		} else {
			out = append(out, `"result":`...)
			if result, err := json.Marshal(response.Result); err == nil {
				out = append(out, result...)

			} else {
				out = append(out, `null`...)
			}
		}
		out = append(out, '}')
		if index < len(responses)-1 {
			out = append(out, ',')
		}
		index++
	}
	if batch {
		out = append(out, ']')
	}

	return out
}

func Flatten(in any, out map[string]string, filter map[string][2]string, extra ...string) {
	sep := "."
	if len(extra) > 0 && extra[0] != "" {
		sep = extra[0]
	}
	flatten(in, out, sep, "", 1)

	filtered := map[string]string{}
done:
	for fpath, fvalue := range filter {
		fpath, fvalue[0], fvalue[1] = strings.TrimSpace(fpath), strings.TrimSpace(fvalue[0]), strings.TrimSpace(fvalue[1])
		for _, replace := range templateMatcher.FindAllStringSubmatch(fpath, -1) {
			fpath = strings.Replace(fpath, replace[0], out[replace[1]], 1)
		}

		if strings.HasPrefix(fpath, "~") {
			if matcher, err := rcache.Get(strings.TrimSpace(strings.TrimPrefix(fpath, "~"))); err == nil {
				for path := range out {
					if captures := matcher.FindStringSubmatch(path); captures != nil {
						if fvalue[0] != "" {
							if matcher, err := rcache.Get(fvalue[0]); err != nil || !matcher.MatchString(out[path]) {
								filtered = map[string]string{}
								break done
							}
						}
						if key := fvalue[1]; key != "" {
							for index := 1; index < len(captures); index++ {
								key = strings.ReplaceAll(key, `${`+strconv.Itoa(index)+`}`, captures[index])
							}
							value := filtered[key]
							if value != "" {
								value += " "
							}
							filtered[key] = value + out[path]
						}
					}
				}
			}

		} else {
			value, exists := out[fpath]
			if fvalue[0] != "" {
				if !exists {
					filtered = map[string]string{}
					break
				}
				if matcher, err := rcache.Get(fvalue[0]); err != nil || !matcher.MatchString(value) {
					filtered = map[string]string{}
					break
				}
			}
			if fvalue[1] != "" && exists {
				filtered[fvalue[1]] = strings.TrimSpace(value)
			}
		}
	}
	for key := range out {
		delete(out, key)
	}
	for key, value := range filtered {
		out[key] = value
	}
}

func flatten(in any, out map[string]string, sep, path string, level int) {
	level++
	if level > 128 {
		return
	}

	if item, ok := in.(map[string]any); ok && len(item) != 0 {
		for key, value := range item {
			kpath := key
			if path != "" {
				kpath = path + sep + kpath
			}
			flatten(value, out, sep, kpath, level)
		}

	} else if item, ok := in.([]any); ok && len(item) != 0 {
		for index, value := range item {
			kpath := "[" + strconv.Itoa(index) + "]"
			if path != "" {
				kpath = path + sep + kpath
			}
			flatten(value, out, sep, kpath, level)
		}

	} else if value, ok := in.(bool); ok {
		if value {
			out[path] = "true"

		} else {
			out[path] = "false"
		}

	} else if value := Number(in); value != 0 {
		if float64(int64(value)) != value {
			out[path] = strconv.FormatFloat(value, 'f', -1, 64)

		} else {
			out[path] = strconv.FormatInt(int64(value), 10)
		}

	} else if value, ok := in.(string); ok {
		if value := strings.TrimSpace(value); value != "" {
			out[path] = strings.TrimSpace(value)
		}

	} else if in == nil {
		out[path] = ""
	}
}

func Boolean(in any) bool {
	if cast, ok := in.(bool); ok {
		return cast
	}
	if value, ok := in.(int); ok {
		return value > 0
	}
	if value, ok := in.(string); ok {
		if value = strings.TrimSpace(value); value != "" {
			asn, _ := strconv.Atoi(value)
			if asn > 0 || strings.EqualFold(value, "true") || strings.EqualFold(value, "y") || strings.EqualFold(value, "yes") || strings.EqualFold(value, "on") {
				return true
			}
		}
		return false
	}

	return false
}

func String(in any, fallback ...string) string {
	if cast, ok := in.(string); ok {
		if cast == "" && len(fallback) != 0 {
			return fallback[0]
		}
		return cast
	}
	if len(fallback) != 0 {
		return fallback[0]
	}

	return ""
}

func Number(in any, fallback ...float64) float64 {
	if in != nil {
		switch reflect.TypeOf(in).Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			return float64(reflect.ValueOf(in).Int())

		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			return float64(reflect.ValueOf(in).Uint())

		case reflect.Float32, reflect.Float64:
			return reflect.ValueOf(in).Float()

		case reflect.String:
			if value, err := strconv.ParseFloat(reflect.ValueOf(in).String(), 64); err == nil && !math.IsNaN(value) && !math.IsInf(value, 0) {
				return value
			}
		}
		if len(fallback) == 0 {
			if value, ok := in.(bool); ok && value {
				return 1.0
			}
		}
	}
	if len(fallback) != 0 {
		return fallback[0]
	}

	return 0.0
}

func Integer(in any, fallback ...int64) int64 {
	nfallback := int64(0)
	if len(fallback) != 0 {
		nfallback = fallback[0]
	}

	value := Number(in, float64(nfallback))
	if math.IsNaN(value) || math.IsInf(value, 0) || value < float64(math.MinInt64) || value > float64(math.MaxInt64) {
		if len(fallback) != 0 {
			return fallback[0]
		}
		return 0
	}

	return int64(value)
}

func Slice(in any) (out []any) {
	if cast, ok := in.([]any); ok {
		return cast
	}
	if value := reflect.ValueOf(in); value.Kind() == reflect.Slice {
		out = make([]any, value.Len())
		for index := 0; index < value.Len(); index++ {
			out[index] = value.Index(index).Interface()
		}
		return
	}

	return []any{}
}

func SliceItem(in any, index int) any {
	sin := Slice(in)
	if index < 0 || index >= len(sin) {
		return nil
	}

	return sin[index]
}

func StringSlice(in any, extra ...bool) (out []string) {
	noempty := len(extra) > 0 && extra[0]
	if cast, ok := in.([]string); ok {
		if !noempty {
			return cast
		}
		out = []string{}
		for _, item := range cast {
			if strings.TrimSpace(item) != "" {
				out = append(out, item)
			}
		}
		return
	}

	out = []string{}
	for _, item := range Slice(in) {
		value := String(item)
		if !noempty || strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}

	if value, ok := in.(string); ok {
		if !noempty || strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}

	return
}

func StringSliceItem(in any, index int) string {
	ssin := StringSlice(in)
	if index < 0 || index >= len(ssin) {
		return ""
	}

	return ssin[index]
}

func NumberSlice(in any, extra ...bool) (out []float64) {
	noempty := len(extra) > 0 && extra[0]
	if cast, ok := in.([]float64); ok {
		if !noempty {
			return cast
		}
		out = []float64{}
		for _, value := range cast {
			if value != 0 {
				out = append(out, value)
			}
		}
		return
	}

	out = []float64{}
	for _, item := range Slice(in) {
		value := Number(item)
		if !noempty || value != 0 {
			out = append(out, value)
		}
	}

	return
}

func NumberSliceItem(in any, index int) float64 {
	nsin := NumberSlice(in)
	if index < 0 || index >= len(nsin) {
		return 0.0
	}

	return nsin[index]
}

func Map(in any) (out map[string]any) {
	if cast, ok := in.(map[string]any); ok {
		return cast
	}
	if value := reflect.ValueOf(in); value.Kind() == reflect.Map {
		out = make(map[string]any, value.Len())
		iterator := value.MapRange()
		for iterator.Next() {
			out[iterator.Key().String()] = iterator.Value().Interface()
		}
		return
	}

	return map[string]any{}
}

func StringMap(in any, extra ...bool) (out map[string]string) {
	noempty := len(extra) > 0 && extra[0]
	if cast, ok := in.(map[string]string); ok {
		if !noempty {
			return cast
		}
		out = map[string]string{}
		for key, value := range cast {
			if strings.TrimSpace(value) != "" {
				out[key] = value
			}
		}
		return
	}

	out = map[string]string{}
	for key, item := range Map(in) {
		value := String(item)
		if !noempty || strings.TrimSpace(value) != "" {
			out[key] = value
		}
	}

	return
}

func NumberMap(in any, extra ...bool) (out map[string]float64) {
	noempty := len(extra) > 0 && extra[0]
	if cast, ok := in.(map[string]float64); ok {
		if !noempty {
			return cast
		}
		out = map[string]float64{}
		for key, value := range cast {
			if value != 0 {
				out[key] = value
			}
		}
		return
	}

	out = map[string]float64{}
	for key, item := range Map(in) {
		value := Number(item)
		if !noempty || value != 0 {
			out[key] = value
		}
	}

	return
}

func IntegerMap(in any, extra ...bool) (out map[string]int) {
	out = map[string]int{}
	for key, value := range NumberMap(in, extra...) {
		out[key] = int(value)
	}

	return
}

func KeysLength(in any) (out int) {
	for key := range Map(in) {
		out = max(len(key), out)
	}

	return
}

func MapKeys(in any) (out []string) {
	for key := range Map(in) {
		out = append(out, key)
	}
	sort.Strings(out)

	return
}

func InvertMap(in map[string]string) (out map[string]string) {
	out = map[string]string{}
	for key, value := range in {
		out[value] = key
	}

	return
}

func Size(in string, fallback int64, extra ...bool) int64 {
	return SizeBounds(in, fallback, 0, math.MaxInt64, extra...)
}

func SizeBounds(in string, fallback, lowest, highest int64, extra ...bool) (out int64) {
	if captures := sizeMatcher.FindStringSubmatch(strings.TrimSpace(strings.ToUpper(in))); captures != nil {
		value, err := strconv.ParseFloat(captures[1], 64)
		if err != nil {
			return fallback
		}
		scale := float64(1000)
		if captures[3] == "B" || (len(extra) != 0 && extra[0]) {
			scale = float64(1024)
		}
		out = int64(value * math.Pow(scale, float64(strings.Index("_KMGTP", captures[2]))))
		return max(min(out, highest), max(0, lowest))
	}

	return fallback
}

func Duration(in string, fallback float64) time.Duration {
	return DurationBounds(in, fallback, 0, math.MaxFloat64)
}

func DurationBounds(in string, fallback, lowest, highest float64) (out time.Duration) {
	in = strings.TrimSpace(in)

	value := float64(0.0)
	if captures := durationMatcher.FindAllStringSubmatch(strings.ToUpper(in), -1); captures != nil {
		for index := 0; index < len(captures); index++ {
			if uvalue, err := strconv.ParseFloat(captures[index][1], 64); err == nil {
				switch captures[index][2] {
				case "Y":
					value += uvalue * 86400 * 365.256

				case "MO":
					value += uvalue * 86400 * 365.256 / 12

				case "D":
					value += uvalue * 86400

				case "H":
					value += uvalue * 3600

				case "MN":
					value += uvalue * 60

				case "S":
					value += uvalue

				case "":
					value += uvalue

				case "MS":
					value += uvalue / 1000

				case "US":
					value += uvalue / 1000000
				}
			}
		}

	} else if captures := timeMatcher.FindStringSubmatch(in); captures != nil {
		hours, _ := strconv.ParseFloat(captures[1], 64)
		minutes, _ := strconv.ParseFloat(captures[2], 64)
		seconds, _ := strconv.ParseFloat(captures[3], 64)
		milliseconds, _ := strconv.ParseFloat(captures[4], 64)
		value = (hours * 3600) + (min(minutes, 59) * 60) + min(seconds, 59) + (milliseconds / 1000)

	} else {
		value = fallback
	}

	return time.Duration(max(min(value, min(highest, float64(math.MaxInt64/int64(time.Second)))), max(0, lowest)) * float64(time.Second))
}
