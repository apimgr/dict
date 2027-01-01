package remotelog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	queueCapacity = 10000
	batchSize     = 1000
)

type Options struct {
	URL, Tenant, Token, Username, Password string
	Service, Environment                   string
	Debug                                  bool
	Secrets                                []string
	Client                                 *http.Client
	OnStatus                               func(state string, depth int, success *time.Time, failure *string)
	OnDropped                              func()
	OnWarning                              func(string)
}

type event struct {
	time  time.Time
	level string
	line  string
}

type stream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

type payload struct {
	Streams []stream `json:"streams"`
}

type Loki struct {
	options  Options
	client   *http.Client
	queue    chan event
	closing  chan struct{}
	done     chan struct{}
	once     sync.Once
	dropped  atomic.Uint64
	lastOK   atomic.Int64
	mu       sync.Mutex
	lastWarn time.Time
}

func New(options Options) (*Loki, error) {
	parsed, err := url.Parse(strings.TrimSpace(options.URL))
	if err != nil || parsed == nil || parsed.Hostname() == "" || parsed.Path != "/loki/api/v1/push" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return nil, errors.New("Loki URL must be a full /loki/api/v1/push URL without credentials or query parameters")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return nil, errors.New("Loki URL must use HTTP or HTTPS")
	}
	if parsed.Scheme == "http" && !trustedHost(parsed.Hostname()) {
		return nil, errors.New("Loki HTTP is allowed only on loopback or private networks")
	}
	if options.Token != "" && (options.Username != "" || options.Password != "") {
		return nil, errors.New("configure either Loki bearer or Basic authentication")
	}
	if (options.Username == "") != (options.Password == "") {
		return nil, errors.New("Loki Basic authentication requires both username and password")
	}
	if options.Service == "" {
		options.Service = "dict"
	}
	if options.Client == nil {
		options.Client = &http.Client{Timeout: 10 * time.Second}
	}
	sink := &Loki{options: options, client: options.Client, queue: make(chan event, queueCapacity), closing: make(chan struct{}), done: make(chan struct{})}
	go sink.run()
	return sink, nil
}

func trustedHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func (sink *Loki) Write(data []byte) (int, error) {
	length := len(data)
	queued := false
	for _, raw := range bytes.Split(data, []byte("\n")) {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		level := remoteLogLevel(line)
		if level == "debug" || level == "trace" {
			if !sink.options.Debug {
				continue
			}
		}
		for _, secret := range sink.options.Secrets {
			if secret != "" {
				line = strings.ReplaceAll(line, secret, "[REDACTED]")
			}
		}
		select {
		case sink.queue <- event{time: time.Now(), level: level, line: line}:
			queued = true
		default:
			sink.dropped.Add(1)
			sink.update("error", "queue_full")
			sink.warnDropped()
			if sink.options.OnDropped != nil {
				sink.options.OnDropped()
			}
		}
	}
	if queued {
		sink.update("idle", "")
	}
	return length, nil
}

func (sink *Loki) warnDropped() {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if time.Since(sink.lastWarn) < time.Minute {
		return
	}
	sink.lastWarn = time.Now()
	if sink.options.OnWarning != nil {
		sink.options.OnWarning("remote Loki queue full; newest log events were dropped")
	}
}

func (sink *Loki) run() {
	defer close(sink.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]event, 0, batchSize)
	for {
		select {
		case item := <-sink.queue:
			batch = append(batch, item)
			if len(batch) == batchSize {
				sink.send(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				sink.send(batch)
				batch = batch[:0]
			}
		case <-sink.closing:
			for {
				select {
				case item := <-sink.queue:
					batch = append(batch, item)
					if len(batch) == batchSize {
						sink.send(batch)
						batch = batch[:0]
					}
				default:
					if len(batch) > 0 {
						sink.send(batch)
					}
					return
				}
			}
		}
	}
}

func (sink *Loki) send(items []event) {
	sink.update("sending", "")
	groups := make(map[string][][2]string)
	for _, item := range items {
		key := item.level
		groups[key] = append(groups[key], [2]string{fmt.Sprint(item.time.UnixNano()), item.line})
	}
	streams := make([]stream, 0, len(groups))
	for level, values := range groups {
		labels := map[string]string{"service": sink.options.Service, "level": level}
		if sink.options.Environment != "" {
			labels["environment"] = sink.options.Environment
		}
		streams = append(streams, stream{Stream: labels, Values: values})
	}
	body, err := json.Marshal(payload{Streams: streams})
	if err != nil {
		sink.update("error", "encode_error")
		return
	}
	var response *http.Response
	for attempt := 0; attempt < 4; attempt++ {
		request, requestErr := http.NewRequestWithContext(context.Background(), http.MethodPost, sink.options.URL, bytes.NewReader(body))
		if requestErr != nil {
			sink.update("error", "request_error")
			return
		}
		request.Header.Set("Content-Type", "application/json")
		if sink.options.Tenant != "" {
			request.Header.Set("X-Scope-OrgID", sink.options.Tenant)
		}
		if sink.options.Token != "" {
			request.Header.Set("Authorization", "Bearer "+sink.options.Token)
		} else if sink.options.Username != "" {
			request.SetBasicAuth(sink.options.Username, sink.options.Password)
		}
		response, err = sink.client.Do(request)
		if err == nil && response.StatusCode >= 200 && response.StatusCode < 300 {
			_ = response.Body.Close()
			now := time.Now().UTC()
			sink.lastOK.Store(now.UnixNano())
			sink.update("idle", "")
			return
		}
		if response != nil {
			_ = response.Body.Close()
		}
		if err == nil && (response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests) {
			sink.update("error", fmt.Sprintf("http_%d", response.StatusCode))
			return
		}
		if attempt < 3 {
			time.Sleep(time.Duration(1<<attempt) * 250 * time.Millisecond)
		}
	}
	sink.update("error", "delivery_error")
}

func (sink *Loki) update(state, failure string) {
	if sink.options.OnStatus == nil {
		return
	}
	var success *time.Time
	if value := sink.lastOK.Load(); value != 0 {
		instant := time.Unix(0, value).UTC()
		success = &instant
	}
	var code *string
	if failure != "" {
		code = &failure
	}
	sink.options.OnStatus(state, len(sink.queue), success, code)
}

func (sink *Loki) QueueDepth() int { return len(sink.queue) }

func (sink *Loki) Dropped() uint64 { return sink.dropped.Load() }

func (sink *Loki) Close() {
	sink.once.Do(func() { close(sink.closing) })
	<-sink.done
}
