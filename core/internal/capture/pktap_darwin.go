//go:build darwin

package capture

/*
#cgo LDFLAGS: -lpcap
#include <pcap/pcap.h>
#include <stdlib.h>

// Apple libpcap extension used by tcpdump -k to enable DLT_PKTAP headers with PID/comm metadata.
extern int pcap_set_want_pktap(pcap_t *, int);
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	defaultInterfaceSpec = "pktap,all"
	fallbackInterface    = "pktap"
	defaultSnaplen       = 2048
	defaultTimeoutMs     = 100
	linktypePKTAP        = 258
	darwinDLTPKTAP       = 149 // Apple DLT_USER2 / DLT_PKTAP
	maxCopyCaplen        = 128 * 1024
)

// Capturer captures packets from macOS PKTAP via libpcap.
type Capturer struct {
	mu      sync.Mutex
	handle  *C.pcap_t
	ifSpec  string
	dlt     int
	running bool
	closed  bool
	doneCh  chan struct{}
}

// NewPKTAPCapturer opens macOS libpcap on interfaceSpec (default "pktap,all" if empty)
// with snaplen=2048, timeout=100ms, and immediate mode enabled.
func NewPKTAPCapturer(interfaceSpec string) (*Capturer, error) {
	interfaceSpec = strings.TrimSpace(interfaceSpec)
	if interfaceSpec == "" || strings.EqualFold(interfaceSpec, "auto") {
		interfaceSpec = defaultInterfaceSpec
	}

	h, openedSpec, err := openPKTAPHandle(interfaceSpec)
	if err != nil && interfaceSpec == defaultInterfaceSpec {
		fallbackHandle, fallbackSpec, fallbackErr := openPKTAPHandle(fallbackInterface)
		if fallbackErr == nil {
			h = fallbackHandle
			openedSpec = fallbackSpec
			err = nil
		} else {
			err = fmt.Errorf("open %q failed (%w); fallback %q failed (%v)", interfaceSpec, err, fallbackInterface, fallbackErr)
		}
	}
	if err != nil {
		return nil, err
	}

	dlt := int(C.pcap_datalink(h))
	if dlt != linktypePKTAP && dlt != darwinDLTPKTAP && dlt != int(C.DLT_PKTAP) {
		if C.pcap_set_datalink(h, C.DLT_PKTAP) == 0 {
			dlt = int(C.pcap_datalink(h))
		}
	}
	if dlt != linktypePKTAP && dlt != darwinDLTPKTAP && dlt != int(C.DLT_PKTAP) {
		log.Printf("capture: unexpected datalink %d on %q (expected DLT_PKTAP 258 or %d)", dlt, openedSpec, int(C.DLT_PKTAP))
	} else {
		log.Printf("capture: opened %q with DLT_PKTAP=%d", openedSpec, dlt)
	}

	return &Capturer{
		handle: h,
		ifSpec: openedSpec,
		dlt:    dlt,
	}, nil
}

func openPKTAPHandle(spec string) (*C.pcap_t, string, error) {
	errBuf := (*C.char)(C.malloc(C.PCAP_ERRBUF_SIZE))
	if errBuf == nil {
		return nil, "", errors.New("capture: failed to allocate pcap error buffer")
	}
	defer C.free(unsafe.Pointer(errBuf))

	cSpec := C.CString(spec)
	defer C.free(unsafe.Pointer(cSpec))

	h := C.pcap_create(cSpec, errBuf)
	if h == nil {
		return nil, "", fmt.Errorf("pcap_create(%q): %s", spec, C.GoString(errBuf))
	}

	fail := func(step string, rc C.int) (*C.pcap_t, string, error) {
		msg := C.GoString(C.pcap_statustostr(rc))
		detail := C.GoString(C.pcap_geterr(h))
		C.pcap_close(h)
		if detail != "" && detail != msg {
			return nil, "", fmt.Errorf("%s(%q): %s (%s)", step, spec, msg, detail)
		}
		return nil, "", fmt.Errorf("%s(%q): %s", step, spec, msg)
	}

	if rc := C.pcap_set_snaplen(h, defaultSnaplen); rc != 0 {
		return fail("pcap_set_snaplen", rc)
	}
	if rc := C.pcap_set_timeout(h, defaultTimeoutMs); rc != 0 {
		return fail("pcap_set_timeout", rc)
	}
	if rc := C.pcap_set_immediate_mode(h, 1); rc != 0 {
		return fail("pcap_set_immediate_mode", rc)
	}
	if rc := C.pcap_set_want_pktap(h, 1); rc != 0 {
		log.Printf("capture: pcap_set_want_pktap(%q) returned %d (continuing)", spec, int(rc))
	}

	if rc := C.pcap_activate(h); rc < 0 {
		return fail("pcap_activate", rc)
	} else if rc > 0 {
		log.Printf("capture: pcap_activate(%q) warning: %s", spec, C.GoString(C.pcap_statustostr(rc)))
	}

	return h, spec, nil
}

// Run loops reading packets and invoking handler until ctx is canceled or Close is called.
func (c *Capturer) Run(ctx context.Context, handler func(Packet)) error {
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if c.closed || c.handle == nil {
		c.mu.Unlock()
		return errors.New("capture: capturer is closed")
	}
	if c.running {
		c.mu.Unlock()
		return errors.New("capture: already running")
	}
	h := c.handle
	doneCh := make(chan struct{})
	c.running = true
	c.doneCh = doneCh
	c.mu.Unlock()

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			c.mu.Lock()
			if c.handle != nil {
				C.pcap_breakloop(c.handle)
			}
			c.mu.Unlock()
		case <-stopWatch:
		}
	}()

	defer func() {
		close(stopWatch)
		<-watchDone

		c.mu.Lock()
		c.running = false
		if c.closed && c.handle != nil {
			C.pcap_close(c.handle)
			c.handle = nil
		}
		c.mu.Unlock()
		close(doneCh)
	}()

	var hdr *C.struct_pcap_pkthdr
	var data *C.u_char
	sampleLogs := 0

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return nil
		}

		rc := C.pcap_next_ex(h, &hdr, &data)
		switch {
		case rc == 1:
			if hdr == nil || data == nil || hdr.caplen == 0 || hdr.caplen > maxCopyCaplen {
				continue
			}
			// Always copy bytes out of libpcap's internal buffer before handing to Go.
			raw := C.GoBytes(unsafe.Pointer(data), C.int(hdr.caplen))
			ts := time.Unix(int64(hdr.ts.tv_sec), int64(hdr.ts.tv_usec)*1000)
			if pkt, ok := ParsePKTAPPacket(raw, ts); ok {
				if sampleLogs < 3 {
					sampleLogs++
					log.Printf("capture sample #%d: if=%s dir=%d pid=%d comm=%q %s:%d -> %s:%d len=%d",
						sampleLogs, pkt.IfName, pkt.Direction, pkt.PID, pkt.Comm,
						pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort, pkt.Length)
				}
				if handler != nil {
					handler(pkt)
				}
			}

		case rc == 0:
			// Timeout expired; re-check ctx and closed state.
			continue

		case rc == C.PCAP_ERROR_BREAK:
			if err := ctx.Err(); err != nil {
				return err
			}
			return nil

		default:
			if err := ctx.Err(); err != nil {
				return err
			}
			c.mu.Lock()
			isClosed := c.closed
			c.mu.Unlock()
			if isClosed {
				return nil
			}
			return fmt.Errorf("capture: pcap_next_ex error %d: %s", int(rc), C.GoString(C.pcap_geterr(h)))
		}
	}
}

// Close breaks any active capture loop and closes the underlying libpcap handle safely.
func (c *Capturer) Close() error {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	if c.closed {
		doneCh := c.doneCh
		running := c.running
		c.mu.Unlock()
		if running && doneCh != nil {
			<-doneCh
		}
		return nil
	}
	c.closed = true
	if c.handle != nil {
		C.pcap_breakloop(c.handle)
	}
	running := c.running
	doneCh := c.doneCh
	if !running && c.handle != nil {
		C.pcap_close(c.handle)
		c.handle = nil
	}
	c.mu.Unlock()

	if running && doneCh != nil {
		<-doneCh
	}
	return nil
}
