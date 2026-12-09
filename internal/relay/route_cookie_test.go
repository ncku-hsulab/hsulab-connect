package relay

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// TestRouteCookiesAreHostOnly (audit F11): a route target cannot set a cookie on a parent domain such as hsulab.net,
// in a plain response or in the head of an upgrade; the bytes after the head pass unchanged.
func TestRouteCookiesAreHostOnly(t *testing.T) {
	if got := hostOnlyCookie("sid=x; Path=/; Domain=.hsulab.net; HttpOnly"); got != "sid=x; Path=/; HttpOnly" {
		t.Fatalf("plain response cookie %q", got)
	}
	in := "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nset-cookie: a=b; domain=hsulab.net; Secure\r\n\r\n" +
		"frame-bytes"
	br := bufio.NewReader(strings.NewReader(in))
	var out bytes.Buffer
	if err := copyResponseHeads(&out, br); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(out.String()), "domain") {
		t.Fatalf("upgrade head kept a cookie domain: %q", out.String())
	}
	if !strings.Contains(out.String(), "a=b; Secure") || !strings.HasPrefix(out.String(), "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101") {
		t.Fatalf("upgrade head %q", out.String())
	}
	rest, _ := io.ReadAll(br)
	if string(rest) != "frame-bytes" {
		t.Fatalf("bytes after the head %q", rest)
	}
	huge := bufio.NewReader(strings.NewReader("HTTP/1.1 101 OK\r\n" + strings.Repeat("X-A: "+strings.Repeat("a", 1000)+"\r\n", 100)))
	if err := copyResponseHeads(io.Discard, huge); err == nil {
		t.Fatal("an oversized head was copied")
	}
}
