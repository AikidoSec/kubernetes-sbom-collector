package agent

import (
	"log/slog"
	"net/http"
	"testing"
	"time"
)

// Go never proxies loopback hosts, so an httptest round trip cannot prove the bypass; inspect the transport instead.
func TestNewClientBypassesProxy(t *testing.T) {
	client, err := NewClient(slog.Default(), "http://aikido-kubernetes-agent:81", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if client.client == http.DefaultClient {
		t.Fatal("agent client must not share http.DefaultClient, which honors HTTP_PROXY")
	}
	transport, ok := client.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", client.client.Transport)
	}
	if transport.Proxy != nil {
		t.Error("agent client transport must not use a proxy")
	}
	if http.DefaultTransport.(*http.Transport).Proxy == nil {
		t.Error("http.DefaultTransport must keep its proxy for egress clients")
	}
}
