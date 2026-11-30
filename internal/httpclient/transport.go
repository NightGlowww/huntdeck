package httpclient

import (
	"net/http"
	"net/url"
)

// NewTransport gives an application-owned client its routing policy. A nil
// application proxy means direct, even if the process environment would make
// http.DefaultTransport choose HTTP_PROXY/HTTPS_PROXY. Only the private clone
// is changed; explicitly supplied clients/transports belong to their callers.
func NewTransport(proxy *url.URL) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if proxy != nil {
		transport.Proxy = http.ProxyURL(proxy)
	}
	return transport
}
