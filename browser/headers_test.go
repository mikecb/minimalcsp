package browser

import (
	"testing"

	"github.com/chromedp/cdproto/fetch"
)

func TestReplaceHeaders(t *testing.T) {
	headers := []*fetch.HeaderEntry{
		{Name: "Content-Type", Value: "text/html"},
		{Name: "Content-Security-Policy", Value: "default-src 'none'"},
		{Name: "content-security-policy-report-only", Value: "default-src 'none'"},
		{Name: "Content-Encoding", Value: "br"},
		{Name: "Content-Length", Value: "12"},
		{Name: "Set-Cookie", Value: "a=1"},
	}
	names := func(headers []*fetch.HeaderEntry) map[string]string {
		got := map[string]string{}
		for _, h := range headers {
			got[h.Name] = h.Value
		}
		return got
	}

	got := names(replaceHeaders(headers, "img-src 'self'"))
	want := map[string]string{
		"Content-Security-Policy-Report-Only": "img-src 'self'",
		"Content-Type":                        "text/html",
		"Set-Cookie":                          "a=1",
	}
	if len(got) != len(want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}

	// VerifyMeta puts the policy in the page, so there's no header to send.
	got = names(replaceHeaders(headers, ""))
	if _, ok := got["Content-Security-Policy-Report-Only"]; ok || len(got) != 2 {
		t.Errorf("with no policy, got %v", got)
	}
}
