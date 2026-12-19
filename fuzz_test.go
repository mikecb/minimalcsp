package minimalcsp_test

import (
	"bytes"
	"net/url"
	"os"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/mikecb/minimalcsp"
)

// The fuzz targets below feed arbitrary bytes to everything that reads input
// the caller does not control: pages, policies and violation reports. Each one
// checks a property the documentation promises, not only that nothing panics.
// As ordinary tests they run their seeds. To search for new inputs:
//
//	go test -run '^$' -fuzz FuzzParse -fuzztime 1m

var fuzzPageURL = fuzzURL("https://x.test/dir/page.html")

func fuzzURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

// seedPages adds documents that exercise the tokenizer's corners.
func seedPages(f *testing.F) {
	if page, err := os.ReadFile("testdata/mikecb-org.html"); err == nil {
		f.Add(page)
	}
	for _, s := range []string{
		``,
		`<html><head><meta charset="utf-8"><base href="/b/"></head><body><script src="a.js"></script></body></html>`,
		`<script>alert(1)</script><style>a{}</style><a href="javascript:x()" onclick="y()">z</a>`,
		`<meta http-equiv="Content-Security-Policy" content="default-src 'none'"><script src=//cdn.test/x.js integrity=sha256-AAAA>`,
		`<base href="https://[::1"><script src="%zz"></script><iframe srcdoc="<script>1</script>">`,
		`<svg><script href="x.js"/></svg><math><style>`,
		"<script\x00src=a>\xff\xfe<!--",
	} {
		f.Add([]byte(s))
	}
}

// FuzzParse checks that a page of any content can be read, turned into each
// kind of policy and applied, and that the policy's text survives being
// parsed again.
func FuzzParse(f *testing.F) {
	seedPages(f)
	f.Fuzz(func(t *testing.T, document []byte) {
		page, err := minimalcsp.Parse(bytes.NewReader(document), fuzzPageURL)
		if err != nil {
			return
		}
		for _, trust := range []minimalcsp.ScriptTrust{minimalcsp.ByHash, minimalcsp.ByNonce, minimalcsp.ByURL} {
			for _, exact := range []bool{false, true} {
				policy := minimalcsp.Build(page, minimalcsp.Options{Scripts: trust, ExactPaths: exact})
				header := policy.String()
				if strings.ContainsAny(header, "\r\n") {
					t.Fatalf("policy contains a line break, so it cannot be a header value: %q", header)
				}
				if again := minimalcsp.ParsePolicy(header).String(); again != header {
					t.Fatalf("policy changed when parsed again:\n first %q\nsecond %q", header, again)
				}
				policy.Apply(document, fuzzPageURL)
				policy.ApplyMeta(document, fuzzPageURL)
			}
		}
	})
}

// FuzzEditScriptTags checks the promise that everything EditScriptTags does
// not add stays byte for byte: with nothing to add, the document is unchanged.
func FuzzEditScriptTags(f *testing.F) {
	seedPages(f)
	f.Fuzz(func(t *testing.T, document []byte) {
		got := minimalcsp.EditScriptTags(document, fuzzPageURL, func(*url.URL) []html.Attribute { return nil })
		if !bytes.Equal(got, document) {
			t.Fatalf("document changed with no attributes to add:\n in %q\nout %q", document, got)
		}
	})
}

// FuzzInsertMeta checks that inserting a policy twice gives the same document
// as inserting it once, which is what lets repeated builds not add up.
func FuzzInsertMeta(f *testing.F) {
	seedPages(f)
	f.Fuzz(func(t *testing.T, document []byte) {
		const policy = `default-src 'none'; script-src 'sha256-AAAA' "quoted" & <b>`
		once := minimalcsp.InsertMeta(document, policy)
		twice := minimalcsp.InsertMeta(once, policy)
		if !bytes.Equal(once, twice) {
			t.Fatalf("a second insert changed the document:\n once %q\ntwice %q", once, twice)
		}
	})
}

// FuzzParsePolicy checks that a policy's text is stable: parsing what String
// returns gives the same text back.
func FuzzParsePolicy(f *testing.F) {
	for _, s := range []string{
		"",
		"default-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
		"script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; SCRIPT-SRC *",
		";;  ; img-src\tdata:  blob: ;report-uri /r",
		"script-src https://cdnjs.cloudflare.com https://*.googleapis.com 'unsafe-eval'",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, header string) {
		first := minimalcsp.ParsePolicy(header).String()
		if second := minimalcsp.ParsePolicy(first).String(); second != first {
			t.Fatalf("policy text is not stable:\n first %q\nsecond %q", first, second)
		}
	})
}

// FuzzParseReports checks that a report body of any content is either
// rejected or read, in both formats browsers send. Reports come from anyone
// who can reach the endpoint.
func FuzzParseReports(f *testing.F) {
	for _, s := range []string{
		`{"csp-report":{"document-uri":"https://site.test/uri?id=1","violated-directive":"img-src","effective-directive":"img-src","blocked-uri":"https://other.test/pixel.png?token=secret","source-file":"https://site.test/uri","script-sample":""}}`,
		`[{"type":"csp-violation","url":"https://site.test/to?id=1","body":{"documentURL":"https://site.test/to?id=1","effectiveDirective":"script-src-elem","blockedURL":"inline","sample":"alert(1)","sourceFile":"https://site.test/to#frag"}}]`,
		`{"csp-report":{"document-uri":"https://a.test/","violated-directive":"img-src 'none'","blocked-uri":"data"}}`,
		`[{"type":"deprecation","body":{}},{"type":"csp-violation","body":null}]`,
		`{"csp-report":null}`, `[]`, `{`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, contentType := range []string{"application/csp-report", "application/reports+json", "application/json"} {
			reports, err := minimalcsp.ParseReports(body, contentType)
			if err != nil && len(reports) != 0 {
				t.Fatalf("%s: returned both reports and an error: %v", contentType, err)
			}
		}
	})
}
