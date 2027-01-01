package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/mikecb/minimalcsp"
	"github.com/mikecb/minimalcsp/browser"
)

// documentFrom runs the command with -json and returns what it printed, which
// has to be one JSON document and nothing else.
func documentFrom(t *testing.T, handler http.HandlerFunc, args ...string) (code int, doc document, stdout, stderr string) {
	t.Helper()
	at := 0
	if len(args) > 0 && args[0] == "verify" {
		at = 1
	}
	code, stdout, stderr = gencsp(t, handler, slices.Insert(slices.Clone(args), at, "-json")...)
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("stdout isn't a document: %v\n%s\nstderr: %s", err, stdout, stderr)
	}
	if decoder.More() || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("stdout isn't one document on one line: %s", stdout)
	}
	if doc.Tool != "gencsp" || doc.Format != formatVersion || doc.Version == "" || doc.Library == "" {
		t.Errorf("document = %+v", doc)
	}
	// Nothing for a person is printed beside it.
	for _, line := range []string{"warning:", "blocked:", "change:", "violation:", "hint:"} {
		if strings.Contains(stderr, line) {
			t.Errorf("stderr = %q", stderr)
		}
	}
	return code, doc, stdout, stderr
}

// only returns the document's one policy.
func only(t *testing.T, doc document) policyDoc {
	t.Helper()
	if len(doc.Policies) != 1 {
		t.Fatalf("policies = %+v", doc.Policies)
	}
	return doc.Policies[0]
}

// coded returns the entries with code.
func coded(entries []entry, code string) []entry {
	var found []entry
	for _, e := range entries {
		if e.Code == code {
			found = append(found, e)
		}
	}
	return found
}

func TestJSON(t *testing.T) {
	handler := page(`<script>new Image().src = "/i.png"</script>`)
	_, text, _ := gencsp(t, handler)
	code, doc, stdout, stderr := documentFrom(t, handler)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if doc.Command != "generate" || len(doc.Pages) != 1 || doc.Pages[0].Policy != policyGenerated || !strings.HasPrefix(doc.Pages[0].URL, "http://127.0.0.1:") {
		t.Errorf("document = %+v", doc)
	}
	policy := only(t, doc)
	if policy.Value+"\n" != text {
		t.Errorf("value = %q, want what's printed without -json, %q", policy.Value, text)
	}
	if !policy.Verified || policy.Scripts != "hash" || policy.Meta != "" || len(policy.Pages) != 1 {
		t.Errorf("policy = %+v", policy)
	}
	// The directives are the value, taken apart.
	var parts []string
	for _, d := range policy.Directives {
		parts = append(parts, strings.Join(append([]string{d.Name}, d.Sources...), " "))
	}
	if strings.Join(parts, "; ") != policy.Value {
		t.Errorf("directives = %+v, value = %q", policy.Directives, policy.Value)
	}
	// An empty list is a list, so that a reader can loop over it.
	for _, list := range []string{"changes", "warnings", "blockers", "violations"} {
		if !strings.Contains(stdout, `"`+list+`":[]`) {
			t.Errorf("%s isn't an empty list in %s", list, stdout)
		}
	}
}

func TestJSONWarningsBlockersAndChanges(t *testing.T) {
	code, doc, _, stderr := documentFrom(t, page(`<script src=/missing.js></script><p onclick="go()">x</p>`), "-scripts", "url")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	policy := only(t, doc)
	byURL := coded(policy.Warnings, minimalcsp.WarnScriptByURL)
	if len(byURL) != 1 || byURL[0].Directive != "script-src" || byURL[0].Host != "127.0.0.1" ||
		!strings.HasPrefix(byURL[0].Source, "http://127.0.0.1:") || !strings.Contains(byURL[0].Message, "by URL") {
		t.Errorf("warnings = %+v", policy.Warnings)
	}
	handler := coded(policy.Blockers, "inline-event-handler")
	if len(handler) != 1 || len(policy.Blockers) != 1 || handler[0].Directive != "script-src-attr" || handler[0].Element != "p" ||
		handler[0].Attribute != "onclick" || handler[0].Value != "go()" || !strings.HasPrefix(handler[0].Message, "inline event handler") {
		t.Errorf("blockers = %+v", policy.Blockers)
	}
	if len(policy.Violations) != 0 {
		t.Errorf("violations = %+v, but the policy says it blocks that code", policy.Violations)
	}

	_, doc, _, _ = documentFrom(t, scriptPage(`window.ran = 1`))
	integrity := coded(only(t, doc).Changes, codeAddIntegrity)
	if len(integrity) != 1 || integrity[0].Directive != "script-src" || integrity[0].Host != "127.0.0.1" ||
		!strings.HasSuffix(integrity[0].Source, "/a.js") || !strings.HasPrefix(integrity[0].Integrity, "sha256-") || integrity[0].CrossOrigin {
		t.Errorf("changes = %+v", only(t, doc).Changes)
	}

	_, doc, _, _ = documentFrom(t, scriptPage(`window.ran = 1`), "-scripts", "nonce")
	if policy := only(t, doc); len(policy.Changes) != 1 || policy.Changes[0].Code != codeAddNonce || policy.Scripts != "nonce" {
		t.Errorf("policy = %+v", policy)
	}
}

func TestJSONMetaAndReportTo(t *testing.T) {
	_, text, _ := gencsp(t, page(`<img src=/i.png>`), "-meta")
	code, doc, _, stderr := documentFrom(t, page(`<img src=/i.png>`), "-meta")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	policy := only(t, doc)
	if policy.Meta+"\n" != text || !strings.HasPrefix(policy.Meta, "<meta ") || !strings.HasPrefix(policy.Value, "default-src 'none'") {
		t.Errorf("policy = %+v, want the tag printed without -json, %q", policy, text)
	}
	if len(coded(policy.Warnings, codeMetaLimits)) != 1 || len(coded(policy.Changes, codePlaceMeta)) != 1 || !policy.Verified {
		t.Errorf("policy = %+v", policy)
	}

	_, doc, _, _ = documentFrom(t, page(`<img src=/i.png>`), "-report-to", "/csp-reports", "-no-verify")
	policy = only(t, doc)
	last := policy.Directives[len(policy.Directives)-1]
	if !strings.HasSuffix(policy.Value, "report-uri /csp-reports") || last.Name != "report-uri" || len(coded(policy.Changes, codeReportOnlyFirst)) != 1 {
		t.Errorf("policy = %+v", policy)
	}
	if policy.Verified {
		t.Error("-no-verify: the policy wasn't checked, and says it was")
	}
}

func TestJSONViolations(t *testing.T) {
	var count int
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			return
		}
		count++
		fmt.Fprintf(w, "%s<style>p { order: %d }</style>", prefix, count)
	}
	code, doc, _, _ := documentFrom(t, handler)
	policy := only(t, doc)
	if code != 1 || len(policy.Violations) == 0 {
		t.Fatalf("exit %d, policy = %+v", code, policy)
	}
	v := policy.Violations[0]
	if v.Code != codeViolation || !strings.HasPrefix(v.Directive, "style-src") || v.Source != "inline" || v.Host != "" ||
		v.Page != doc.Pages[0].URL || !strings.Contains(v.Sample, "order") || v.Message == "" {
		t.Errorf("violation = %+v", v)
	}
}

func TestVerifyJSON(t *testing.T) {
	const sent = "default-src 'none'; img-src https://other.example; script-src https://www.google.com"
	for header, how := range map[string]string{
		"Content-Security-Policy":             policyEnforced,
		"Content-Security-Policy-Report-Only": policyReportOnly,
	} {
		code, doc, _, stderr := documentFrom(t, sending(header, sent), "verify")
		if code != 1 {
			t.Fatalf("%s: exit %d: %s", header, code, stderr)
		}
		if doc.Command != "verify" || len(doc.Pages) != 1 || doc.Pages[0].Policy != how {
			t.Errorf("%s: document = %+v", header, doc)
		}
		policy := only(t, doc)
		if policy.Value != sent || !policy.Verified || len(policy.Directives) != 3 || !slices.Equal(policy.Pages, []string{doc.Pages[0].URL}) {
			t.Errorf("%s: policy = %+v", header, policy)
		}
		jsonp := coded(policy.Warnings, minimalcsp.WarnBypassJSONP)
		if len(jsonp) != 1 || jsonp[0].Directive != "script-src" || jsonp[0].Source != "https://www.google.com" || jsonp[0].Host != "www.google.com" {
			t.Errorf("%s: warnings = %+v", header, policy.Warnings)
		}
		if !slices.ContainsFunc(policy.Violations, func(v entry) bool {
			// The page is the one Chrome loaded, which has the path the URL
			// given leaves out.
			return v.Code == codeViolation && v.Directive == "img-src" && v.Host == "127.0.0.1" &&
				strings.HasSuffix(v.Source, "/a.png") && v.Page == doc.Pages[0].URL+"/"
		}) {
			t.Errorf("%s: violations = %+v", header, policy.Violations)
		}
	}
}

func TestVerifyJSONWithAPolicyGiven(t *testing.T) {
	code, doc, _, stderr := documentFrom(t, page(`<img src=/a.png>`), "verify", "-policy", "default-src 'self'")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	policy := only(t, doc)
	if doc.Pages[0].Policy != policyGiven || policy.Value != "default-src 'self'" || len(policy.Violations) != 0 || len(policy.Warnings) != 0 {
		t.Errorf("document = %+v", doc)
	}
}

// A site with no policy is what a program most needs to hear about, so it gets
// a document all the same.
func TestVerifyJSONWithNoPolicy(t *testing.T) {
	code, doc, _, stderr := documentFrom(t, page(`<img src=/a.png>`), "verify")
	if code != 1 || !strings.Contains(stderr, "no policy to check") {
		t.Errorf("exit %d, stderr = %q", code, stderr)
	}
	if len(doc.Pages) != 1 || doc.Pages[0].Policy != policyAbsent || doc.Policies == nil || len(doc.Policies) != 0 {
		t.Errorf("document = %+v", doc)
	}
}

// A run that fails prints no document, so that half of one is never read.
func TestJSONFailurePrintsNoDocument(t *testing.T) {
	for _, args := range [][]string{{"-json", "-timeout", "1ms"}, {"verify", "-json", "-timeout", "1ms"}} {
		code, stdout, stderr := gencsp(t, slow, args...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "gencsp:") {
			t.Errorf("%v: exit %d, stdout = %q, stderr = %q", args, code, stdout, stderr)
		}
	}
}

func TestVersions(t *testing.T) {
	tool, library := versions(&debug.BuildInfo{
		Main: debug.Module{Path: libraryPath + "/browser", Version: "v0.3.0"},
		Deps: []*debug.Module{{Path: "example.com/other", Version: "v9.9.9"}, {Path: libraryPath, Version: "v0.3.1"}},
	}, true)
	if tool != "v0.3.0" || library != "v0.3.1" {
		t.Errorf("versions = %q, %q", tool, library)
	}
	for _, info := range []*debug.BuildInfo{nil, {}, {Deps: []*debug.Module{{Path: libraryPath}}}} {
		if tool, library := versions(info, info != nil); tool != "(devel)" || library != "(devel)" {
			t.Errorf("%+v: versions = %q, %q", info, tool, library)
		}
	}
}

func TestHostOf(t *testing.T) {
	for source, want := range map[string]string{
		"https://cdn.example/a.js?x=1":  "cdn.example",
		"https://CDN.example:8443":      "cdn.example",
		"https://*.example.com":         "*.example.com",
		"https://example.com:*":         "example.com",
		"http://localhost:8080/a.js":    "localhost",
		"http://[::1]:8080/a.js":        "::1",
		"http://[::1]:*":                "::1",
		"wss://live.example":            "live.example",
		"cdn.example":                   "cdn.example",
		"*.example.com:443/lib/":        "*.example.com",
		"example.com/a.b/c":             "example.com",
		"'self'":                        "",
		"'sha256-abc.def/ghi='":         "",
		"'nonce-{nonce}'":               "",
		"*":                             "",
		"https:":                        "",
		"data:":                         "",
		"data:text/javascript,a.b()":    "",
		"blob:https://x.example/1234":   "",
		"inline":                        "",
		"eval":                          "",
		"":                              "",
		"https://":                      "",
		"about:blank":                   "",
		"chrome-extension://abcdef/a.b": "abcdef",
	} {
		if got := hostOf(source); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", source, got, want)
		}
	}
}

func TestEntries(t *testing.T) {
	for _, reason := range []string{
		minimalcsp.ReasonEventHandler, minimalcsp.ReasonStyleAttribute, minimalcsp.ReasonJavaScriptURL, minimalcsp.ReasonEval,
	} {
		if e := blockerEntry(minimalcsp.Blocker{Reason: reason, Value: "x"}); e.Code == "" || e.Directive == "" || !strings.HasPrefix(e.Message, reason) {
			t.Errorf("%s: entry = %+v", reason, e)
		}
	}
	w := warningEntry(minimalcsp.Warning{Code: browser.WarnChromeBlocked, Source: "https://cdn.example/a.js", Page: "https://x.example/", Message: "m"})
	if want := (entry{Code: "chrome-blocked", Source: "https://cdn.example/a.js", Host: "cdn.example", Page: "https://x.example/", Message: "m"}); w != want {
		t.Errorf("entry = %+v, want %+v", w, want)
	}
	v := violationEntry(browser.Violation{Directive: "script-src-elem", BlockedURI: "https://cdn.example/a.js", Page: "https://x.example/"})
	if v.Host != "cdn.example" || v.Message != "script-src-elem blocked https://cdn.example/a.js" {
		t.Errorf("entry = %+v", v)
	}
}
