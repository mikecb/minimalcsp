package main

import (
	"encoding/json"
	"io"
	"net/url"
	"runtime/debug"
	"strings"

	"github.com/mikecb/minimalcsp"
	"github.com/mikecb/minimalcsp/browser"
)

// formatVersion is the version of the document -json prints. It goes up when
// a field is removed or its meaning changes, and stays when one is added.
const formatVersion = 1

// libraryPath is the module whose analysis the document reports.
const libraryPath = "github.com/mikecb/minimalcsp"

// document is what -json prints in place of the lines for a person: one JSON
// object for the whole run, for a program to read.
type document struct {
	Tool     string      `json:"tool"`
	Version  string      `json:"version"` // The version of this command.
	Library  string      `json:"library"` // The version of minimalcsp it was built with.
	Format   int         `json:"format"`
	Command  string      `json:"command"` // "generate" or "verify".
	Pages    []pageDoc   `json:"pages"`
	Policies []policyDoc `json:"policies"`
}

// How a page comes by the policy it was checked under.
const (
	policyGenerated  = "generated"   // gencsp wrote it for the page.
	policyGiven      = "given"       // It was given with -policy or -policy-file.
	policyEnforced   = "enforced"    // The page sends it in Content-Security-Policy.
	policyReportOnly = "report-only" // The page sends it in Content-Security-Policy-Report-Only.
	policyAbsent     = "absent"      // The page sends none, so it wasn't checked.
)

type pageDoc struct {
	URL    string `json:"url"`
	Policy string `json:"policy"`
}

type policyDoc struct {
	Value      string         `json:"value"`             // As it goes in a header.
	Meta       string         `json:"meta,omitempty"`    // The <meta> tag, with -meta.
	Scripts    string         `json:"scripts,omitempty"` // The -scripts it was generated with.
	Directives []directiveDoc `json:"directives"`
	Pages      []string       `json:"pages"`
	Verified   bool           `json:"verified"` // Whether the pages were loaded under it.
	Changes    []entry        `json:"changes"`
	Warnings   []entry        `json:"warnings"`
	Blockers   []entry        `json:"blockers"`
	Violations []entry        `json:"violations"`
}

type directiveDoc struct {
	Name    string   `json:"name"`
	Sources []string `json:"sources"`
}

// entry is one change, warning, blocker or violation. Code says which kind it
// is and never changes. Message is the line a person would have read, and its
// wording can change.
type entry struct {
	Code        string `json:"code"`
	Directive   string `json:"directive,omitempty"`
	Source      string `json:"source,omitempty"` // The source expression or URL it's about.
	Host        string `json:"host,omitempty"`   // The host in Source.
	Page        string `json:"page,omitempty"`
	Element     string `json:"element,omitempty"`
	Attribute   string `json:"attribute,omitempty"`
	Value       string `json:"value,omitempty"`  // The code a blocker is about.
	Sample      string `json:"sample,omitempty"` // The start of the code a violation is about.
	Integrity   string `json:"integrity,omitempty"`
	CrossOrigin bool   `json:"crossorigin,omitempty"`
	Message     string `json:"message"`
}

// Codes for what this command says itself. Warnings from the library and the
// collector carry their own, minimalcsp's and browser's Warn constants.
const (
	codeMetaLimits = "meta-limits" // A warning: what a <meta> policy can't do.

	codeAddIntegrity    = "add-integrity"     // A change: a script element needs an integrity attribute.
	codeAddNonce        = "add-nonce"         // A change: every script element needs the nonce.
	codePlaceMeta       = "place-meta"        // A change: where the <meta> tag goes.
	codeReportOnlyFirst = "report-only-first" // A change: how to collect reports without blocking.

	codeViolation = "violation" // The policy blocked something a page did.
)

// blockerCodes gives each reason a page can't have a strict policy its code,
// and the directive that blocks it.
var blockerCodes = map[string][2]string{
	minimalcsp.ReasonEventHandler:   {"inline-event-handler", "script-src-attr"},
	minimalcsp.ReasonStyleAttribute: {"style-attribute", "style-src-attr"},
	minimalcsp.ReasonJavaScriptURL:  {"javascript-url", "script-src-elem"},
	minimalcsp.ReasonEval:           {"eval", "script-src"},
}

// newDocument returns a document with nothing in it yet. Its lists are empty
// rather than null, so that a reader can always loop over them.
func newDocument(command string) document {
	tool, library := versions(debug.ReadBuildInfo())
	return document{
		Tool:     "gencsp",
		Version:  tool,
		Library:  library,
		Format:   formatVersion,
		Command:  command,
		Pages:    []pageDoc{},
		Policies: []policyDoc{},
	}
}

// versions returns the version of this command and of the library in it. A
// build from a checkout that Go couldn't put a version on says "(devel)".
func versions(info *debug.BuildInfo, ok bool) (tool, library string) {
	tool, library = "(devel)", "(devel)"
	if !ok {
		return tool, library
	}
	if info.Main.Version != "" {
		tool = info.Main.Version
	}
	for _, dep := range info.Deps {
		if dep.Path == libraryPath && dep.Version != "" {
			library = dep.Version
		}
	}
	return tool, library
}

// newPolicy describes policy as it's sent, with nothing found about it yet.
func newPolicy(policy *minimalcsp.Policy, pages []string) policyDoc {
	doc := policyDoc{
		Value:      policy.String(),
		Directives: []directiveDoc{},
		Pages:      pages,
		Changes:    []entry{},
		Warnings:   []entry{},
		Blockers:   []entry{},
		Violations: []entry{},
	}
	for _, d := range policy.Directives {
		doc.Directives = append(doc.Directives, directiveDoc{d.Name, append([]string{}, d.Sources...)})
	}
	return doc
}

func warningEntry(w minimalcsp.Warning) entry {
	return entry{
		Code:      w.Code,
		Directive: w.Directive,
		Source:    w.Source,
		Host:      hostOf(w.Source),
		Page:      w.Page,
		Message:   w.Message,
	}
}

func blockerEntry(b minimalcsp.Blocker) entry {
	code := blockerCodes[b.Reason]
	return entry{
		Code:      code[0],
		Directive: code[1],
		Element:   b.Element,
		Attribute: b.Attr,
		Value:     b.Value,
		Message:   b.String(),
	}
}

func integrityEntry(i minimalcsp.Integrity) entry {
	return entry{
		Code:        codeAddIntegrity,
		Directive:   "script-src",
		Source:      i.URL.String(),
		Host:        i.URL.Hostname(),
		Integrity:   i.Value,
		CrossOrigin: i.CrossOrigin,
		Message:     i.String(),
	}
}

func violationEntry(v browser.Violation) entry {
	return entry{
		Code:      codeViolation,
		Directive: v.Directive,
		Source:    v.BlockedURI,
		Host:      hostOf(v.BlockedURI),
		Page:      v.Page,
		Element:   v.Element,
		Sample:    v.Sample,
		Message:   v.String(),
	}
}

// hostOf returns the host that a URL or a source expression names, or "" if it
// names none, as 'self', data: and "inline" don't. A wildcard stays as it's
// written, so https://*.example.com gives *.example.com.
func hostOf(source string) string {
	_, rest, hasScheme := strings.Cut(source, "://")
	if hasScheme {
		if u, err := url.Parse(source); err == nil {
			return strings.ToLower(u.Hostname())
		}
		// A source can have what a URL can't, such as a wildcard port.
	} else {
		// Without a scheme, only something with a dot in it is a host. That
		// leaves out keywords, and a scheme with what follows it.
		rest = source
		if before, _, _ := strings.Cut(rest, "/"); !strings.Contains(before, ".") || strings.HasPrefix(before, "'") {
			return ""
		}
	}
	host, _, _ := strings.Cut(rest, "/")
	if at := strings.LastIndex(host, ":"); at > strings.LastIndex(host, "]") {
		host = host[:at]
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

// emit prints doc on stdout as the run's only output there. It's one line, so
// that the documents of several runs can share a file.
func emit(stdout io.Writer, doc document) {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false) // A policy and a <meta> tag read as they're written.
	// Nothing in a document can fail to encode, and a write that fails is
	// treated as it is for the lines a person reads.
	_ = encoder.Encode(doc)
}
