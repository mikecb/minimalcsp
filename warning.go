package minimalcsp

// Warning is a weakness in a policy, or a gap in what was seen of a page. Its
// Code is stable, so a program can tell warnings apart without reading Message,
// whose wording can change.
type Warning struct {
	Code      string // One of the Warn constants, or one the package that made it defines.
	Directive string // The directive it's about, if there is one.
	Source    string // The source expression or URL it's about, if there is one.
	Page      string // The page it was found on, if it's about one page.
	Message   string // What's wrong, for a person.
}

// String returns the warning's message.
func (w Warning) String() string { return w.Message }

// Codes for the warnings this package makes.
const (
	// WarnStaticOnly: the page was read without running it, so whatever its
	// scripts and stylesheets load wasn't seen.
	WarnStaticOnly = "static-only"

	// WarnScriptByURL: script-src lists Source by URL, which is weaker than a
	// hash or nonce.
	WarnScriptByURL = "script-by-url"

	// WarnScriptScheme: script-src allows a whole scheme, such as data:.
	WarnScriptScheme = "script-scheme"

	// WarnScriptUnhashed: the script at Source couldn't be hashed, so the
	// policy blocks it.
	WarnScriptUnhashed = "script-unhashed"

	// WarnNonceHost: a nonce trusts scripts from the origin in Source whatever
	// they contain, and 'strict-dynamic' lets them load more.
	WarnNonceHost = "nonce-host"

	// WarnAnyHost: Source matches every host, so injected markup can load a
	// script from anywhere.
	WarnAnyHost = "script-any-host"

	// WarnBypassJSONP, WarnBypassAngularJS and WarnBypassOpenHost: Source
	// allows a host known to let injected markup run code, through a JSONP
	// endpoint, a copy of AngularJS, or because anyone can publish there.
	WarnBypassJSONP     = "bypass-jsonp"
	WarnBypassAngularJS = "bypass-angularjs"
	WarnBypassOpenHost  = "bypass-open-host"

	// WarnMetaPolicy: the page sets a policy in a <meta> tag, which can hide
	// what it would otherwise load.
	WarnMetaPolicy = "meta-policy"

	// WarnInvalidURL: the page has a URL that couldn't be parsed, and it was
	// skipped.
	WarnInvalidURL = "invalid-url"

	// WarnReportedInline, WarnReportedScript and WarnReportedCode: reports
	// named inline code, a script, or something else that can run code. A
	// report can't justify trusting any of them.
	WarnReportedInline = "reported-inline"
	WarnReportedScript = "reported-script"
	WarnReportedCode   = "reported-code"

	// WarnReportsDropped: too many different things were reported to count
	// them all.
	WarnReportsDropped = "reports-dropped"
)
