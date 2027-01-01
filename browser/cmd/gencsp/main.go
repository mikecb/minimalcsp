// Command gencsp runs a page in headless Chrome, prints the minimal working
// Content Security Policy for it, and checks that the page works under that
// policy. "gencsp verify" checks a policy that already exists. It needs Chrome or
// Chromium installed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/mikecb/minimalcsp"
	"github.com/mikecb/minimalcsp/browser"
)

// defaultTimeout is the collector's own default, repeated so that usage shows it.
const defaultTimeout = 30 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return verify(ctx, args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("gencsp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	scripts := flags.String("scripts", "hash", "how to trust scripts: hash for static sites, nonce for servers, or url to leave the page unchanged")
	meta := flags.Bool("meta", false, "print a <meta> tag instead of a header value, for hosts that can't set headers")
	reportTo := flags.String("report-to", "", "add reporting to this endpoint to the printed policy")
	exactPaths := flags.Bool("exact-paths", false, "list resources by URL rather than by origin")
	maxPages := flags.Int("pages", 1, "crawl up to this many pages on the same origin")
	skipVerify := flags.Bool("no-verify", false, "don't check the page under the generated policy")
	noSandbox := flags.Bool("no-sandbox", false, "run Chrome without its sandbox, which some containers need")
	timeout := flags.Duration("timeout", defaultTimeout, "how long each page may take to load")
	asJSON := flags.Bool("json", false, "print the policy and everything found about it as one JSON document")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: gencsp [flags] <url>")
		fmt.Fprintln(stderr, "       gencsp verify [flags] <url>...")
		flags.PrintDefaults()
	}
	if flags.Parse(args) != nil {
		return 2
	}
	trust, ok := map[string]minimalcsp.ScriptTrust{
		"hash":  minimalcsp.ByHash,
		"nonce": minimalcsp.ByNonce,
		"url":   minimalcsp.ByURL,
	}[*scripts]
	if flags.NArg() != 1 || !ok || *timeout <= 0 {
		flags.Usage()
		return 2
	}
	if *meta && trust == minimalcsp.ByNonce {
		fmt.Fprintln(stderr, "gencsp: -meta can't be used with -scripts nonce, because a nonce needs a server, and a server can set a header")
		return 2
	}

	if *meta && *reportTo != "" {
		fmt.Fprintln(stderr, "gencsp: -meta can't be used with -report-to, because browsers ignore reporting in a <meta> tag")
		return 2
	}

	collector := browser.Collector{Timeout: *timeout}
	if *noSandbox {
		collector.Options = append(collector.Options, chromedp.NoSandbox)
	}
	pages, err := collector.Crawl(ctx, flags.Arg(0), *maxPages)
	if err != nil {
		return fail(stderr, "gencsp:", err)
	}
	policy := minimalcsp.Build(minimalcsp.Merge(pages...), minimalcsp.Options{Scripts: trust, ExactPaths: *exactPaths})

	urls := make([]string, len(pages))
	for i, page := range pages {
		urls[i] = page.URL.String()
	}

	// Everything found is gathered once, and then printed either as lines for
	// a person or, with -json, as one document when the run is over.
	sent := policy
	if *reportTo != "" {
		sent = policy.ReportingTo(*reportTo)
	}
	found := newPolicy(sent, urls)
	found.Scripts = *scripts
	for _, warning := range policy.Warnings {
		found.Warnings = append(found.Warnings, warningEntry(warning))
	}
	for _, blocker := range policy.Blockers {
		found.Blockers = append(found.Blockers, blockerEntry(blocker))
	}
	for _, integrity := range policy.Integrity {
		found.Changes = append(found.Changes, integrityEntry(integrity))
	}
	if trust == minimalcsp.ByNonce {
		found.Changes = append(found.Changes, entry{Code: codeAddNonce, Directive: "script-src",
			Message: "every script element in the page as served needs the nonce"})
	}
	if *meta {
		found.Meta = policy.MetaTag()
		found.Warnings = append(found.Warnings, entry{Code: codeMetaLimits,
			Message: "a <meta> policy can't run in report-only mode, report violations, or stop other sites framing the page, so use a header if you can"})
		found.Changes = append(found.Changes, entry{Code: codePlaceMeta,
			Message: "the tag goes at the start of <head>, after any <meta charset>, and replaces any tag already there"})
	}
	if *reportTo != "" {
		found.Changes = append(found.Changes, entry{Code: codeReportOnlyFirst,
			Message: "send the policy in a Content-Security-Policy-Report-Only header to collect reports without blocking anything"})
	}

	// A person gets the policy before the check, which takes a while.
	people := stderr
	if *asJSON {
		people = io.Discard
	} else if *meta {
		fmt.Fprintln(stdout, found.Meta)
	} else {
		fmt.Fprintln(stdout, found.Value)
	}
	for _, warning := range found.Warnings {
		fmt.Fprintln(people, "warning:", warning.Message)
	}
	for _, blocker := range found.Blockers {
		fmt.Fprintln(people, "blocked:", blocker.Message)
	}
	for _, change := range found.Changes {
		fmt.Fprintln(people, "change:", change.Message)
	}

	status := 0
	if !*skipVerify {
		verify := collector.VerifyPolicy
		if *meta {
			verify = collector.VerifyMeta
		}
		violations, err := verify(ctx, policy, urls...)
		if err != nil {
			return fail(stderr, "gencsp: verifying:", err)
		}
		found.Verified = true
		for _, v := range violations {
			if !explained(v, policy) {
				found.Violations = append(found.Violations, violationEntry(v))
				fmt.Fprintf(people, "violation: %s: %s\n", v.Page, v)
				status = 1
			}
		}
		if status != 0 && trust == minimalcsp.ByHash {
			fmt.Fprintln(people, "hint: scripts trusted by hash can't use import, and need CORS if they're cross-origin, so try -scripts nonce")
		}
	}
	if *asJSON {
		doc := newDocument("generate")
		for _, pageURL := range urls {
			doc.Pages = append(doc.Pages, pageDoc{pageURL, policyGenerated})
		}
		doc.Policies = append(doc.Policies, found)
		emit(stdout, doc)
	}
	return status
}

// fail prints err and returns the exit status for it. A page that ran out of
// time gets a hint, because the fix is a flag.
func fail(stderr io.Writer, prefix string, err error) int {
	fmt.Fprintln(stderr, prefix, err)
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Fprintln(stderr, "hint: a page took too long, so try a longer -timeout")
	}
	return 1
}

// explained reports whether v is code the policy already says it blocks.
func explained(v browser.Violation, policy *minimalcsp.Policy) bool {
	return v.Sample != "" && slices.ContainsFunc(policy.Blockers, func(b minimalcsp.Blocker) bool {
		return strings.HasPrefix(b.Value, v.Sample)
	})
}
