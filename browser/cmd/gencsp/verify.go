package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/chromedp/chromedp"

	"github.com/mikecb/minimalcsp"
	"github.com/mikecb/minimalcsp/browser"
)

// verify checks pages against a policy that already exists, either one given
// on the command line or the one each page sends.
func verify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("gencsp verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	given := flags.String("policy", "", "the policy to check, instead of the one each page sends")
	file := flags.String("policy-file", "", "read the policy to check from this file")
	maxPages := flags.Int("pages", 1, "crawl up to this many pages on the same origin from each URL")
	noSandbox := flags.Bool("no-sandbox", false, "run Chrome without its sandbox, which some containers need")
	timeout := flags.Duration("timeout", defaultTimeout, "how long each page may take to load")
	asJSON := flags.Bool("json", false, "print each policy and everything found about it as one JSON document")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: gencsp verify [flags] <url>...")
		flags.PrintDefaults()
	}
	if flags.Parse(args) != nil {
		return 2
	}
	if flags.NArg() == 0 || (*given != "" && *file != "") || *timeout <= 0 {
		flags.Usage()
		return 2
	}
	policy := *given
	if *file != "" {
		content, err := os.ReadFile(*file)
		if err != nil {
			fmt.Fprintln(stderr, "gencsp:", err)
			return 2
		}
		policy = string(content)
	}
	if (*given != "" || *file != "") && len(minimalcsp.ParsePolicy(policy).Directives) == 0 {
		fmt.Fprintln(stderr, "gencsp: the policy is empty")
		return 2
	}

	collector := browser.Collector{Timeout: *timeout}
	if *noSandbox {
		collector.Options = append(collector.Options, chromedp.NoSandbox)
	}
	urls := flags.Args()
	if *maxPages > 1 {
		urls = nil
		for _, start := range flags.Args() {
			pages, err := collector.Crawl(ctx, start, *maxPages)
			if err != nil {
				return fail(stderr, "gencsp:", err)
			}
			for _, page := range pages {
				urls = append(urls, page.URL.String())
			}
		}
	}

	// Chrome fetches the headers, since a site can send other clients other ones.
	var headers []http.Header
	if *given == "" && *file == "" {
		var err error
		if headers, err = collector.Headers(ctx, urls...); err != nil {
			return fail(stderr, "gencsp:", err)
		}
	}

	// With -json, the lines for a person go nowhere, and one document is
	// printed when the run is over.
	doc := newDocument("verify")
	people := stderr
	if *asJSON {
		people = io.Discard
	}

	// Pages that share a policy are checked together, with one browser.
	var policies []string
	pagesUnder := map[string][]string{}
	for i, pageURL := range urls {
		list, how := []string{strings.TrimSpace(policy)}, policyGiven
		if headers != nil {
			list, how = sentPolicies(headers[i])
			if how == policyAbsent {
				fmt.Fprintf(people, "warning: %s sends no policy in a header, so it wasn't checked. For a <meta> policy, use -policy\n", pageURL)
			}
		}
		doc.Pages = append(doc.Pages, pageDoc{pageURL, how})
		for _, p := range list {
			if pagesUnder[p] == nil {
				policies = append(policies, p)
			}
			pagesUnder[p] = append(pagesUnder[p], pageURL)
		}
	}
	if len(policies) == 0 {
		// That no page sends a policy is a finding, so a program still gets
		// its document, which says each page's policy is absent.
		fmt.Fprintln(stderr, "gencsp: there was no policy to check")
		if *asJSON {
			emit(stdout, doc)
		}
		return 1
	}

	violations := 0
	for _, p := range policies {
		parsed := minimalcsp.ParsePolicy(p)
		found := newPolicy(parsed, pagesUnder[p])
		found.Value = p // As it was sent, which is what was checked.
		for _, warning := range parsed.Warnings {
			found.Warnings = append(found.Warnings, warningEntry(warning))
			fmt.Fprintln(people, "warning:", warning)
		}
		checked, err := collector.Check(ctx, p, pagesUnder[p]...)
		if err != nil {
			return fail(stderr, "gencsp: verifying:", err)
		}
		found.Verified = true
		for _, warning := range checked.Warnings {
			found.Warnings = append(found.Warnings, warningEntry(warning))
			fmt.Fprintln(people, "warning:", warning)
		}
		for _, v := range checked.Violations {
			found.Violations = append(found.Violations, violationEntry(v))
			fmt.Fprintf(people, "violation: %s: %s\n", v.Page, v)
		}
		violations += len(checked.Violations)
		doc.Policies = append(doc.Policies, found)
	}
	if *asJSON {
		emit(stdout, doc)
	} else {
		fmt.Fprintf(stdout, "checked %d %s: %d %s\n", len(urls), plural(len(urls), "page", "pages"), violations, plural(violations, "violation", "violations"))
	}
	if violations > 0 {
		return 1
	}
	return 0
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// nonceSource matches a nonce, which only suits the response it came from.
var nonceSource = regexp.MustCompile(`'nonce-[^']*'`)

// sentPolicies returns the policies a page sends in its headers, or its
// report-only ones if it enforces none, and says which of the two they are, or
// that there are none. A header can hold several, separated by commas, and a
// browser applies each of them separately. Nonces become
// minimalcsp.NoncePlaceholder, so that each is checked with the nonce of the
// response it's loaded with.
func sentPolicies(header http.Header) (policies []string, how string) {
	values, how := header.Values("Content-Security-Policy"), policyEnforced
	if len(values) == 0 {
		values, how = header.Values("Content-Security-Policy-Report-Only"), policyReportOnly
	}
	for _, value := range values {
		for policy := range strings.SplitSeq(value, ",") {
			if policy = strings.TrimSpace(policy); policy != "" {
				policies = append(policies, nonceSource.ReplaceAllString(policy, "'nonce-"+minimalcsp.NoncePlaceholder+"'"))
			}
		}
	}
	if len(policies) == 0 {
		how = policyAbsent
	}
	return policies, how
}
