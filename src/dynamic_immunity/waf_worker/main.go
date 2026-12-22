// Paired offline comparator. No listener, client, destination, proxy or request logs.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"
)

type sample struct {
	Target, Method, Version string
	Headers                 [][2]string
	Body                    []byte
	Evidence                bool
}

type result struct {
	Denied  bool
	Matched []int
	Nanos   int64
}

func check(waf coraza.WAF, s sample) (result, error) {
	start := time.Now()
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 50000, "192.0.2.2", 80)
	tx.ProcessURI(s.Target, s.Method, s.Version)
	for _, h := range s.Headers {
		tx.AddRequestHeader(h[0], h[1])
		if strings.EqualFold(h[0], "host") {
			tx.SetServerName(h[1])
		}
	}
	if tx.ProcessRequestHeaders() == nil {
		interruption, _, err := tx.WriteRequestBody(s.Body)
		if err != nil {
			return result{}, err
		}
		if interruption == nil {
			if _, err = tx.ProcessRequestBody(); err != nil {
				return result{}, err
			}
		}
	}
	out := result{Denied: tx.IsInterrupted(), Nanos: time.Since(start).Nanoseconds()}
	for _, m := range tx.MatchedRules() {
		out.Matched = append(out.Matched, m.Rule().ID())
	}
	return out, nil
}

// Optional local worker built with a fixed, reviewed rule bundle. The offline
// comparator continues to support the historical two-path replay protocol.
var shadow func()

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--shadow" && shadow != nil {
		shadow()
		return
	}
	if len(os.Args) != 3 {
		panic("expected recommended configuration and pinned CRS directory")
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().
		WithDirectivesFromFile(os.Args[1]).
		WithDirectives("SecRuleEngine On\nSecResponseBodyAccess Off\nSecAuditEngine Off").
		WithDirectivesFromFile(filepath.Join(os.Args[2], "crs-setup.conf.example")).
		WithDirectivesFromFile(filepath.Join(os.Args[2], "rules", "*.conf")))
	if err != nil {
		panic(err)
	}
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var s sample
		if err := dec.Decode(&s); err == io.EOF {
			return
		} else if err != nil {
			panic("bad fixture")
		}
		verdict, err := check(waf, s)
		if err != nil || enc.Encode(verdict) != nil {
			fmt.Fprintln(os.Stderr, "transaction failed")
			os.Exit(1)
		}
	}
}
