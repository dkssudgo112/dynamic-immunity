//go:build bundled

// Private stdio only. No response inspection, listener, policy input or request logging.
package main

import (
	"bufio"
	"embed"
	"encoding/json"
	"os"
	"sync"

	"github.com/corazawaf/coraza/v3"
)

//go:embed coraza.conf-recommended crs-setup.conf.example rules/*.data rules/*.conf
var bundle embed.FS

func init() {
	shadow = serve
}

func serve() {
	policy, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(bundle).
		WithDirectivesFromFile("coraza.conf-recommended").
		WithDirectives("SecRuleEngine On\nSecResponseBodyAccess Off\nSecAuditEngine Off").
		WithDirectivesFromFile("crs-setup.conf.example").
		WithDirectivesFromFile("rules/*.conf"))
	if err != nil {
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	if enc.Encode("coraza-3.8.1-crs-4.31.0/2") != nil {
		return
	}
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(make([]byte, 8192), 4*1024*1024)
	for lines.Scan() {
		var batch []sample
		if json.Unmarshal(lines.Bytes(), &batch) != nil || len(batch) < 1 || len(batch) > 8 {
			os.Exit(2)
		}
		answers := make([]any, len(batch))
		errors := make([]error, len(batch))
		var group sync.WaitGroup
		for i, item := range batch {
			if len(item.Body) > 65536 {
				os.Exit(2)
			}
			group.Add(1)
			go func() {
				defer group.Done()
				decision, err := check(policy, item)
				answers[i], errors[i] = decision.Denied, err
				// Old observers still receive a boolean. Never return matched data.
				if item.Evidence {
					ids := decision.Matched
					if len(ids) > 16 {
						ids = ids[len(ids)-16:]
					}
					answers[i] = struct {
						Denied bool  `json:"denied"`
						Rules  []int `json:"rules,omitempty"`
					}{decision.Denied, ids}
				}
			}()
		}
		group.Wait()
		for _, err := range errors {
			if err != nil {
				os.Exit(2)
			}
		}
		if enc.Encode(answers) != nil {
			os.Exit(2)
		}
	}
	if lines.Err() != nil {
		os.Exit(2)
	}
}
