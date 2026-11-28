package core

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"
)

type RunOptions struct {
	Once   bool // check each source once and return (CLI -once, and every Vercel invocation)
	Logger *slog.Logger
}

// Run wires the swarm together:
//
//	watchers (1 per source) ──► describers (+ Claude analyst, optional) ──► notifier
//
// Each new document is downloaded once: the describer reads its one-line
// description from it, and the analyst, when enabled, sends it to Claude.
//
// In Once mode it returns a report per source; otherwise it runs until ctx ends.
func Run(ctx context.Context, cfg *Config, store *Store, backend Backend, opts RunOptions) []SourceReport {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	fetcher := NewFetcher(cfg.UserAgentString(), cfg.Timeout.Duration)
	analyst := NewAnalyst(cfg, fetcher, log)
	notifier := NewNotifier(backend, log)
	if opts.Once {
		notifier.flushAfter = 24 * time.Hour // one combined message at the end of the run
	}
	log.Info("grantwatch run starting", "sources", len(cfg.Sources), "once", opts.Once,
		"analyst", analyst != nil, "alerts", notifier.Channels())

	findings := make(chan Finding, 256)
	enriched := make(chan Finding, 256)

	notifyDone := make(chan struct{})
	go func() {
		notifier.Run(enriched)
		close(notifyDone)
	}()

	docBytes := int64(cfg.Analyst.MaxDocMB) << 20
	var awg sync.WaitGroup
	for i := 0; i < cfg.Analyst.Workers; i++ {
		awg.Add(1)
		go func() {
			defer awg.Done()
			for f := range findings {
				if doc := fetchDocument(ctx, fetcher, &f, docBytes, log); doc != nil {
					f.Description = describeDocument(doc.Body, doc.ContentType)
					if analyst != nil {
						analyst.enrichDoc(ctx, &f, doc)
					}
				}
				enriched <- f
			}
		}()
	}

	var (
		mu      sync.Mutex
		reports []SourceReport
		wwg     sync.WaitGroup
	)
	for _, src := range cfg.Sources {
		w := &Watcher{src: src, cfg: cfg, fetcher: fetcher, store: store, out: findings, log: log, now: time.Now,
			deferSave: opts.Once}
		wwg.Add(1)
		go func() {
			defer wwg.Done()
			w.Run(ctx, opts.Once, func(r SourceReport) {
				if opts.Once {
					mu.Lock()
					reports = append(reports, r)
					mu.Unlock()
				}
			})
		}()
	}

	// Shut down in pipeline order so nothing in flight is lost.
	wwg.Wait()
	close(findings)
	awg.Wait()
	close(enriched)
	<-notifyDone

	if opts.Once {
		// Saved only now, after the alerts went out. If the platform kills
		// the function before this point, nothing is marked as seen, so the
		// next run finds the same documents again and alerts then, instead
		// of them being recorded as seen and never sent.
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := store.Save(sctx); err != nil {
			log.Error("saving state failed", "err", err)
		}
		cancel()
	}

	sort.Slice(reports, func(i, j int) bool { return reports[i].Source < reports[j].Source })
	return reports
}
