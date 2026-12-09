// Package filefilter provides a concurrent pipeline for filtering files by size, content type, and glob patterns.
package filefilter

import (
	"context"
	"runtime"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	gitIgnoreFile = ".gitignore"
	dotSnykFile   = ".snyk"
)

var ignoreFiles = []string{gitIgnoreFile, dotSnykFile}

// FileFilter defines the contract for any logic that decides if a file should be dropped.
type FileFilter interface {
	FilterOut(path string) bool
	RecordMetrics(analytics Analytics)
}

// Analytics defines the metrics recording interface used by the filter pipeline.
type Analytics interface {
	RecordSizeFiltered(total int)
	RecordFileFilterTimeMs(startTime time.Time)
}

// Pipeline holds the configuration for the filtering process.
type Pipeline struct {
	logger             *zerolog.Logger
	concurrency        int
	filters            []FileFilter
	customGlobPatterns []string
	analytics          Analytics
	invocationCtx      workflow.InvocationContext
	projectRoot        string
}

// Option defines the functional option type.
type Option func(*Pipeline)

// NewPipeline creates a filter pipeline with reasonable defaults.
// Default concurrency is set to runtime.NumCPU().
func NewPipeline(opts ...Option) *Pipeline {
	// Default values
	p := &Pipeline{
		concurrency:        runtime.NumCPU(),
		filters:            []FileFilter{},
		customGlobPatterns: getCustomGlobIgnoreRules(),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// WithConcurrency allows overriding the default worker count.
func WithConcurrency(n int) Option {
	return func(p *Pipeline) {
		if n > 0 {
			p.concurrency = n
		}
	}
}

// WithLogger sets the logger for the pipeline.
func WithLogger(logger *zerolog.Logger) Option {
	return func(p *Pipeline) {
		p.logger = logger
	}
}

// WithFilters allows passing multiple filters (FileSizeFilter, TextFileOnlyFilter).
func WithFilters(filters ...FileFilter) Option {
	return func(p *Pipeline) {
		p.filters = append(p.filters, filters...)
	}
}

// WithAnalytics sets the analytics recorder for filter metrics.
func WithAnalytics(analytics Analytics) Option {
	return func(p *Pipeline) {
		p.analytics = analytics
	}
}

// WithExcludeGlobs adds user-defined patterns to the pipeline's exclude list.
func WithExcludeGlobs(userPatterns []string) Option {
	return func(p *Pipeline) {
		if len(userPatterns) > 0 {
			p.customGlobPatterns = append(p.customGlobPatterns, userPatterns...)
		}
	}
}

// WithInvocationContext sets the invocation context the file filter is built from, so filtering
// follows the invocation's configuration. Without it, filtering falls back to GAF's defaults.
func WithInvocationContext(invocationCtx workflow.InvocationContext) Option {
	return func(p *Pipeline) {
		p.invocationCtx = invocationCtx
	}
}

// WithProjectRoot sets the project root directory used to bound ancestor ignore-rule discovery for single-file inputs.
func WithProjectRoot(projectRoot string) Option {
	return func(p *Pipeline) {
		p.projectRoot = projectRoot
	}
}

// Filter processes the input channel through the configured filters concurrently.
// It returns a new channel containing only the files that passed all filters.
func (p *Pipeline) Filter(ctx context.Context, inputPaths []string) chan string {
	filterStart := time.Now()
	files := streamAllowedFiles(ctx, inputPaths, p.projectRoot, ignoreFiles, p.customGlobPatterns, p.invocationCtx, p.logger)

	// Output channel buffer size matches concurrency for optimal flow
	filteredFiles := make(chan string, p.concurrency)
	var wg sync.WaitGroup

	// Spin up workers based on the configured concurrency
	for i := 0; i < p.concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}

			// Iterate over incoming paths
			for path := range files {
				keep := true

				// Apply all configured filters
				for _, filter := range p.filters {
					if filter.FilterOut(path) {
						keep = false
						break
					}
				}

				if keep {
					select {
					case filteredFiles <- path:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}

	// Closer routine
	go func() {
		wg.Wait()
		if p.analytics != nil {
			p.analytics.RecordFileFilterTimeMs(filterStart)
			// Record specific metrics from each filter
			for _, filter := range p.filters {
				filter.RecordMetrics(p.analytics)
			}
		}
		close(filteredFiles)
	}()
	return filteredFiles
}
