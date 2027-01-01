package filefilter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const logKeyPath = "path"

// dotSnykSections are the .snyk exclude sections honored by this extension. The framework defaults to "global" and "code".
var dotSnykSections = []utils.DotSnykExcludeSectionName{utils.DotSnykExcludeGlobal, utils.DotSnykExcludeSecrets}

// streamAllowedFiles iterates over multiple input paths, applies rules from specific
// ignore files (.gitignore) combined with rules from customGlobPatterns, and returns a single merged channel containing
// only the file paths that are allowed (not ignored).
func streamAllowedFiles(
	ctx context.Context,
	inputPaths []string,
	projectRoot string,
	ignoreFilenames []string,
	customGlobPatterns []string,
	invocationCtx workflow.InvocationContext,
	logger *zerolog.Logger,
) chan string {
	mergedFiles := make(chan string, 100)
	var wg sync.WaitGroup

	for _, path := range inputPaths {
		wg.Add(1)

		go func(rootPath string) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}

			cleanPath := filepath.Clean(rootPath)
			if isSingleFileInput(cleanPath, logger) {
				allowed, err := isSingleFileAllowed(cleanPath, projectRoot, ignoreFilenames, customGlobPatterns, invocationCtx, logger)
				if err != nil {
					logger.Error().Err(err).Str(logKeyPath, cleanPath).Msg("failed to check if file is allowed, skipping path")
					return
				}
				if allowed {
					select {
					case mergedFiles <- cleanPath:
					case <-ctx.Done():
					}
				}
				return
			}

			streamDirectory(ctx, rootPath, ignoreFilenames, customGlobPatterns, invocationCtx, logger, mergedFiles)
		}(path)
	}

	// Closer: Monitor the WaitGroup and close the channel when all paths are done.
	go func() {
		wg.Wait()
		close(mergedFiles)
	}()
	return mergedFiles
}

// streamDirectory walks rootPath, applies the ignore rules found beneath it and sends the allowed files to out.
func streamDirectory(
	ctx context.Context,
	rootPath string,
	ignoreFilenames []string,
	customGlobPatterns []string,
	invocationCtx workflow.InvocationContext,
	logger *zerolog.Logger,
	out chan<- string,
) {
	// Initialize the file walker/filter, honoring the "global" and "secrets"
	// sections of any .snyk file (the framework defaults to "global" and "code").
	filter := newFileFilter(invocationCtx, rootPath, logger, filterOptions()...)

	// Get rules from the passed filenames
	foundIgnoreRules, err := filter.GetRules(ignoreFilenames)
	if err != nil {
		// Log and skip this path, but don't crash the whole stream
		logger.Error().Err(err).Str(logKeyPath, rootPath).Msg("failed to parse ignore rules, skipping path")
		return
	}

	// Merge global custom rules with the specific rules found in files.
	localRules := make([]string, 0, len(customGlobPatterns)+len(foundIgnoreRules))
	localRules = append(localRules, customGlobPatterns...)
	localRules = append(localRules, foundIgnoreRules...)

	//  Get the stream of allowed files.
	pathFileStream := filter.GetFilteredFiles(filter.GetAllFiles(), localRules)

	for file := range pathFileStream {
		select {
		case out <- file:
		case <-ctx.Done():
			return
		}
	}
}

func filterOptions() []utils.FileFilterOption {
	return []utils.FileFilterOption{
		utils.WithThreadNumber(runtime.NumCPU()),
		utils.WithDotSnykSections(dotSnykSections),
	}
}

// isSingleFileInput reports whether inputPath is a non-directory entry (including symlinks).
func isSingleFileInput(inputPath string, logger *zerolog.Logger) bool {
	info, err := os.Lstat(inputPath)
	if err != nil {
		logger.Debug().Err(err).Str(logKeyPath, inputPath).Msg("could not stat input path, treating it as a directory")
		return false
	}

	return !info.IsDir()
}

func isSingleFileAllowed(
	filePath string,
	projectRoot string,
	ignoreFilenames []string,
	customGlobPatterns []string,
	invocationCtx workflow.InvocationContext,
	logger *zerolog.Logger,
) (bool, error) {
	filter := newFileFilter(invocationCtx, projectRoot, logger, filterOptions()...)
	allowed, err := filter.IsFileAllowed(filePath, ignoreFilenames, customGlobPatterns)
	if err != nil {
		return false, fmt.Errorf("failed to check if file is allowed: %w", err)
	}

	return allowed, nil
}

// newFileFilter builds the file filter from the invocation context when one is supplied, so
// filtering follows the invocation's configuration, and from defaults otherwise.
func newFileFilter(invocationCtx workflow.InvocationContext, rootPath string, logger *zerolog.Logger, options ...utils.FileFilterOption) *utils.FileFilter {
	if invocationCtx == nil {
		logger.Debug().Msg("invocation context not supplied; using default file filter configuration")
		return utils.NewFileFilter(
			rootPath,
			logger,
			options...,
		)
	}

	return invocationCtx.GetFileFilter(
		rootPath,
		options...,
	)
}
