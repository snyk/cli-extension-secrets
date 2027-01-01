// Package secretstest implements the Snyk secrets test workflow.
package secretstest

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rs/zerolog"
	"github.com/snyk/go-application-framework/pkg/apiclients/fileupload"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"
	"github.com/snyk/go-application-framework/pkg/workflow"

	"github.com/snyk/cli-extension-secrets/internal/clients/testshim"
	"github.com/snyk/cli-extension-secrets/internal/clients/upload"
	"github.com/snyk/cli-extension-secrets/internal/commands/cmdctx"
	ff "github.com/snyk/cli-extension-secrets/pkg/filefilter"
)

// Secrets workflow constants.
const (
	LogFieldCount = "count"
	ReportURL     = "report-url"
)

// ReportConfig holds the configuration for the --report flag and related project attributes.
type ReportConfig struct {
	Report                     bool
	TargetName                 string
	TargetReference            string
	ProjectTags                string
	ProjectBusinessCriticality string
	ProjectEnvironment         string
	ProjectLifecycle           string
	ProjectPageURL             *string
}

// CommandArgs holds the arguments required to construct a Command.
type CommandArgs struct {
	InvocationContext workflow.InvocationContext
	UserInterface     *CLIUserInterface
	GetClients        newClientsFunc
	OrgID             string
	RootFolderID      string
	GitRootDir        string
	RepoURL           string
	Branch            string
	CommitRef         string
	Excludes          []string
	ErrorFactory      *ErrorFactory
	SeverityThreshold string
	ReportConfig      ReportConfig
}

// Command orchestrates file upload, scanning, and output preparation for secrets testing.
type Command struct {
	Logger            *zerolog.Logger
	OrgID             string
	RootFolderID      string
	GitRootDir        string
	RepoURL           string
	Branch            string
	CommitRef         string
	Clients           *WorkflowClients
	Excludes          []string
	ErrorFactory      *ErrorFactory
	UserInterface     UserInterface
	SeverityThreshold string
	ReportConfig      ReportConfig
}

type newClientsFunc func(workflow.InvocationContext, string) (*WorkflowClients, error)

// WorkflowClients groups the API clients used during the secrets workflow.
type WorkflowClients struct {
	TestAPIShim       testshim.Client
	FileUpload        upload.Client
	HistoryFileUpload upload.Client
}

// NewWorkflowClients creates the API clients needed for the secrets workflow.
func NewWorkflowClients(ictx workflow.InvocationContext, orgID string) (*WorkflowClients, error) {
	uploadClient, err := upload.NewClient(ictx, orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to create upload client: %w", err)
	}

	largeFileUpload := fileupload.WithLargeFileUpload(true)
	largeFileUploadClient, err := upload.NewClient(ictx, orgID, largeFileUpload)
	if err != nil {
		return nil, fmt.Errorf("failed to create large file upload client: %w", err)
	}

	testShimClient, err := testshim.NewClient(ictx)
	if err != nil {
		return nil, fmt.Errorf("failed to create test shim client: %w", err)
	}

	return &WorkflowClients{
		TestAPIShim:       testShimClient,
		FileUpload:        uploadClient,
		HistoryFileUpload: largeFileUploadClient,
	}, nil
}

// NewCommand constructs a Command from the provided arguments.
func NewCommand(args *CommandArgs) (*Command, error) {
	if args == nil {
		return nil, fmt.Errorf("args is nil")
	}
	if args.GetClients == nil {
		return nil, fmt.Errorf("GetClients function must be provided")
	}
	logger := args.InvocationContext.GetEnhancedLogger()

	clients, err := args.GetClients(args.InvocationContext, args.OrgID)
	if err != nil {
		return nil, fmt.Errorf("failed to create clients: %w", err)
	}

	return &Command{
		Logger:            logger,
		Clients:           clients,
		OrgID:             args.OrgID,
		RepoURL:           args.RepoURL,
		Branch:            args.Branch,
		CommitRef:         args.CommitRef,
		RootFolderID:      args.RootFolderID,
		GitRootDir:        args.GitRootDir,
		ErrorFactory:      args.ErrorFactory,
		UserInterface:     args.UserInterface,
		Excludes:          args.Excludes,
		SeverityThreshold: args.SeverityThreshold,
		ReportConfig:      args.ReportConfig,
	}, nil
}

// RunWorkflow uploads files, triggers a scan, and returns the formatted results.
func (c *Command) RunWorkflow(
	ctx context.Context,
	inputPath string,
) ([]workflow.Data, error) {
	uploadRevision, err := c.filterAndUploadFiles(ctx, inputPath)
	if err != nil {
		return nil, err
	}

	c.UserInterface.SetTitle(TitleScanning)
	testResult, err := c.triggerScan(ctx, uploadRevision)
	if err != nil {
		return nil, err
	}

	c.UserInterface.SetTitle(TitleRetrievingResults)
	output, err := c.prepareOutput(ctx, testResult)
	if err != nil {
		return nil, c.ErrorFactory.NewPrepareOutputError(err)
	}

	return output, err
}

func (c *Command) filterAndUploadFiles(ctx context.Context, inputPath string) (string, error) {
	instrumentation := cmdctx.Instrumentation(ctx)
	ictx := cmdctx.Ictx(ctx)

	textFilesFilter := ff.NewPipeline(
		ff.WithConcurrency(runtime.NumCPU()),
		ff.WithExcludeGlobs(c.Excludes),
		ff.WithFilters(
			ff.FileSizeFilter(c.Logger),
			ff.TextFileOnlyFilter(c.Logger),
		),
		ff.WithLogger(c.Logger),
		ff.WithAnalytics(instrumentation),
		ff.WithInvocationContext(ictx),
		ff.WithProjectRoot(c.GitRootDir),
	)
	pathsChan := textFilesFilter.Filter(ctx, []string{inputPath})

	// for file inputPath we need to compute the relativity of the file path w.r.t. the file's dir
	dir := inputPath
	ok, err := isFile(inputPath)
	if err != nil {
		return "", fmt.Errorf("failed to determine if inputPath is a file: %w", err)
	}
	if ok {
		dir = filepath.Dir(inputPath)
	}

	uploadStartTime := time.Now()
	uploadRevision, err := c.Clients.FileUpload.CreateRevisionFromChan(ctx, pathsChan, dir)
	if err != nil {
		return "", c.ErrorFactory.NewUploadError(err)
	}
	if instrumentation != nil {
		instrumentation.RecordFileUploadTimeMs(uploadStartTime)
	}

	return uploadRevision.RevisionID.String(), nil
}

//nolint:ireturn // supposed to return interface.
func (c *Command) triggerScan(ctx context.Context, uploadRevision string) (testapi.TestResult, error) {
	instrumentation := cmdctx.Instrumentation(ctx)
	scanStartTime := time.Now()

	testResource, err := createTestResource(uploadRevision, c.RepoURL, c.RootFolderID, c.Branch, c.CommitRef)
	if err != nil {
		return nil, c.ErrorFactory.NewTestResourceError(err)
	}

	testConfig := buildTestConfiguration(&c.ReportConfig, c.SeverityThreshold, c.Branch)
	resources := []testapi.TestResourceCreateItem{testResource}
	param := testapi.NewStartTestParamsFromResources(c.OrgID, &resources, testConfig)

	testResult, err := c.executeTest(ctx, param)
	if err != nil {
		return nil, c.ErrorFactory.NewExecuteTestError(err)
	}

	if instrumentation != nil {
		instrumentation.RecordAnalysisTimeMs(scanStartTime)
	}
	return testResult, nil
}

func createTestResource(revisionID, repoURL, rootFolderID, branch, commitRef string) (testapi.TestResourceCreateItem, error) {
	uploadResource := testapi.UploadResource{
		ContentType:   testapi.UploadResourceContentTypeSource,
		FilePatterns:  []string{},
		RevisionId:    revisionID,
		RepositoryUrl: &repoURL,
		RootFolderId:  &rootFolderID,
		Type:          testapi.Upload,
	}

	uploadResource.ScmContext = buildScmContext(repoURL, branch, commitRef)

	var baseResourceVariant testapi.BaseResourceVariantCreateItem
	if err := baseResourceVariant.FromUploadResource(uploadResource); err != nil {
		return testapi.TestResourceCreateItem{}, fmt.Errorf("failed to create base resource variant: %w", err)
	}

	baseResource := testapi.BaseResourceCreateItem{
		Resource: baseResourceVariant,
		Type:     testapi.BaseResourceCreateItemTypeBase,
	}

	var testResource testapi.TestResourceCreateItem
	if err := testResource.FromBaseResourceCreateItem(baseResource); err != nil {
		return testapi.TestResourceCreateItem{}, fmt.Errorf("failed to create test resource: %w", err)
	}

	return testResource, nil
}

func buildScmContext(repoURL, branch, commitRef string) *testapi.ScmContext {
	if repoURL == "" && branch == "" && commitRef == "" {
		return nil
	}

	scmCtx := &testapi.ScmContext{}
	if repoURL != "" {
		scmCtx.RepoUrl = &repoURL
	}
	if branch != "" {
		scmCtx.Branch = &branch
	}
	if commitRef != "" {
		scmCtx.CommitRef = &commitRef
	}

	return scmCtx
}

func (c *Command) prepareOutput(
	ctx context.Context,
	testResult testapi.TestResult,
) ([]workflow.Data, error) {
	var outputData []workflow.Data
	ictx := cmdctx.Ictx(ctx)

	if ictx == nil {
		return nil, fmt.Errorf("invocation context is nil")
	}

	if c.ReportConfig.Report && c.ReportConfig.ProjectPageURL != nil {
		projectID := retrieveProjectID(testResult, c.Logger)
		if projectID != nil {
			projectPageURL, err := url.JoinPath(*c.ReportConfig.ProjectPageURL, projectID.String())
			if err == nil {
				testResult.SetMetadata(ReportURL, projectPageURL)
			}
		}
	}

	testResultData := ufm.CreateWorkflowDataFromTestResults(
		ictx.GetWorkflowIdentifier(),
		[]testapi.TestResult{testResult},
	)

	if testResultData != nil {
		outputData = append(outputData, testResultData)
	}

	return outputData, nil
}

//nolint:ireturn // supposed to return interface.
func (c *Command) executeTest(ctx context.Context, params testapi.StartTestParams) (testapi.TestResult, error) {
	testHandle, err := c.Clients.TestAPIShim.StartTest(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("failed to start test: %w", err)
	}

	if waitErr := testHandle.Wait(ctx); waitErr != nil {
		return nil, fmt.Errorf("test run failed: %w", waitErr)
	}

	finalResult := testHandle.Result()
	if finalResult == nil {
		return nil, fmt.Errorf("test completed but no result was returned")
	}

	if finalResult.GetExecutionState() == testapi.TestExecutionStatesErrored {
		apiErrors := finalResult.GetErrors()
		if apiErrors != nil && len(*apiErrors) > 0 {
			var errorMessages []string
			for _, apiError := range *apiErrors {
				errorMessages = append(errorMessages, apiError.Detail)
			}
			return nil, fmt.Errorf("test execution error: %v", strings.Join(errorMessages, "; "))
		}
		return nil, fmt.Errorf("test execution error: %v", "an unknown error occurred")
	}

	findingsData, complete, err := finalResult.Findings(ctx)
	if err != nil {
		c.Logger.Error().Err(err).Msg("Error fetching findings")
		if !complete && len(findingsData) > 0 {
			c.Logger.Warn().Int(LogFieldCount, len(findingsData)).Msg("Partial findings retrieved as an error occurred")
		}
		return nil, fmt.Errorf("test execution error: test completed but findings could not be retrieved: %w", err)
	}

	if !complete {
		if len(findingsData) > 0 {
			c.Logger.Warn().Int(LogFieldCount, len(findingsData)).Msg("Partial findings retrieved; findings retrieval incomplete")
		}
		return nil, fmt.Errorf("test execution error: test completed but findings could not be retrieved")
	}

	return finalResult, nil
}

func buildTestConfiguration(rc *ReportConfig, severityThreshold, branch string) *testapi.TestConfiguration {
	cfg := &testapi.TestConfiguration{
		ScanConfig: &testapi.ScanConfiguration{Secrets: &testapi.SecretsScanConfiguration{}},
	}

	if severityThreshold != "" {
		threshold := testapi.Severity(severityThreshold)
		cfg.LocalPolicy = &testapi.LocalPolicy{
			SeverityThreshold: &threshold,
		}
	}

	if !rc.Report {
		return cfg
	}

	report := true
	cfg.PublishReport = &report

	if rc.TargetName != "" {
		cfg.TargetName = &rc.TargetName
	}

	// default to use the detected branch if available
	if branch != "" {
		cfg.TargetReference = &branch
	}
	if rc.TargetReference != "" {
		cfg.TargetReference = &rc.TargetReference
	}
	if rc.ProjectBusinessCriticality != "" {
		cfg.ProjectBusinessCriticality = &rc.ProjectBusinessCriticality
	}
	if rc.ProjectEnvironment != "" {
		envs := strings.Split(rc.ProjectEnvironment, ",")
		cfg.ProjectEnvironment = &envs
	}
	if rc.ProjectLifecycle != "" {
		lifecycles := strings.Split(rc.ProjectLifecycle, ",")
		cfg.ProjectLifecycle = &lifecycles
	}
	if rc.ProjectTags != "" {
		tags := strings.Split(rc.ProjectTags, ",")
		cfg.ProjectTags = &tags
	}

	return cfg
}

func retrieveProjectID(testResult testapi.TestResult, logger *zerolog.Logger) *uuid.UUID {
	componentsPtr, ok := testResult.Get(testapi.TestResultComponents).(*[]testapi.TestComponent)
	if !ok || componentsPtr == nil || len(*componentsPtr) == 0 {
		logger.Warn().Msg("Unable to retrieve project ID from components")
		return nil
	}

	first := (*componentsPtr)[0]
	if first.ProjectId == nil || *first.ProjectId == uuid.Nil {
		logger.Warn().Msg("Unable to retrieve project ID from component")
		return nil
	}

	id := *first.ProjectId
	return &id
}

// uploadBundlePath uploads the git history bundle as a single (possibly large) file and returns the revision ID.
func (c *Command) uploadBundlePath(ctx context.Context, bundlePath string) (string, error) {
	instrumentation := cmdctx.Instrumentation(ctx)

	pathsChan := make(chan string, 2) //nolint:mnd // The bundle and, optionally, the .snyk file.
	// The upload client opens each path from the filesystem and makes it relative to rootPath, so it must be the full path.
	pathsChan <- bundlePath
	// A .snyk file copied next to the bundle travels with it so that the exclusions can be applied to the history scan.
	dotSnykPath := filepath.Join(filepath.Dir(bundlePath), dotSnykFileName)
	if _, statErr := os.Stat(dotSnykPath); statErr == nil {
		pathsChan <- dotSnykPath
	}
	close(pathsChan)

	uploadStartTime := time.Now()
	uploadResult, err := c.Clients.HistoryFileUpload.CreateRevisionFromChan(ctx, pathsChan, filepath.Dir(bundlePath))

	// The scan is meaningless without the bundle, and it can be skipped while the upload still succeeds because the
	// .snyk file went through. So check for a skipped bundle whenever the upload did not fail for another reason.
	// When the bundle is the only file sent, the upload client returns fileupload.ErrNoFilesProvided instead.
	bundleName := filepath.Base(bundlePath)
	if err == nil || errors.Is(err, fileupload.ErrNoFilesProvided) {
		if i := slices.IndexFunc(uploadResult.SkippedFiles, func(f fileupload.SkippedFile) bool {
			return f.Path == bundleName || f.Path == bundlePath
		}); i >= 0 {
			return "", c.ErrorFactory.NewHistoryBundleSkippedError(bundleName, uploadResult.SkippedFiles[i].Reason)
		}
	}
	if err != nil {
		return "", c.ErrorFactory.NewUploadError(err)
	}

	if instrumentation != nil {
		instrumentation.RecordFileUploadTimeMs(uploadStartTime)
	}

	return uploadResult.RevisionID.String(), nil
}

// dotSnykFileName is the name of the Snyk policy file.
const dotSnykFileName = ".snyk"

// copyDotSnyk copies the .snyk file from the git root directory into destDir, if it exists.
func (c *Command) copyDotSnyk(destDir string) error {
	src := filepath.Join(c.GitRootDir, dotSnykFileName)
	data, err := os.ReadFile(src) //nolint:gosec // Path is built from the git root directory.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", src, err)
	}
	if err := os.WriteFile(filepath.Join(destDir, dotSnykFileName), data, 0o600); err != nil { //nolint:gosec // destDir is the temp dir we created.
		return fmt.Errorf("failed to write .snyk to %s: %w", destDir, err)
	}
	return nil
}

// RunGitHistoryWorkflow packages the repository's full git history and scans it.
func (c *Command) RunGitHistoryWorkflow(
	ctx context.Context,
) ([]workflow.Data, error) {
	config := cmdctx.Ictx(ctx).GetConfiguration()

	// make the bare clone of the repository into a tmp dir
	workDir, err := createHistoryTempDir(config)
	if err != nil {
		return nil, err
	}
	defer func() {
		if rmErr := os.RemoveAll(workDir); rmErr != nil {
			c.Logger.Warn().Err(rmErr).Msg("could not remove git history temp dir")
		}
	}()

	instrumentation := cmdctx.Instrumentation(ctx)
	if instrumentation != nil {
		instrumentation.RecordGitHistoryScan()
	}
	bundleStartTime := time.Now()
	bundlePath, err := c.createHistoryBundle(ctx, workDir)
	if err != nil {
		return nil, c.ErrorFactory.NewGitHistoryError(err)
	}
	if instrumentation != nil {
		instrumentation.RecordGitBundleTimeMs(bundleStartTime)
		if info, statErr := os.Stat(bundlePath); statErr == nil {
			instrumentation.RecordGitBundleSizeMB(info.Size())
		} else {
			c.Logger.Warn().Err(statErr).Msg("could not determine git bundle size")
		}
	}
	c.Logger.Debug().Str("bundlePath", bundlePath).Msg("created git bundle")

	if err := c.copyDotSnyk(workDir); err != nil {
		c.Logger.Warn().Err(err).Msg("could not copy .snyk file, continuing without it")
	}

	// upload the bundle
	revisionID, err := c.uploadBundlePath(ctx, bundlePath)
	if err != nil {
		return nil, err
	}

	c.Logger.Debug().Str("revisionID", revisionID).Msg("uploaded git bundle")

	c.UserInterface.SetTitle(TitleScanning)
	testResult, err := c.triggerScan(ctx, revisionID)
	if err != nil {
		return nil, err
	}

	c.UserInterface.SetTitle(TitleRetrievingResults)
	output, err := c.prepareOutput(ctx, testResult)
	if err != nil {
		return nil, c.ErrorFactory.NewPrepareOutputError(err)
	}

	return output, nil
}
