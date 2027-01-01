package secretstest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/snyk/go-application-framework/pkg/apiclients/fileupload"
	gafclientmocks "github.com/snyk/go-application-framework/pkg/apiclients/mocks"
	"github.com/snyk/go-application-framework/pkg/apiclients/testapi"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/utils"
	"github.com/snyk/go-application-framework/pkg/utils/ufm"

	mockupload "github.com/snyk/cli-extension-secrets/internal/clients/upload/mocks"
	"github.com/snyk/cli-extension-secrets/internal/commands/cmdctx"
	mock_secretstest "github.com/snyk/cli-extension-secrets/internal/commands/secretstest/testdata/mocks"

	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	mock_testshim "github.com/snyk/cli-extension-secrets/internal/clients/testshim/mocks"
)

func TestCommand_RunWorkflow_Success(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	// Setup test case
	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)

	// Mock successful scan trigger
	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	handle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)

	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(handle, nil)
	handle.EXPECT().Wait(gomock.Any())
	handle.EXPECT().Result().Return(mockTestResult)
	mockTestResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()

	findingContent, err := os.ReadFile("./testdata/finding.json")
	if err != nil {
		t.Fatalf("Error reading mock file: %v", err)
	}

	var expectedFindings []testapi.FindingData
	err = json.Unmarshal(findingContent, &expectedFindings)
	if err != nil {
		t.Fatal("Error unmarshalling JSON mock")
	}

	mockTestResult.EXPECT().Findings(gomock.Any()).Return(expectedFindings, true, nil).AnyTimes()

	// Mock successful test result prepare
	testID := uuid.New()
	mockTestResult.EXPECT().GetTestID().Return(&testID)
	mockTestResult.EXPECT().GetTestConfiguration().Return(&testapi.TestConfiguration{})
	mockTestResult.EXPECT().GetCreatedAt().Return(&time.Time{})
	mockTestResult.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{})
	mockTestResult.EXPECT().GetWarnings().Return(&[]testapi.IoSnykApiCommonError{})
	mockTestResult.EXPECT().GetPassFail().Return(nil)
	mockTestResult.EXPECT().GetOutcomeReason().Return(nil)
	mockTestResult.EXPECT().GetEffectiveSummary().Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultTestSubject).Return(&testapi.TestSubject{})
	mockTestResult.EXPECT().Get(testapi.TestResultSubjectLocators).Return(&[]testapi.TestSubjectLocator{})
	mockTestResult.EXPECT().Get(testapi.TestResultBreachedPolicies).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultRawSummary).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultTestFacts).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultMetadata).Return(map[string]interface{}{})
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{})

	// Mock CLIUserInterface calls
	mockUI.EXPECT().SetTitle(gomock.Any()).AnyTimes()

	// Mock ictx
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	// Execute
	output, err := cmd.RunWorkflow(ctx, ".")

	// Assert
	assert.NoError(t, err)
	assert.NotEmpty(t, output)
	assert.Empty(t, output[0].GetErrorList())

	// Check findings
	tr := ufm.GetTestResultsFromWorkflowData(output[0])
	findings, _, err := tr[0].Findings(ctx)
	require.NoError(t, err)
	assert.Len(t, findings, 1)
	assert.Len(t, expectedFindings, 1)
	// checking key to check if the same finding is returned
	assert.Equal(t, findings[0].Attributes.Key, expectedFindings[0].Attributes.Key)
}

func TestCommand_RunWorkflow_ReportWithAllProjectAttributes(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	cmd.ReportConfig = ReportConfig{
		Report:                     true,
		TargetName:                 "my-project",
		TargetReference:            "main",
		ProjectBusinessCriticality: optionCritical,
		ProjectEnvironment:         "frontend," + optionBackend,
		ProjectLifecycle:           optionProduction + ",development",
		ProjectTags:                "team=security,priority=high",
	}

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)

	require.NotNil(t, cfg.PublishReport)
	assert.True(t, *cfg.PublishReport)

	require.NotNil(t, cfg.TargetName)
	assert.Equal(t, "my-project", *cfg.TargetName)

	require.NotNil(t, cfg.TargetReference)
	assert.Equal(t, "main", *cfg.TargetReference)

	require.NotNil(t, cfg.ProjectBusinessCriticality)
	assert.Equal(t, optionCritical, *cfg.ProjectBusinessCriticality)

	require.NotNil(t, cfg.ProjectEnvironment)
	assert.Equal(t, []string{optionFrontend, optionBackend}, *cfg.ProjectEnvironment)

	require.NotNil(t, cfg.ProjectLifecycle)
	assert.Equal(t, []string{optionProduction, "development"}, *cfg.ProjectLifecycle)

	require.NotNil(t, cfg.ProjectTags)
	assert.Equal(t, []string{"team=security", "priority=high"}, *cfg.ProjectTags)
}

func TestCommand_RunWorkflow_ReportWithoutOptionalAttributes(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	cmd.ReportConfig = ReportConfig{Report: true}

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)

	require.NotNil(t, cfg.PublishReport)
	assert.True(t, *cfg.PublishReport)

	assert.Nil(t, cfg.TargetName)
	assert.Nil(t, cfg.TargetReference)
	assert.Nil(t, cfg.ProjectBusinessCriticality)
	assert.Nil(t, cfg.ProjectEnvironment)
	assert.Nil(t, cfg.ProjectLifecycle)
	assert.Nil(t, cfg.ProjectTags)
}

func TestCommand_RunWorkflow_NoReportOmitsPublishAndAttributes(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)

	assert.Nil(t, cfg.PublishReport)
	assert.Nil(t, cfg.TargetName)
	assert.Nil(t, cfg.TargetReference)
	assert.Nil(t, cfg.ProjectBusinessCriticality)
	assert.Nil(t, cfg.ProjectEnvironment)
	assert.Nil(t, cfg.ProjectLifecycle)
	assert.Nil(t, cfg.ProjectTags)
}

func TestCommand_RunWorkflow_SeverityThresholdSetsLocalPolicy(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	cmd.SeverityThreshold = optionHigh

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)
	require.NotNil(t, cfg.LocalPolicy)
	require.NotNil(t, cfg.LocalPolicy.SeverityThreshold)
	assert.Equal(t, testapi.Severity(optionHigh), *cfg.LocalPolicy.SeverityThreshold)
}

func TestCommand_RunWorkflow_NoSeverityThresholdOmitsLocalPolicy(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)
	assert.Nil(t, cfg.LocalPolicy)
}

func TestCommand_RunWorkflow_AlwaysSetsSecretsScanConfig(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)
	require.NotNil(t, cfg.ScanConfig)
	assert.NotNil(t, cfg.ScanConfig.Secrets)
}

func TestCommand_RunWorkflow_PassesCorrectOrgID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	expectedOrgID := cmd.OrgID

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)
	assert.Equal(t, expectedOrgID, run.capturedParams.OrgID())
}

func TestCommand_RunWorkflow_ReportWithSeverityThresholdCombined(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	cmd.SeverityThreshold = optionMedium
	cmd.ReportConfig = ReportConfig{
		Report:     true,
		TargetName: "combo-project",
	}

	run, ctx := setupSuccessfulRunWithParamCapture(t, ctrl, mockClients, mockUI)
	output, err := cmd.RunWorkflow(ctx, ".")

	require.NoError(t, err)
	assert.NotEmpty(t, output)

	cfg := run.capturedParams.TestConfig()
	require.NotNil(t, cfg)

	require.NotNil(t, cfg.LocalPolicy)
	assert.Equal(t, testapi.Severity(optionMedium), *cfg.LocalPolicy.SeverityThreshold)

	require.NotNil(t, cfg.PublishReport)
	assert.True(t, *cfg.PublishReport)

	require.NotNil(t, cfg.TargetName)
	assert.Equal(t, "combo-project", *cfg.TargetName)

	require.NotNil(t, cfg.ScanConfig)
	assert.NotNil(t, cfg.ScanConfig.Secrets)
}

func Test_buildTestConfiguration_NoReportNoThreshold(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{}, "", "")

	require.NotNil(t, cfg.ScanConfig)
	assert.NotNil(t, cfg.ScanConfig.Secrets)
	assert.Nil(t, cfg.LocalPolicy)
	assert.Nil(t, cfg.PublishReport)
}

func Test_buildTestConfiguration_ThresholdOnly(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{}, optionCritical, "")

	require.NotNil(t, cfg.LocalPolicy)
	require.NotNil(t, cfg.LocalPolicy.SeverityThreshold)
	assert.Equal(t, testapi.Severity(optionCritical), *cfg.LocalPolicy.SeverityThreshold)
	assert.Nil(t, cfg.PublishReport)
}

func Test_buildTestConfiguration_ReportSetsPublishReport(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{Report: true}, "", "")

	require.NotNil(t, cfg.PublishReport)
	assert.True(t, *cfg.PublishReport)
}

func Test_buildTestConfiguration_CommaSeparatedEnvironment(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:             true,
		ProjectEnvironment: "frontend," + optionBackend + ",internal",
	}, "", "")

	require.NotNil(t, cfg.ProjectEnvironment)
	assert.Equal(t, []string{optionFrontend, optionBackend, "internal"}, *cfg.ProjectEnvironment)
}

func Test_buildTestConfiguration_CommaSeparatedLifecycle(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:           true,
		ProjectLifecycle: optionProduction + ",sandbox",
	}, "", "")

	require.NotNil(t, cfg.ProjectLifecycle)
	assert.Equal(t, []string{optionProduction, "sandbox"}, *cfg.ProjectLifecycle)
}

func Test_buildTestConfiguration_CommaSeparatedTags(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:      true,
		ProjectTags: "team=platform,priority=p1",
	}, "", "")

	require.NotNil(t, cfg.ProjectTags)
	assert.Equal(t, []string{"team=platform", "priority=p1"}, *cfg.ProjectTags)
}

func Test_buildTestConfiguration_UseDetectedBranchNoTargetRef(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report: true,
	}, "", "main")

	assert.Equal(t, *cfg.TargetReference, "main")
}

func Test_buildTestConfiguration_UseTargetRefInsteadOfBranch(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:          true,
		TargetReference: "custom-branch",
	}, "", "main")

	assert.Equal(t, *cfg.TargetReference, "custom-branch")
}

func Test_buildTestConfiguration_NonGitRepo(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report: true,
	}, "", "")

	assert.Nil(t, cfg.TargetReference)
}

func Test_buildTestConfiguration_NonGitRepoWithTargetRef(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:          true,
		TargetReference: "custom-branch",
	}, "", "")

	assert.Equal(t, *cfg.TargetReference, "custom-branch")
}

func Test_buildTestConfiguration_AttributesIgnoredWhenReportFalse(t *testing.T) {
	cfg := buildTestConfiguration(&ReportConfig{
		Report:                     false,
		TargetName:                 "should-be-ignored",
		TargetReference:            "also-ignored",
		ProjectBusinessCriticality: optionCritical,
		ProjectEnvironment:         optionFrontend,
		ProjectLifecycle:           optionProduction,
		ProjectTags:                "team=x",
	}, "", "main")

	assert.Nil(t, cfg.PublishReport)
	assert.Nil(t, cfg.TargetName)
	assert.Nil(t, cfg.TargetReference)
	assert.Nil(t, cfg.ProjectBusinessCriticality)
	assert.Nil(t, cfg.ProjectEnvironment)
	assert.Nil(t, cfg.ProjectLifecycle)
	assert.Nil(t, cfg.ProjectTags)
}

func TestPrepareOutput_NoReport_ReturnsFindingsInOutput(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	cmd := &Command{
		Logger:       &logger,
		ReportConfig: ReportConfig{Report: false},
	}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	findingContent, err := os.ReadFile("./testdata/finding.json")
	require.NoError(t, err)
	var expectedFindings []testapi.FindingData
	require.NoError(t, json.Unmarshal(findingContent, &expectedFindings))

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	setupMockTestResultForPrepareOutput(mockTestResult)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{}).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(expectedFindings, true, nil).AnyTimes()

	output, err := cmd.prepareOutput(ctx, mockTestResult)

	require.NoError(t, err)
	require.Len(t, output, 1)
	assert.Empty(t, output[0].GetErrorList())

	tr := ufm.GetTestResultsFromWorkflowData(output[0])
	require.Len(t, tr, 1)

	findings, complete, findingsErr := tr[0].Findings(ctx)
	require.NoError(t, findingsErr)
	assert.True(t, complete)
	require.Len(t, findings, len(expectedFindings))
	assert.Equal(t, expectedFindings[0].Attributes.Key, findings[0].Attributes.Key)
	assert.Equal(t, expectedFindings[0].Attributes.Title, findings[0].Attributes.Title)

	_, metaErr := output[0].GetMetaData(ReportURL)
	assert.Error(t, metaErr, "report-url should not be set when report is false")
}

func TestPrepareOutput_NoReport_ReturnsOutputWithoutReportURL(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	cmd := &Command{
		Logger:       &logger,
		ReportConfig: ReportConfig{Report: false},
	}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	setupMockTestResultForPrepareOutput(mockTestResult)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{}).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(nil, true, nil).AnyTimes()

	output, err := cmd.prepareOutput(ctx, mockTestResult)

	require.NoError(t, err)
	require.NotEmpty(t, output)
	_, metaErr := output[0].GetMetaData(ReportURL)
	assert.Error(t, metaErr, "report-url should not be set when report is false")
}

func TestPrepareOutput_ReportWithProjectPageURL_FindingsWithProjectID_SetsLink(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	pageURL := "https://app.snyk.io/org/my-org/project"
	cmd := &Command{
		Logger: &logger,
		ReportConfig: ReportConfig{
			Report:         true,
			ProjectPageURL: &pageURL,
		},
	}

	projectID := uuid.New()
	findingsJSON := fmt.Sprintf(`[{"relationships":{"project":{"data":{"id":%q,"type":"project"}}}}]`, projectID)
	var findings []testapi.FindingData
	require.NoError(t, json.Unmarshal([]byte(findingsJSON), &findings))

	components := &[]testapi.TestComponent{{ProjectId: &projectID}}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	setupMockTestResultForPrepareOutput(mockTestResult)

	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(components).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(findings, true, nil).AnyTimes()
	mockTestResult.EXPECT().SetMetadata(ReportURL, "https://app.snyk.io/org/my-org/project/"+projectID.String())

	output, err := cmd.prepareOutput(ctx, mockTestResult)

	require.NoError(t, err)
	require.NotEmpty(t, output)
}

func TestPrepareOutput_ReportWithProjectPageURL_NoProjectID_NoLink(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	pageURL := "https://app.snyk.io/org/my-org/project"
	cmd := &Command{
		Logger: &logger,
		ReportConfig: ReportConfig{
			Report:         true,
			ProjectPageURL: &pageURL,
		},
	}

	findingsWithoutProject := []testapi.FindingData{
		{Relationships: nil},
	}
	components := &[]testapi.TestComponent{{}}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)

	setupMockTestResultForPrepareOutput(mockTestResult)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(components).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(findingsWithoutProject, true, nil).AnyTimes()

	output, err := cmd.prepareOutput(ctx, mockTestResult)

	require.NoError(t, err)
	require.NotEmpty(t, output)
	_, metaErr := output[0].GetMetaData(ReportURL)
	assert.Error(t, metaErr, "report-url should not be set when project ID is missing")
}

func TestPrepareOutput_ReportWithNilProjectPageURL_NoLink(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	cmd := &Command{
		Logger: &logger,
		ReportConfig: ReportConfig{
			Report:         true,
			ProjectPageURL: nil,
		},
	}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	setupMockTestResultForPrepareOutput(mockTestResult)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{}).AnyTimes()
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(nil, true, nil).AnyTimes()

	output, err := cmd.prepareOutput(ctx, mockTestResult)

	require.NoError(t, err)
	require.NotEmpty(t, output)
	_, metaErr := output[0].GetMetaData(ReportURL)
	assert.Error(t, metaErr, "report-url should not be set when ProjectPageURL is nil")
}

func TestPrepareOutput_NilInvocationContext_ReturnsError(t *testing.T) {
	logger := zerolog.Nop()
	cmd := &Command{
		Logger:       &logger,
		ReportConfig: ReportConfig{Report: false},
	}

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)

	_, err := cmd.prepareOutput(t.Context(), mockTestResult)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invocation context is nil")
}

func TestRetrieveProjectID_ComponentsWithProjectID_ReturnsID(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	expectedID := uuid.New()

	findingsJSON := fmt.Sprintf(`[{"relationships":{"project":{"data":{"id":%q,"type":"project"}}}}]`, expectedID)
	var findings []testapi.FindingData
	require.NoError(t, json.Unmarshal([]byte(findingsJSON), &findings))

	components := &[]testapi.TestComponent{{ProjectId: &expectedID}}

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(components)

	result := retrieveProjectID(mockTestResult, &logger)

	require.NotNil(t, result)
	assert.Equal(t, expectedID, *result)
}

func TestRetrieveProjectID_EmptyComponents_ReturnsNil(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{})

	result := retrieveProjectID(mockTestResult, &logger)

	assert.Nil(t, result)
}

func TestRetrieveProjectID_IncompleteComponents_ReturnsNil(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	components := &[]testapi.TestComponent{}
	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(components)

	result := retrieveProjectID(mockTestResult, &logger)

	assert.Nil(t, result)
}

func TestRetrieveProjectID_NilUUID_ReturnsNil(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	logger := zerolog.Nop()
	expectedID := uuid.MustParse("00000000-0000-0000-0000-000000000000")
	components := &[]testapi.TestComponent{{ProjectId: &expectedID}}

	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(components)

	result := retrieveProjectID(mockTestResult, &logger)

	assert.Nil(t, result, "uuid.Nil should be treated as missing project ID")
}

func TestCommand_RunWorkflow_FailedFileUpload(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, _, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{}, errors.New("upload failed"))

	_, err := cmd.RunWorkflow(ctx, ".")
	catalogErr := requireCatalogError(t, err)
	assert.Contains(t, catalogErr.Cause.Error(), "upload failed")
}

func TestCommand_RunWorkflow_FailedTestTrigger(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)
	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(nil, errors.New("start test failed"))

	mockUI.EXPECT().SetTitle(TitleScanning)

	_, err := cmd.RunWorkflow(ctx, ".")
	catalogErr := requireCatalogError(t, err)
	assert.Contains(t, catalogErr.Cause.Error(), "start test failed")
}

func TestCommand_RunWorkflow_FailedTestTrigger_ErrOnWait(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	handle := gafclientmocks.NewMockTestHandle(ctrl)

	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)
	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(handle, nil)
	handle.EXPECT().Wait(gomock.Any()).Return(errors.New("wait failed"))

	mockUI.EXPECT().SetTitle(TitleScanning)

	_, err := cmd.RunWorkflow(ctx, ".")
	catalogErr := requireCatalogError(t, err)
	assert.Contains(t, catalogErr.Cause.Error(), "wait failed")
}

func TestCommand_RunWorkflow_FailedTestTrigger_IncompleteFindings(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	handle := gafclientmocks.NewMockTestHandle(ctrl)
	testResult := gafclientmocks.NewMockTestResult(ctrl)

	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)
	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(handle, nil)
	handle.EXPECT().Wait(gomock.Any()).Return(nil)
	handle.EXPECT().Result().Return(testResult)
	testResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished)
	testResult.EXPECT().Findings(gomock.Any()).Return([]testapi.FindingData{}, false, nil)

	mockUI.EXPECT().SetTitle(TitleScanning)

	_, err := cmd.RunWorkflow(ctx, ".")
	catalogErr := requireCatalogError(t, err)
	assert.Contains(t, catalogErr.Cause.Error(), "test execution error: test completed but findings could not be retrieved")
}

func TestCommand_RunWorkflow_FailedTestTrigger_TestExecutionFailed(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockClients, mockUI, cmd := setupTestCommand(t, ctrl)
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	handle := gafclientmocks.NewMockTestHandle(ctrl)
	testResult := gafclientmocks.NewMockTestResult(ctrl)

	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)
	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).Return(handle, nil)
	handle.EXPECT().Wait(gomock.Any()).Return(nil)
	handle.EXPECT().Result().Return(testResult)
	testResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesErrored)
	testResult.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{
		{
			Detail: "scanner error",
		},
	})

	mockUI.EXPECT().SetTitle(TitleScanning)

	_, err := cmd.RunWorkflow(ctx, ".")
	catalogErr := requireCatalogError(t, err)
	assert.Contains(t, catalogErr.Cause.Error(), "scanner error")
}

func setupTestCommand(t *testing.T, ctrl *gomock.Controller) (*WorkflowClients, *mock_secretstest.MockUserInterface, *Command) {
	t.Helper()

	mockUploadClient := mockupload.NewMockClient(ctrl)
	mockTestShimClient := mock_testshim.NewMockClient(ctrl)
	mockUI := mock_secretstest.NewMockUserInterface(ctrl)

	mockClients := &WorkflowClients{
		FileUpload:  mockUploadClient,
		TestAPIShim: mockTestShimClient,
	}

	logger := zerolog.Nop()
	cmd := &Command{
		Logger:        &logger,
		OrgID:         uuid.New().String(),
		Clients:       mockClients,
		ErrorFactory:  NewErrorFactory(&logger),
		UserInterface: mockUI,
	}

	return mockClients, mockUI, cmd
}

type successfulRunResult struct {
	capturedParams testapi.StartTestParams
}

// setupSuccessfulRunWithParamCapture wires all mocks for a successful
// RunWorkflow, capturing the StartTestParams for post-run assertions.
func setupSuccessfulRunWithParamCapture(
	t *testing.T,
	ctrl *gomock.Controller,
	mockClients *WorkflowClients,
	mockUI *mock_secretstest.MockUserInterface,
) (*successfulRunResult, context.Context) {
	t.Helper()

	result := &successfulRunResult{}

	mockIctx := mocks.NewMockInvocationContext(ctrl)
	expectFileFilter(mockIctx)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), gomock.Any()).
		Return(fileupload.UploadResult{RevisionID: uuid.New()}, nil)

	mockTestShimClient := mockClients.TestAPIShim.(*mock_testshim.MockClient)
	handle := gafclientmocks.NewMockTestHandle(ctrl)
	mockTestResult := gafclientmocks.NewMockTestResult(ctrl)

	mockTestShimClient.EXPECT().StartTest(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, params testapi.StartTestParams) (testapi.TestHandle, error) {
			result.capturedParams = params
			return handle, nil
		},
	)
	handle.EXPECT().Wait(gomock.Any())
	handle.EXPECT().Result().Return(mockTestResult)
	mockTestResult.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()

	findingContent, err := os.ReadFile("./testdata/finding.json")
	require.NoError(t, err)
	var expectedFindings []testapi.FindingData
	require.NoError(t, json.Unmarshal(findingContent, &expectedFindings))
	mockTestResult.EXPECT().Findings(gomock.Any()).Return(expectedFindings, true, nil).AnyTimes()

	testID := uuid.New()
	mockTestResult.EXPECT().GetTestID().Return(&testID)
	mockTestResult.EXPECT().GetTestConfiguration().Return(&testapi.TestConfiguration{})
	mockTestResult.EXPECT().GetCreatedAt().Return(&time.Time{})
	mockTestResult.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{})
	mockTestResult.EXPECT().GetWarnings().Return(&[]testapi.IoSnykApiCommonError{})
	mockTestResult.EXPECT().GetPassFail().Return(nil)
	mockTestResult.EXPECT().GetOutcomeReason().Return(nil)
	mockTestResult.EXPECT().GetEffectiveSummary().Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultTestSubject).Return(&testapi.TestSubject{})
	mockTestResult.EXPECT().Get(testapi.TestResultSubjectLocators).Return(&[]testapi.TestSubjectLocator{})
	mockTestResult.EXPECT().Get(testapi.TestResultBreachedPolicies).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultRawSummary).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultTestFacts).Return(nil)
	mockTestResult.EXPECT().Get(testapi.TestResultMetadata).Return(map[string]interface{}{})
	mockTestResult.EXPECT().Get(testapi.TestResultComponents).Return(&[]testapi.TestComponent{})

	mockUI.EXPECT().SetTitle(gomock.Any()).AnyTimes()
	mockIctx.EXPECT().GetWorkflowIdentifier().Return(&url.URL{})

	return result, ctx
}

// requireCatalogError ensures the error is a Snyk Catalog Error.
// It fails the test immediately if the error is nil or the wrong type.
func requireCatalogError(t *testing.T, err error) snyk_errors.Error {
	t.Helper()
	if err == nil {
		t.Fatal("Expected an error, but got nil")
	}

	var catalogErr snyk_errors.Error
	if !errors.As(err, &catalogErr) {
		t.Fatalf("Expected a snyk_errors.Error, but got: %T (%v)", err, err)
	}
	return catalogErr
}

// setupMockTestResultForPrepareOutput sets the minimum mock expectations needed
// by ufm.CreateWorkflowDataFromTestResults used in command.prepareOutput.
func setupMockTestResultForPrepareOutput(m *gafclientmocks.MockTestResult) {
	testID := uuid.New()
	m.EXPECT().GetTestID().Return(&testID).AnyTimes()
	m.EXPECT().GetTestConfiguration().Return(&testapi.TestConfiguration{}).AnyTimes()
	m.EXPECT().GetCreatedAt().Return(&time.Time{}).AnyTimes()
	m.EXPECT().GetErrors().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	m.EXPECT().GetWarnings().Return(&[]testapi.IoSnykApiCommonError{}).AnyTimes()
	m.EXPECT().GetPassFail().Return(nil).AnyTimes()
	m.EXPECT().GetOutcomeReason().Return(nil).AnyTimes()
	m.EXPECT().GetEffectiveSummary().Return(nil).AnyTimes()
	m.EXPECT().Get(testapi.TestResultTestSubject).Return(&testapi.TestSubject{}).AnyTimes()
	m.EXPECT().Get(testapi.TestResultSubjectLocators).Return(&[]testapi.TestSubjectLocator{}).AnyTimes()
	m.EXPECT().Get(testapi.TestResultBreachedPolicies).Return(nil).AnyTimes()
	m.EXPECT().Get(testapi.TestResultRawSummary).Return(nil).AnyTimes()
	m.EXPECT().Get(testapi.TestResultTestFacts).Return(nil).AnyTimes()
	m.EXPECT().Get(testapi.TestResultMetadata).Return(map[string]interface{}{}).AnyTimes()
	m.EXPECT().GetExecutionState().Return(testapi.TestExecutionStatesFinished).AnyTimes()
}

// expectFileFilter wires GetFileFilter to build a real FileFilter the way the framework does, so
// file filtering is exercised rather than stubbed.
func expectFileFilter(mockIctx *mocks.MockInvocationContext, config ...configuration.Configuration) {
	logger := zerolog.Nop()

	var cfg configuration.Configuration
	if len(config) > 0 {
		cfg = config[0]
	}

	mockIctx.EXPECT().GetFileFilter(gomock.Any(), gomock.Any()).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, &logger, append([]utils.FileFilterOption{utils.WithConfig(cfg)}, options...)...)
		},
	).AnyTimes()
}

func TestCommand_filterAndUploadFiles_PassesGitRootDirAsProjectRoot(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, ".gitignore"), []byte("*.secret\n"), 0o600))
	subDir := filepath.Join(root, "sub")
	require.NoError(t, os.MkdirAll(subDir, 0o750))
	secretFile := filepath.Join(subDir, "key.secret")
	require.NoError(t, os.WriteFile(secretFile, []byte("value\n"), 0o600))

	mockClients, _, cmd := setupTestCommand(t, ctrl)
	cmd.GitRootDir = root

	logger := zerolog.Nop()
	mockIctx := mocks.NewMockInvocationContext(ctrl)
	mockIctx.EXPECT().GetFileFilter(root, gomock.Any()).Times(1).DoAndReturn(
		func(path string, options ...utils.FileFilterOption) *utils.FileFilter {
			return utils.NewFileFilter(path, &logger, options...)
		},
	)
	ctx := cmdctx.WithIctx(t.Context(), mockIctx)

	var uploaded []string
	mockUploadClient := mockClients.FileUpload.(*mockupload.MockClient)
	mockUploadClient.EXPECT().CreateRevisionFromChan(gomock.Any(), gomock.Any(), subDir).DoAndReturn(
		func(_ context.Context, paths <-chan string, _ string) (fileupload.UploadResult, error) {
			for p := range paths {
				uploaded = append(uploaded, p)
			}
			return fileupload.UploadResult{RevisionID: uuid.New()}, nil
		},
	)

	_, err := cmd.filterAndUploadFiles(ctx, secretFile)
	require.NoError(t, err)
	assert.Empty(t, uploaded)
}
