package authzmatrix

import (
	"time"

	"github.com/openfga/go-sdk/client"

	"github.com/7K-Inari/inari-server/internal/authz"
)

const PermissionMatrixSchema = "inari.authz-permission-matrix/v1"

type Organization struct {
	Object string
	Class  string
}

type Team struct {
	Object string
	Class  string
}

type ParentObject struct {
	Object             string
	Class              string
	StructuralSubjects []string
}

// MatrixInput contains authenticated current/tombstone identities and expected
// model facts. ActualSuperusers are read exhaustively and never copied to the
// expected overlay.
type MatrixInput struct {
	Model                   client.ClientWriteAuthorizationModelRequest
	Desired                 []authz.Tuple
	Organizations           []Organization
	Teams                   []Team
	ParentObjects           []ParentObject
	Personas                []string
	ActualSuperusers        []string
	ApprovedBreakGlass      []string
	RequiredClasses         []string
	PositiveControlLinks    map[string]string
	TrustedPositiveControls map[string]int
}

// Row is one protected raw Check or ListObjects result.
type Row struct {
	Key             string
	Operation       string
	Class           string
	User            string
	Relation        string
	Object          string
	ObjectType      string
	Expected        bool
	ExpectedObjects []string
	Actual          bool
	ActualObjects   []string
	Executed        bool
	Matched         bool
	Error           string
}

type Matrix struct {
	Rows                     []Row
	ExpectedCounts           map[string]int
	SuperuserDependencyPaths []string
	ActualSuperuserCount     int
	ApprovedBreakGlassCount  int
}

type ClassReport struct {
	Expected   int `json:"expected"`
	Generated  int `json:"generated"`
	Executed   int `json:"executed"`
	Succeeded  int `json:"succeeded"`
	Allow      int `json:"allow"`
	Deny       int `json:"deny"`
	Unexpected int `json:"unexpected"`
}

type EvidenceReference struct {
	URI    string `json:"uri"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// PermissionMatrixReport is the ONLY public output; it contains counts/digests,
// never raw user, organization, team, object or tuple identifiers.
type PermissionMatrixReport struct {
	Schema                     string                       `json:"schema"`
	RunID                      string                       `json:"runId"`
	Status                     string                       `json:"status"`
	StartedAt                  time.Time                    `json:"startedAt"`
	CompletedAt                time.Time                    `json:"completedAt"`
	SourceFingerprint          string                       `json:"sourceFingerprint"`
	FixtureSHA256              string                       `json:"fixtureSha256"`
	RecoveredBindingSHA256     string                       `json:"recoveredBindingSha256"`
	RecoveredRunManifestSHA256 string                       `json:"recoveredRunManifestSha256"`
	ModelVersion               string                       `json:"modelVersion"`
	DatabaseSchemaVersion      string                       `json:"databaseSchemaVersion"`
	ExternalArtifacts          map[string]EvidenceReference `json:"externalArtifacts,omitempty"`
	ExpectedRows               int                          `json:"expectedRows"`
	GeneratedRows              int                          `json:"generatedRows"`
	ExecutedRows               int                          `json:"executedRows"`
	SucceededRows              int                          `json:"succeededRows"`
	UnexpectedAllows           int                          `json:"unexpectedAllows"`
	UnexpectedDenies           int                          `json:"unexpectedDenies"`
	ListObjectDifferences      int                          `json:"listObjectDifferences"`
	RowErrors                  int                          `json:"rowErrors"`
	Classes                    map[string]ClassReport       `json:"classes"`
	UnmanagedRelations         []string                     `json:"unmanagedRelations"`
	SuperuserDependencyPaths   int                          `json:"superuserDependencyPaths"`
	ActualSuperusers           int                          `json:"actualSuperusers"`
	ApprovedBreakGlass         int                          `json:"approvedBreakGlass"`
}
