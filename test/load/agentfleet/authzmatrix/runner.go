package authzmatrix

import (
	"context"
	"errors"
	"slices"

	"github.com/7K-Inari/inari-server/internal/authz"
)

// ReadOnlyStore is the exact fine-PEP read surface used by the matrix.
type ReadOnlyStore interface {
	Check(ctx context.Context, user, relation, object string) (bool, error)
	ListObjects(ctx context.Context, user, relation, objectType string) ([]string, error)
}

// Execute attempts every generated row exactly once and reconciles all counts.
// Row errors are protected raw evidence; the public result contains counts only.
func Execute(ctx context.Context, store ReadOnlyStore, matrix *Matrix) (PermissionMatrixReport, error) {
	if store == nil || matrix == nil {
		return PermissionMatrixReport{}, errors.New("authzmatrix: store and matrix are required")
	}
	report := PermissionMatrixReport{
		Schema: PermissionMatrixSchema, Status: "FAIL",
		GeneratedRows: len(matrix.Rows), Classes: map[string]ClassReport{},
		UnmanagedRelations:       []string{authz.TypePlatform + "." + authz.RelationSuperuser},
		SuperuserDependencyPaths: len(matrix.SuperuserDependencyPaths),
		ActualSuperusers:         matrix.ActualSuperuserCount, ApprovedBreakGlass: matrix.ApprovedBreakGlassCount,
	}
	for _, expected := range matrix.ExpectedCounts {
		report.ExpectedRows += expected
	}
	for _, row := range matrix.Rows {
		class := report.Classes[row.Class]
		class.Expected = matrix.ExpectedCounts[row.Class]
		class.Generated++
		if row.Expected || len(row.ExpectedObjects) > 0 {
			class.Allow++
		} else {
			class.Deny++
		}
		report.Classes[row.Class] = class
	}
	for i := range matrix.Rows {
		row := &matrix.Rows[i]
		if row.Executed {
			return report, errors.New("authzmatrix: row was executed more than once")
		}
		row.Executed = true
		report.ExecutedRows++
		class := report.Classes[row.Class]
		class.Executed++
		var err error
		switch row.Operation {
		case "check":
			row.Actual, err = store.Check(ctx, row.User, row.Relation, row.Object)
			row.Matched = err == nil && row.Actual == row.Expected
			if err == nil && !row.Matched {
				if row.Actual {
					report.UnexpectedAllows++
				} else {
					report.UnexpectedDenies++
				}
			}
		case "list_objects":
			row.ActualObjects, err = store.ListObjects(ctx, row.User, row.Relation, row.ObjectType)
			if err == nil {
				row.ActualObjects = slices.Clone(row.ActualObjects)
				slices.Sort(row.ActualObjects)
				row.Matched = slices.Equal(row.ActualObjects, row.ExpectedObjects)
				if !row.Matched {
					report.ListObjectDifferences++
				}
			}
		default:
			err = errors.New("authzmatrix: unsupported row operation")
		}
		if err != nil {
			row.Error = err.Error()
			report.RowErrors++
			class.Unexpected++
			report.Classes[row.Class] = class
			continue
		}
		if !row.Matched {
			class.Unexpected++
		} else {
			report.SucceededRows++
			class.Succeeded++
		}
		report.Classes[row.Class] = class
	}
	if report.ExpectedRows == report.GeneratedRows && report.GeneratedRows == report.ExecutedRows && report.ExecutedRows == report.SucceededRows &&
		report.UnexpectedAllows == 0 && report.UnexpectedDenies == 0 && report.ListObjectDifferences == 0 && report.RowErrors == 0 {
		report.Status = "PASS"
	}
	return report, nil
}
