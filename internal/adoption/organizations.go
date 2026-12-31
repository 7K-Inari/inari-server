package adoption

import (
	"context"
	"fmt"
)

type OrganizationInfo struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	DisplayName string `json:"displayName"`
}

type OrganizationAdoptionView struct {
	Organization OrganizationInfo `json:"organization"`
	Adoption     AdoptionView     `json:"adoption"`
}

func (s *Store) ListOrganizations(ctx context.Context, after string, limit int) ([]OrganizationInfo, string, error) {
	if limit < 1 || limit > 100 {
		return nil, "", fmt.Errorf("adoption: organization limit must be between 1 and 100")
	}
	started := after != ""
	rows, err := s.database.Pool.Query(ctx, `SELECT id,slug,display_name FROM organizations
		WHERE status='active' AND ((NOT $1) OR id>$2) ORDER BY id LIMIT $3`, started, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	items := []OrganizationInfo{}
	for rows.Next() {
		var item OrganizationInfo
		if err := rows.Scan(&item.ID, &item.Slug, &item.DisplayName); err != nil {
			return nil, "", err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(items) > limit {
		items = items[:limit]
		next = items[len(items)-1].ID
	}
	return items, next, nil
}

func (s *Service) ListOrganizationSnapshots(ctx context.Context, window Window, after string, limit int) ([]OrganizationAdoptionView, string, error) {
	organizations, next, err := s.store.ListOrganizations(ctx, after, limit)
	if err != nil {
		return nil, "", err
	}
	items := make([]OrganizationAdoptionView, 0, len(organizations))
	for _, organization := range organizations {
		view, err := s.Snapshot(ctx, ScopeOrganization, organization.ID, window)
		if err != nil {
			return nil, "", err
		}
		items = append(items, OrganizationAdoptionView{Organization: organization, Adoption: view})
	}
	return items, next, nil
}
