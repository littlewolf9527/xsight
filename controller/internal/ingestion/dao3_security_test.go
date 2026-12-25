package ingestion

import (
	"context"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type dao3PushStore struct {
	store.Store
	rows []store.WatchPrefix
}
type dao3PushPrefixes struct {
	store.PrefixRepo
	s *dao3PushStore
}
type dao3PushThresholds struct{ store.ThresholdRepo }

func (s *dao3PushStore) Prefixes() store.PrefixRepo      { return dao3PushPrefixes{s: s} }
func (s *dao3PushStore) Thresholds() store.ThresholdRepo { return dao3PushThresholds{} }
func (r dao3PushPrefixes) List(context.Context) ([]store.WatchPrefix, error) {
	return append([]store.WatchPrefix(nil), r.s.rows...), nil
}
func (dao3PushThresholds) List(context.Context) ([]store.Threshold, error) { return nil, nil }
