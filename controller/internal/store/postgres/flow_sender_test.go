package postgres

import (
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func senderPostgres(t *testing.T) (*PGStore, int) {
	t.Helper()
	db := newPostgresContractBackend(t).Store().(*PGStore)
	id, err := db.FlowListeners().Create(t.Context(), &store.FlowListener{
		NodeID: "n1", ListenAddress: ":6343", ProtocolMode: "sflow", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return db, id
}

func insertLegacySender(t *testing.T, db *PGStore, listener int) int {
	t.Helper()
	var id int
	err := db.Pool().QueryRow(t.Context(),
		`INSERT INTO flow_sources (listener_id, name, device_ip) VALUES ($1, 'legacy', '192.0.2.1') RETURNING id`,
		listener).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func checkStoredSender(t *testing.T, db *PGStore, listener, id int, sender string, verify bool) {
	t.Helper()
	ctx := t.Context()
	var isNull, strict bool
	if err := db.Pool().QueryRow(ctx, `SELECT sender_ip IS NULL, verify_sender FROM flow_sources WHERE id=$1`, id).Scan(&isNull, &strict); err != nil {
		t.Fatal(err)
	}
	if isNull != (sender == "") || strict != verify {
		t.Fatalf("id=%d sender_ip IS NULL=%t verify_sender=%t, want %t/%t", id, isNull, strict, sender == "", verify)
	}
	got, err := db.FlowSources().Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != id || got.ListenerID != listener || got.SenderIP != sender || got.VerifySender != verify {
		t.Fatalf("Get(%d)=%+v, want sender=%q verify=%t", id, got, sender, verify)
	}
	rows, err := db.FlowSources().List(ctx, listener)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.ID == id {
			if row.SenderIP != sender || row.VerifySender != verify {
				t.Fatalf("List(%d) row=%+v, want sender=%q verify=%t", listener, row, sender, verify)
			}
			return
		}
	}
	t.Fatalf("List(%d) missing source %d", listener, id)
}

func TestFlowSenderMigration(t *testing.T) {
	db, listener := senderPostgres(t)
	ctx := t.Context()
	if _, err := db.Pool().Exec(ctx, `ALTER TABLE flow_sources DROP COLUMN sender_ip, DROP COLUMN verify_sender`); err != nil {
		t.Fatal(err)
	}
	legacy := insertLegacySender(t, db, listener)
	ret := RetentionConfig{TSStatsDays: 7, TSStatsCompressDays: 1, TSStatsCaggDays: 90, FlowLogsDays: 7, FlowLogsCompressDays: 1}
	if err := db.AutoMigrate(ctx, ret); err != nil {
		t.Fatal(err)
	}
	checkStoredSender(t, db, listener, legacy, "", false)
	strict, err := db.FlowSources().Create(ctx, &store.FlowSource{
		ListenerID: listener, Name: "strict", DeviceIP: "192.0.2.2", SampleMode: "auto",
		SenderIP: "198.51.100.2", VerifySender: true, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkStoredSender(t, db, listener, strict, "198.51.100.2", true)
	if err := db.AutoMigrate(ctx, ret); err != nil {
		t.Fatal(err)
	}
	checkStoredSender(t, db, listener, legacy, "", false)
	checkStoredSender(t, db, listener, strict, "198.51.100.2", true)
}

func TestFlowSenderRoundTrip(t *testing.T) {
	db, listener := senderPostgres(t)
	for _, tc := range []struct {
		name, device, initial, updated string
		verify                         bool
	}{
		{"EmptyToIPv4", "192.0.2.1", "", "198.51.100.2", true},
		{"IPv6ToEmpty", "192.0.2.2", "2001:db8::20", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := store.FlowSource{
				ListenerID: listener, Name: "agent", DeviceIP: tc.device, SampleMode: "auto",
				SenderIP: tc.initial, VerifySender: tc.verify, Enabled: true,
			}
			id, err := db.FlowSources().Create(t.Context(), &s)
			if err != nil {
				t.Fatal(err)
			}
			checkStoredSender(t, db, listener, id, tc.initial, tc.verify)
			s.ID, s.SenderIP, s.VerifySender = id, tc.updated, !tc.verify
			if err := db.FlowSources().Update(t.Context(), &s); err != nil {
				t.Fatal(err)
			}
			checkStoredSender(t, db, listener, id, tc.updated, !tc.verify)
		})
	}
}

func TestFlowSenderLegacyPostgresAPI(t *testing.T) {
	db, listener := senderPostgres(t)
	id := insertLegacySender(t, db, listener)
	checkStoredSender(t, db, listener, id, "", false)
	checkLegacySenderAPI(t, db, id)
	checkStoredSender(t, db, listener, id, "2001:db8::20", true)
}
