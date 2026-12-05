package auditview

// The field renderings the rows are built from.

import "testing"

func TestHumanBytesScalesToTheLargestWholeUnit(t *testing.T) {
	for _, tc := range []struct {
		size int64
		want string
	}{
		{512, "512 B"},
		{1447, "1.4 KiB"},
		{4 << 20, "4.0 MiB"},
	} {
		if got := humanBytes(tc.size); got != tc.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tc.size, got, tc.want)
		}
	}
}

// The time comes from the record, in whichever field it carries: started_at is
// an exec's child, at is everything else, and the log_id is only for a record an
// older broker wrote.
func TestTheTimeComesFromTheRecord(t *testing.T) {
	if got := startedAt(map[string]any{"started_at": 1786000000.0, "at": 1786009999.0}); got.Unix() != 1786000000 {
		t.Errorf("started_at = %v, want the child's own start to win", got.Unix())
	}
	if got := startedAt(map[string]any{"at": 1786009999.0}); got.Unix() != 1786009999 {
		t.Errorf("at = %v, want the record's own stamp", got.Unix())
	}
	if got := startedAt(map[string]any{"log_id": "w5vq7dbf000001"}); !got.IsZero() {
		t.Errorf("an id that carries no time produced %v", got)
	}
}
