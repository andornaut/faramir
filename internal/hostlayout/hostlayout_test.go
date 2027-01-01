package hostlayout

import "testing"

// The keeper runs with the homes taken away, so a config directory in one is
// absent rather than unreadable unless it is bound back. One bind covers the
// store and the key too.
func TestTheKeeperUnitBindsOnlyWhatTheConfigDirNeeds(t *testing.T) {
	tests := []struct {
		name      string
		configDir string
		want      []string
	}{
		{
			name:      "outside every home",
			configDir: "/etc/faramir",
			want:      nil,
		},
		{
			name:      "in the agent account's home",
			configDir: "/home/operator/.config/faramir",
			want:      []string{"/home/operator/.config/faramir"},
		},
		{
			name:      "in root's home",
			configDir: "/root/.config/faramir",
			want:      []string{"/root/.config/faramir"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			layout := Layout{ConfigDir: test.configDir}
			got := layout.KeeperBinds()
			if len(got) != len(test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}
			for i := range got {
				if got[i] != test.want[i] {
					t.Fatalf("got %v, want %v", got, test.want)
				}
			}
		})
	}
}
