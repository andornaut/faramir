// Package denytest holds command lines both tiers are held to, so the guard
// and the broker are tested against one table rather than two that drift.
package denytest

// Row is a shell line and whether it is refused.
type Row struct {
	Line    string
	Refused bool
}

// SwitchUser is faramir run as another account through su or runuser, in
// each place a script can put a command. The guard reads the line; the broker
// reads it as the script of `sh -c`.
var SwitchUser = []Row{
	{"su me -c 'faramir status'", true},
	{"su me -c 'cd proj; faramir refs'", true},
	{"su me -c 'cd proj && faramir run -- make deploy'", true},
	{"su me -c 'cd proj || faramir refs'", true},
	{"su me -c 'ls | faramir redact'", true},
	{"su me -c 'ls & faramir refs'", true},
	{"su me -c 'echo $(faramir refs)'", true},
	{"su me -c 'echo `faramir refs`'", true},
	{"su me -c '(cd proj; faramir refs)'", true},
	{"su me -c 'if true; then faramir refs; fi'", true},
	{`su me -c "bash -c 'faramir status'"`, true},
	{`su me -c "bash -c 'cd proj && faramir refs'"`, true},
	{`su me -c 'bash -c "bash -c \"cd proj; faramir refs\""'`, true},
	{"su me -c 'env A=1 /usr/local/bin/faramir refs'", true},
	{"su - me -c 'cd proj && faramir refs'", true},
	{"su -l me --command='cd proj && faramir refs'", true},
	{"su -- me -c 'cd proj && faramir refs'", true},
	{"su -c 'cd proj && faramir refs' me", true},
	{"cd proj && su me -c 'ls; faramir refs'", true},
	{"su - me <<'EOF'\nfaramir refs\nEOF", true},
	{"su - me <<EOF\nfaramir refs\nEOF", true},
	{"su - me <<'EOF'\ncd proj && faramir run -- make deploy\nEOF", true},
	{"su - me <<EOF\nls\ncd proj; faramir status\nEOF", true},
	{"su - me <<< 'faramir refs'", true},
	{"su - me <<< 'cd proj && faramir refs'", true},
	{"runuser -u me -- faramir refs", true},
	{"runuser -u me -- sh -c 'cd proj; faramir refs'", true},
	{"runuser -u me -- bash -c 'cd proj && faramir run -- make deploy'", true},
	{"runuser -l me -c 'cd proj && faramir refs'", true},
	{"runuser -l me -c 'ls | faramir redact'", true},
	{"runuser -l me -c 'echo $(faramir refs)'", true},
	{"runuser - me <<'EOF'\ncd proj && faramir refs\nEOF", true},
	{"runuser - me <<EOF\nfaramir refs\nEOF", true},
	{"runuser - me <<< 'cd proj; faramir refs'", true},

	{"su me -c 'ls'", false},
	{"su me -c 'cd proj && make deploy'", false},
	{"su me -c 'cd proj; echo \"faramir status\"'", false},
	{"su me -c 'grep faramir notes; ls'", false},
	{"su me -c 'journalctl -u faramir-broker | tail'", false},
	{"su - me <<'EOF'\nls\ncd proj && make deploy\nEOF", false},
	{"su - me <<'EOF'\necho 'faramir refs'\nEOF", false},
	{"su - me <<< 'echo faramir refs'", false},
	{"runuser -u me -- ls", false},
	{"runuser -u me -- sh -c 'cd proj; echo faramir refs'", false},
	{"runuser -l me -c 'cd proj && make deploy'", false},
	// Not under su: faramir's own calls for an agent are allowed.
	{"cd proj && faramir run -- make deploy", false},
	{"faramir refs; su me -c 'ls'", false},
}
