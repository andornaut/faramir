// Package faramir holds the files `faramir init` writes to a host: the systemd
// units, the base config, the agent hook and its deny list, the docs and the
// licence. Embedded, so installing needs nothing but the binary.
package faramir

import "embed"

// Assets contains the embedded install files. Unit and config templates share
// rendering inputs so service accounts and groups agree.
//
//go:embed etc systemd agent docs README.md LICENSE
var Assets embed.FS
