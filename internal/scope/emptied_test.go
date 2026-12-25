package scope

import (
	"strings"
	"testing"
)

// A restriction written with nothing in it is refused, in any case of its key and beside one that has a
// value: left out, it lets more through.
func TestAnEmptiedRestrictionIsRefused(t *testing.T) {
	const pin = `{"sha256": "a111111111111111111111111111111111111111111111111111111111111111"}`

	for content, says := range map[string]string{
		`{}`: "",
		`{"certificates": [` + pin + `], "peer_uids": [0]}`:                "",
		`{"tokens": [], "images": null, "networks": {}}`:                   "",
		`{"certificates": []}`:                                             "certificates",
		`{"certificates": null}`:                                           "certificates",
		`{"Certificates": [ ]}`:                                            "certificates",
		`{"certificates": [` + pin + `], "CERTIFICATES": []}`:              "certificates",
		`{"certificates": [` + pin + `], "certificates": null}`:            "certificates",
		`{"peer_uids": []}`:                                                "peer_uids",
		`{"peer_uids": null}`:                                              "peer_uids",
		`{"Peer_UIDs": [], "certificates": [` + pin + `]}`:                 "peer_uids",
		`{"egress": "none", "expires": "2030-01-01T00:00:00Z"}`:            "",
		`{"egress": ""}`:                                                   "egress",
		`{"EGRESS": null}`:                                                 "egress",
		`{"expires": ""}`:                                                  "expires",
		`{"expires": null}`:                                                "expires",
		`{"tokens": [{"sha256": "x"}, null]}`:                              "",
		`{"tokens": [{"sha256": "x", "expires": "2030-01-01T00:00:00Z"}]}`: "",
		`{"tokens": [{"sha256": "x"}, {"sha256": "y", "expires": ""}]}`:    "tokens: expires",
		`{"Tokens": [{"sha256": "y", "Expires": null}]}`:                   "tokens: expires",
		`{"subnets": [], "on_expiry": "", "token_sha256": ""}`:             "",
	} {
		err := checkEmptied([]byte(content))
		if says == "" && err != nil || says != "" && (err == nil || !strings.HasPrefix(err.Error(), says+": written with nothing in it")) {
			t.Errorf("%s: %v", content, err)
		}
	}
}
