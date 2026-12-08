package crowdsecprofile

import "strings"

// TestedImage is the CrowdSec image (tag and digest) the integration test runs
// the shipped profile against. Renovate keeps it current (see renovate.json), so
// a CrowdSec upgrade that breaks the profile fails CI instead of production. The
// documentation derives its "tested version" from it.
//
// renovate: datasource=docker depName=crowdsecurity/crowdsec
const TestedImage = "crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42"

// TestedVersion returns the tag of TestedImage, for example "v1.8.1".
func TestedVersion() string {
	ref, _, _ := strings.Cut(TestedImage, "@")
	_, tag, _ := strings.Cut(ref, ":")
	return tag
}
