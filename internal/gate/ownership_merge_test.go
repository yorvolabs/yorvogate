package gate

import (
	"net/http"
	"strings"
	"testing"
)

// A container may not be created from an image whose own labels mark it as another scope's: Docker
// merges those labels into the container, so it would be that scope's too. The request body can't
// show this; the labels come from the image's config at its pinned ID.
func TestAContainerIsNotCreatedFromAnImageLabelledAnotherScopes(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	before := d.count()

	// A name jane may see, config labels mark it the nested scope's (fixture image 6).
	body := encode(set(compose(), "Image", "quire-sites/jane/tool:1"))

	status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-1", body, asJane)
	if status != http.StatusForbidden {
		t.Fatalf("status %d %s", status, answer)
	}

	if m := message(t, answer); !strings.Contains(m, "its image's labels mark it as another scope's") {
		t.Errorf("message %q", m)
	}

	if d.count() != before {
		t.Errorf("%d requests reached Docker", d.count()-before)
	}
}

// An image labelled only this scope's (fixture image 2, jane's) is fine to create from.
func TestAContainerIsCreatedFromAnImageLabelledItsOwn(t *testing.T) {
	d := startDocker(t)
	server := gate(t, d, "sites")

	body := encode(set(compose(), "Image", "quire-sites/jane/php-prod"))
	if status, answer := send(t, server, "POST", "/v1.56/containers/create?name=jane-php-1", body, asJane); status != http.StatusOK {
		t.Fatalf("an image labelled its own was refused: %d %s", status, answer)
	}
}
