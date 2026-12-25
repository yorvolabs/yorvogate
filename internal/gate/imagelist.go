package gate

import (
	"context"
	"encoding/json"
	"io"
)

// Docker's image list is the whole host's, and an image's labels are whatever its maker wrote, of any
// size. One image mustn't fail every scope's list, so an image over maxImage is left out of it.
//
// That's safe only because no decision reads the image list: an image a request names is inspected on
// its own (Docker.Image, which refuses one over maxImage), and what's left out here is hidden, never
// allowed. Every other list fails instead (failsList): containers, networks and
// volumes, and what a prune, a removal, a scope's status or its egress is checked by.

// maxImage bounds an image, as Docker lists it and as it inspects it (a few KiB, usually). A container
// takes its image's labels, so it also bounds what an image adds to a container's entry (six times it at most, as Docker
// escapes it).
var maxImage int64 = 1 << 20

// newImageListReader reads an image list, past the images over maxImage: left is how many.
func newImageListReader(ctx context.Context, r io.Reader, large *largeSlot) *listReader {
	return newListReader(ctx, r, "image", maxImage, leftOut, large)
}

// imagesFrom filters an image list's answer as it's read: an image is listed with what's its own
// (imageListReply) and the names the scope may see, and not at all when it has none (another scope's, or a nameless leftover).
func (s *scoped) imagesFrom(ctx context.Context, r io.Reader, w io.Writer) error {
	l := newImageListReader(ctx, r, s.large)
	defer func() { s.imagesLeftOut(l.left) }()

	return l.filter(w, func(raw json.RawMessage) (json.RawMessage, error) {
		var img map[string]json.RawMessage
		if err := json.Unmarshal(raw, &img); err != nil {
			return nil, err
		}

		var tags []string
		_ = json.Unmarshal(img["RepoTags"], &tags)

		if len(s.visible(tags)) == 0 {
			return nil, nil
		}

		if err := imageListReply.filter(s, img); err != nil {
			return nil, err
		}

		encoded, err := encodeJSON(img)
		// What's passed on is held until the client reads it; not what it's made from too
		l.kept = nil

		return encoded, err
	})
}

// countImages is how many of the host's images the scope may see.
func (s *scoped) countImages() (int, error) {
	count := 0

	err := s.docker.reading(s.ctx, s.version, "/images/json", func(r io.Reader) error {
		l := newImageListReader(s.ctx, r, s.large)
		defer func() { s.imagesLeftOut(l.left) }()

		_, err := l.list(func(raw json.RawMessage) error {
			var img struct{ RepoTags []string }
			if err := json.Unmarshal(raw, &img); err != nil {
				return err
			}

			if len(s.visible(img.RepoTags)) > 0 {
				count++
			}

			return nil
		})

		return err
	})

	return count, err
}

// imagesLeftOut warns, once for an answer, of the images too large to list. It says nothing a label
// could have written.
func (s *scoped) imagesLeftOut(n int) {
	if n > 0 && s.log != nil {
		s.log.Warn("images left out", "endpoint", s.req.Endpoint.Name, "images_left_out", n, "entry_limit", maxImage)
	}
}
