package inventory

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxDocumentMetadataBytes = 6 << 10

// These labels describe a report. They never assign permissions, adopt a
// discovered resource or change its environment or infrastructure ownership.
type DocumentMetadata struct {
	Summary     string `json:"summary"`
	Purpose     string `json:"purpose"`
	Owner       string `json:"owner"`
	Environment string `json:"environment"`
	Tags        string `json:"tags"`
}

func (m DocumentMetadata) valid() bool {
	for _, field := range []struct {
		value         string
		limit         int
		allowNewlines bool
	}{
		{m.Summary, 512, false}, {m.Purpose, 4096, true}, {m.Owner, 128, false},
		{m.Environment, 128, false}, {m.Tags, 512, false},
	} {
		if len(field.value) > field.limit || !utf8.ValidString(field.value) {
			return false
		}
		for _, char := range field.value {
			if field.allowNewlines && char == '\n' {
				continue
			}
			if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) || char == '\u2028' || char == '\u2029' {
				return false
			}
		}
	}
	return true
}

func editedMetadata(current DocumentMetadata, input []*DocumentMetadata) (DocumentMetadata, bool) {
	if len(input) > 1 {
		return current, false
	}
	if len(input) == 1 && input[0] != nil {
		current = *input[0]
	}
	return current, current.valid()
}

func writeDocumentMetadata(doc *strings.Builder, metadata DocumentMetadata) {
	if metadata == (DocumentMetadata{}) {
		return
	}
	doc.WriteString("## Manual details\n\n")
	for _, field := range []struct{ label, value string }{
		{"Summary", metadata.Summary}, {"Purpose", metadata.Purpose}, {"Owner", metadata.Owner},
		{"Environment", metadata.Environment}, {"Tags", metadata.Tags},
	} {
		if field.value != "" {
			fmt.Fprintf(doc, "- %s: %s\n", field.label, markdownText(field.value))
		}
	}
	doc.WriteByte('\n')
}
