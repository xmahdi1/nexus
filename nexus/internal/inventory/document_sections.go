package inventory

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const MaxDocumentSectionBytes = 8 << 10
const MaxDocumentSectionsBytes = 4 * MaxDocumentSectionBytes

type DocumentSections struct {
	AccessNotes        string `json:"accessNotes"`
	MaintenanceWindows string `json:"maintenanceWindows"`
	KnownIssues        string `json:"knownIssues"`
	DisasterRecovery   string `json:"disasterRecovery"`
}

func (s DocumentSections) valid() bool {
	for _, value := range []string{s.AccessNotes, s.MaintenanceWindows, s.KnownIssues, s.DisasterRecovery} {
		if len(value) > MaxDocumentSectionBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool {
			return r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029')
		}) {
			return false
		}
	}
	return true
}

type DocumentEdit struct {
	Notes    string
	Revision int
	Metadata *DocumentMetadata
	Sections *DocumentSections
}

func (edit DocumentEdit) apply(current DocumentNotes) (DocumentNotes, error) {
	if edit.Revision != current.Revision {
		return current, ErrDocumentConflict
	}
	next := current
	next.Notes = edit.Notes
	if edit.Metadata != nil {
		next.Metadata = *edit.Metadata
	}
	if edit.Sections != nil {
		next.Sections = *edit.Sections
	}
	if !next.Metadata.valid() || !next.Sections.valid() {
		return current, ErrDocumentInput
	}
	if next != current {
		next.Revision++
		next.UpdatedAt = time.Now().UTC()
	}
	return next, nil
}

func writeDocumentSections(doc *strings.Builder, sections DocumentSections) {
	for _, section := range []struct{ heading, text string }{
		{"Access notes", sections.AccessNotes},
		{"Maintenance windows", sections.MaintenanceWindows},
		{"Known issues", sections.KnownIssues},
		{"Disaster recovery", sections.DisasterRecovery},
	} {
		if strings.TrimSpace(section.text) == "" {
			continue
		}
		doc.WriteString("\n## " + section.heading + "\n\n")
		// Indented text keeps author-entered lines literal, including markup and links.
		for line := range strings.SplitSeq(strings.TrimSuffix(section.text, "\n"), "\n") {
			doc.WriteString("    " + line + "\n")
		}
	}
}
