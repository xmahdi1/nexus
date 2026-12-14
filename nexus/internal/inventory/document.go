package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xmahdi1/nexus/internal/auth"
	"github.com/xmahdi1/nexus/internal/authorization"
	"github.com/xmahdi1/nexus/internal/models"
	"gorm.io/gorm"
)

const MaxNoteBytes = 32 << 10
const documentResourceLimit = 500

var ErrDocumentInput = errors.New("invalid inventory notes")
var ErrDocumentConflict = errors.New("inventory notes changed")

type DocumentNotes struct {
	Metadata  DocumentMetadata `gorm:"embedded" json:"metadata"`
	Sections  DocumentSections `gorm:"embedded" json:"sections"`
	ServerID  string           `gorm:"primaryKey" json:"-"`
	Notes     string           `json:"notes"`
	Revision  int              `json:"revision"`
	UpdatedAt time.Time        `json:"-"`
}

func (DocumentNotes) TableName() string { return "inventory_documents" }

type Document struct {
	ServerName        string         `json:"serverName"`
	Notes             DocumentNotes  `json:"manual"`
	Resources         []Item         `json:"resources"`
	Limited           bool           `json:"limited"`
	CollectionStatus  string         `json:"collectionStatus,omitempty"`
	CollectionWarning string         `json:"collectionWarning,omitempty"`
	Sources           []SourceResult `json:"sources"`
	Markdown          string         `json:"markdown"`
}

func documentNotes(tx *gorm.DB, server string) (DocumentNotes, error) {
	notes := DocumentNotes{ServerID: server}
	err := tx.First(&notes, "server_id=?", server).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return notes, nil
	}
	return notes, err
}

func (s *Service) Document(ctx context.Context, actor, server string) (Document, error) {
	result := Document{Resources: []Item{}, Sources: []SourceResult{}}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if server == "" || !authorization.New(tx).All(actor, server, "inventory.read", "inventory.export") {
			return authorization.ErrDenied
		}
		var target models.Server
		if err := tx.Select("name").Take(&target, "id=?", server).Error; err != nil {
			return err
		}
		result.ServerName = target.Name
		notes, err := documentNotes(tx, server)
		if err != nil {
			return err
		}
		result.Notes = notes
		if err := result.loadCollection(tx, server); err != nil {
			return err
		}
		var resources []Resource
		if err := tx.Where("server_id=? AND data_state <> ?", server, "retired").
			Order("CASE WHEN kind='host' THEN 0 ELSE 1 END, kind, display_name, id").
			Limit(documentResourceLimit + 1).Find(&resources).Error; err != nil {
			return err
		}
		if len(resources) > documentResourceLimit {
			result.Limited = true
			resources = resources[:documentResourceLimit]
		}
		cutoff, err := freshnessCutoff(tx, server)
		if err != nil {
			return err
		}
		for _, resource := range resources {
			if resource.DataState == "fresh" && resource.LastVerifiedAt.Before(cutoff) {
				resource.DataState = "stale"
			}
			details, err := detailsFor(tx, resource)
			if err != nil {
				return err
			}
			result.Resources = append(result.Resources, Item{resource, details})
		}
		return nil
	})
	if err == nil {
		result.Markdown = renderDocument(result)
	}
	return result, err
}

func (report *Document) loadCollection(tx *gorm.DB, server string) error {
	var run Run
	err := tx.Select("id", "status", "warning").Where("server_id=?", server).
		Order("started_at DESC, id DESC").Take(&run).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	report.CollectionStatus, report.CollectionWarning = run.Status, run.Warning
	return tx.Where("server_id=? AND run_id=?", server, run.ID).Order("source").Find(&report.Sources).Error
}

func validDocumentNotes(body string, revision int) bool {
	return len(body) <= MaxNoteBytes && utf8.ValidString(body) && !strings.ContainsRune(body, 0) && revision >= 0 && revision < 1<<31-1
}

func (s *Service) SaveDocumentNotes(ctx context.Context, access *auth.Access, server string, edit DocumentEdit) (DocumentNotes, error) {
	var result DocumentNotes
	if !validDocumentNotes(edit.Notes, edit.Revision) {
		return result, ErrDocumentInput
	}
	if server == "" || access == nil || s.Sessions == nil {
		return result, authorization.ErrDenied
	}
	err := s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		sessions := *s.Sessions
		sessions.DB = tx
		if _, err := sessions.AccessForSession(access.Session.ID, access.User.ID); err != nil {
			return authorization.ErrDenied
		}
		policy := authorization.New(tx)
		if !policy.All(access.User.ID, server, "inventory.read", "inventory.export", "inventory.edit") {
			return authorization.ErrDenied
		}
		var err error
		result, err = documentNotes(tx, server)
		if err != nil {
			return err
		}
		result, err = edit.apply(result)
		if err != nil || result.Revision == edit.Revision {
			return err
		}
		if edit.Revision == 0 {
			err = tx.Create(&result).Error
		} else {
			err = tx.Model(&result).Select("notes", "revision", "updated_at", "summary", "purpose", "owner", "environment", "tags",
				"access_notes", "maintenance_windows", "known_issues", "disaster_recovery").Updates(&result).Error
		}
		if err != nil {
			return err
		}
		if err := recordDocumentRevision(tx, hostDocumentHistory, server, result); err != nil {
			return err
		}
		return policy.Record(access.User.ID, "inventory.documentation.notes", server, "saved", "")
	})
	return result, err
}

var markdownEscapes = strings.NewReplacer(
	`\`, `\\`, `[`, `\[`, `]`, `\]`, `<`, `\<`, `>`, `\>`,
	`&`, `\&`, `*`, `\*`, `_`, `\_`, "`", "\\`", `!`, `\!`, `|`, `\|`, `#`, `\#`, `~`, `\~`,
)

func markdownText(value string) string {
	return markdownEscapes.Replace(strings.Join(strings.FieldsFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	}), " "))
}

func renderDocument(report Document) string {
	var doc strings.Builder
	fmt.Fprintf(&doc, "# %s\n\n", markdownText(report.ServerName))
	writeDocumentMetadata(&doc, report.Notes.Metadata)
	doc.WriteString("## Observed inventory\n\n")
	writeDocumentEvidence(&doc, report)
	if report.Limited {
		fmt.Fprintf(&doc, "This report includes the first %d active inventory records. See Inventory for more.\n\n", documentResourceLimit)
	}
	if len(report.Resources) == 0 {
		doc.WriteString("No observations recorded.\n")
	}
	sections := map[string]string{
		"host": "Host", "interface": "Interfaces", "address": "IP addresses",
		"route": "Routes", "service": "Services", "container": "Containers", "port": "Ports",
		"gateway_address": "Configured gateway addresses", "proxy_upstream": "Configured proxy upstreams",
		"block_device": "Block devices", "mount": "Mounts", "resolver": "Configured DNS resolvers",
		"docker_network": "Docker networks", "docker_volume": "Docker volumes", "docker_image": "Docker images",
		"compose_project": "Observed Compose projects",
		"proxy_route":     "Configured proxy routes", "tls_certificate": "On-disk public certificates",
		"proxmox_node": "Proxmox nodes", "proxmox_qemu": "Proxmox VMs",
		"proxmox_lxc": "Proxmox containers", "proxmox_storage": "Proxmox storage",
		"proxmox_nic": "Proxmox guest NICs", "proxmox_disk": "Proxmox guest drives",
		"proxmox_bridge":     "Proxmox bridge references",
		"proxmox_snapshot":   "Proxmox guest snapshots",
		"opnsense_appliance": "OPNsense appliances", "opnsense_interface": "OPNsense interfaces",
		"opnsense_address": "OPNsense addresses", "opnsense_route": "OPNsense active routes",
		"opnsense_dns_record":    "Configured Unbound address overrides",
		"opnsense_dhcp_lease":    "OPNsense DHCP leases",
		"opnsense_firewall_rule": "Configured OPNsense firewall rules",
		"pfsense_dns_resolver":   "pfSense configured resolvers", "pfsense_dhcp_lease": "pfSense Kea DHCP leases",
		"pfsense_dns_record":  "pfSense generated Unbound records",
		"pfsense_active_rule": "pfSense top-level active firewall rules",
		"pihole_appliance":    "Pi-hole appliances", "pihole_dns_record": "Configured Pi-hole local records",
		"adguard_appliance": "AdGuard Home appliances", "adguard_dns_rewrite": "Configured AdGuard Home DNS rewrites",
		"powerdns_appliance": "PowerDNS appliances", "powerdns_zone": "PowerDNS authoritative zones",
		"powerdns_dns_record": "Configured PowerDNS records",
		"tailnet":             "Tailnet controllers", "tailnet_device": "Tailnet devices",
		"tailnet_client": "Registered tailnet clients", "tailnet_peer": "Client-reported peers",
		"network_neighbor": "Cached network neighbors",
	}
	lastKind := ""
	for _, item := range report.Resources {
		if lastKind != item.Kind {
			fmt.Fprintf(&doc, "\n### %s\n\n", sections[item.Kind])
			lastKind = item.Kind
		}
		writeDocumentItem(&doc, item)
	}
	writeDocumentSections(&doc, report.Notes.Sections)
	writeDocumentNotes(&doc, report.Notes.Notes)
	return doc.String()
}

func writeDocumentEvidence(doc *strings.Builder, report Document) {
	if report.CollectionStatus != "" {
		fmt.Fprintf(doc, "Latest collection: %s. %s\n\n", markdownText(report.CollectionStatus), markdownText(report.CollectionWarning))
	}
	for _, source := range report.Sources {
		fmt.Fprintf(doc, "- Collector %s: %s at %s (run %s).\n", markdownText(source.Source), markdownText(source.Status), source.CollectedAt.UTC().Format(time.RFC3339), markdownText(source.RunID))
	}
	if len(report.Sources) > 0 {
		doc.WriteByte('\n')
	}
}

func writeDocumentItem(doc *strings.Builder, item Item) {
	fmt.Fprintf(doc, "- **%s**", markdownText(item.DisplayName))
	if facts := documentFacts(item.Details); facts != "" {
		fmt.Fprintf(doc, " · %s", markdownText(facts))
	}
	fmt.Fprintf(doc, " · %s, %s · verified %s\n", markdownText(item.Source), markdownText(item.DataState), item.LastVerifiedAt.UTC().Format(time.RFC3339))
	if item.LastRunID != "" {
		fmt.Fprintf(doc, "  Last confirming run: %s.\n", markdownText(item.LastRunID))
	}
}

func writeDocumentNotes(doc *strings.Builder, notes string) {
	doc.WriteString("\n## Manual notes\n\n")
	doc.WriteString(notes)
	if !strings.HasSuffix(notes, "\n") {
		doc.WriteByte('\n')
	}
}

func documentFacts(facts any) string {
	switch v := facts.(type) {
	case Host:
		return fmt.Sprintf("%s, kernel %s", v.OS, v.Kernel)
	case NetworkInterface:
		return fmt.Sprintf("%s, MTU %d", v.State, v.MTU)
	case NetworkAddress:
		return fmt.Sprintf("%s, %s scope", v.InterfaceName, v.Scope)
	case NetworkNeighbor:
		return v.InterfaceName + ", cache state " + v.State
	case GatewayAddress:
		return fmt.Sprintf("Configured next hop for IPv%d routes, interface %s; reachability unverified", v.RouteFamily, v.InterfaceName)
	case NetworkRoute:
		facts := fmt.Sprintf("%s, device %s, gateway %s, metric %d", v.Type, v.InterfaceName, v.Gateway, v.Metric)
		if v.DestinationZone != "" {
			facts += ", destination zone " + v.DestinationZone
		}
		return facts
	case ServiceUnit:
		return fmt.Sprintf("%s, %s, %s", v.Load, v.Active, v.Sub)
	case Container:
		facts := fmt.Sprintf("%s, %s", v.Image, v.State)
		if v.Health != "" {
			facts += ", health " + v.Health
		}
		if v.ComposeProject != "" {
			facts += ", Compose project " + v.ComposeProject
		}
		return facts
	case Port:
		return strings.ReplaceAll(v.Exposure, "_", " ")
	case BlockDevice:
		return fmt.Sprintf("%s, %d bytes, read-only: %t", v.Type, v.SizeBytes, v.ReadOnly)
	case Mount:
		return fmt.Sprintf("%s, device %s", v.FilesystemType, v.DeviceNumber)
	case Resolver:
		return fmt.Sprintf("order %d in resolv.conf", v.Priority)
	case DockerNetwork:
		return v.Driver + ", " + v.Scope
	case DockerVolume:
		return v.Driver + ", " + v.Scope
	case DockerImage:
		return strings.Join(v.References, ", ")
	case ProxyRoute:
		return fmt.Sprintf("%s, %s match, TLS configured: %t, upstreams %s", v.Engine, v.MatchKind, v.TLS, strings.Join(v.Upstreams, ", "))
	case ProxyUpstream:
		return v.Engine + " configured destination; backend identity and reachability unverified"
	case OPNsenseResource:
		if v.LeaseExpiresAt != nil {
			return fmt.Sprintf("%s on %s, expiry %s", v.RecordType, v.Appliance, v.LeaseExpiresAt.Format(time.RFC3339))
		}
		parts := []string{v.Appliance, v.Device, v.State, v.Address, v.Destination, v.Gateway, v.RecordType}
		return strings.Join(slices.DeleteFunc(parts, func(value string) bool { return value == "" }), ", ")
	case OPNsenseFirewallRule:
		state := "disabled"
		if v.Enabled {
			state = "enabled"
		}
		interfaces := "all interfaces"
		if v.Interfaces != "" {
			interfaces = v.Interfaces
			if v.InterfaceNegated {
				interfaces = "interfaces except " + interfaces
			}
		}
		operand := func(network, port string, negated bool) string {
			if negated {
				network = "except " + network
			}
			if port != "" {
				network += " port " + port
			}
			return network
		}
		return fmt.Sprintf("%s, %s %s %s, %s, from %s to %s", state, v.Direction, v.Family, v.Protocol, interfaces,
			operand(v.SourceNetwork, v.SourcePort, v.SourceNegated), operand(v.DestinationNetwork, v.DestinationPort, v.DestinationNegated))
	case PFSenseResource:
		if v.ExpiresAt != nil {
			return fmt.Sprintf("%s, expiry %s", v.RecordType, v.ExpiresAt.Format(time.RFC3339))
		}
		if v.Priority != 0 {
			return fmt.Sprintf("Resolver order %d in resolv.conf", v.Priority)
		}
		if v.RecordType != "" {
			return v.RecordType + " " + v.Address
		}
		parts := []string{v.Direction, v.Family, v.Protocol, v.Interfaces, "from " + v.SourceNetwork + " to " + v.DestinationNetwork}
		return strings.Join(slices.DeleteFunc(parts, func(value string) bool { return value == "" }), ", ")
	case TailnetResource:
		parts := []string{v.Provider, v.Network, v.Status, v.Approval, strings.Join(v.Addresses, ", "), strings.Join(v.Tags, ", ")}
		if v.LastSeen != nil {
			parts = append(parts, "last seen "+v.LastSeen.Format(time.RFC3339))
		}
		if v.ExpiresAt != nil {
			parts = append(parts, "expiry "+v.ExpiresAt.Format(time.RFC3339))
		}
		return strings.Join(slices.DeleteFunc(parts, func(value string) bool { return value == "" }), ", ")
	case DNSResource:
		if v.RecordType == "" {
			if v.Zone != "" {
				return v.Value + " zone on " + v.Appliance
			}
			facts := "Management address " + v.Value
			if v.State != "" {
				facts += ", rewrites " + v.State
			}
			return facts
		}
		facts := v.RecordType + " " + v.Value + " on " + v.Appliance
		if v.Zone != "" {
			facts += ", zone " + v.Zone
		}
		if v.RuleState != "" {
			facts += ", rule " + v.RuleState + ", effective state " + v.State
		} else if v.State != "" {
			facts += ", " + v.State
		}
		if v.TTL != nil {
			facts += fmt.Sprintf(", configured TTL %d seconds", *v.TTL)
		}
		return facts
	case ProxmoxResource:
		if v.ObjectType == "snapshot" {
			facts := fmt.Sprintf("Guest %d on %s, %s", v.GuestID, v.Node, v.State)
			if v.SnapshotTime != 0 {
				facts += ", created " + time.Unix(v.SnapshotTime, 0).UTC().Format(time.RFC3339)
			}
			if v.SnapshotParent != "" {
				facts += ", parent " + v.SnapshotParent
			}
			if v.SnapshotBase {
				facts += ", current guest base"
			}
			if v.SnapshotMemory {
				facts += ", includes VM memory"
			}
			return facts
		}
		if v.Slot != "" {
			facts := fmt.Sprintf("Guest %d on %s, slot %s", v.GuestID, v.Node, v.Slot)
			if v.Target != "" {
				facts += ", configured for " + v.Target
			}
			if v.VLAN != 0 {
				facts += fmt.Sprintf(", VLAN %d", v.VLAN)
			}
			return facts
		}
		if v.ObjectType == "bridge" {
			return "Referenced by guest configuration on " + v.Node
		}
		return "Reported by Proxmox on " + v.Node + ", " + v.State
	case ProxyCertificate:
		return fmt.Sprintf("%s, issuer %s, name matches: %t, expires %s, SHA-256 %s", v.Engine, v.Issuer,
			v.NameMatches, v.NotAfter.UTC().Format(time.RFC3339), v.FingerprintSHA256)
	}
	return ""
}
