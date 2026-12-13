package inventory

type DNSResource struct {
	Appliance  string  `json:"appliance"`
	DNSName    string  `json:"dnsName,omitempty"`
	RecordType string  `json:"recordType,omitempty"`
	Value      string  `json:"value"`
	TTL        *uint32 `json:"ttl,omitempty"`
	State      string  `json:"state,omitempty" gorm:"-"`
	RuleState  string  `json:"ruleState,omitempty" gorm:"-"`
	Zone       string  `json:"zone,omitempty" gorm:"-"`
}

type dnsRecord struct {
	DNSResource
	Source string
}

func (record dnsRecord) key(appliance string) string {
	return appliance + ":" + record.DNSName + ":" + record.RecordType + ":" + record.Value
}

type dnsApplianceObservation struct {
	Revision, Appliance string
	Root                *DNSResource
	Records             []dnsRecord
	Zones               []DNSResource
	Complete            map[string]bool
}
