package inventory

import "testing"

func TestSearchCanonicalFields(t *testing.T) {
	for _, test := range []struct {
		name, query string
		details     any
	}{
		{"hostname", "EDGE", Host{Hostname: "edge"}},
		{"image", "calendar:v1", Container{Image: "registry.example/calendar:v1"}},
		{"port", "443", Port{Port: 443}},
		{"service", "calendar", ServiceUnit{Unit: "calendar.service"}},
		{"interface", "eth0", NetworkInterface{Name: "eth0"}},
		{"address", "2001:db8::/64", NetworkAddress{Address: "2001:db8::a"}},
		{"destination", "192.0.2.0/24", NetworkRoute{Destination: "192.0.0.0/16"}},
		{"device", "nvme", BlockDevice{Name: "nvme0n1"}},
		{"mount", "calendar", Mount{Target: "/srv/calendar"}},
		{"resolver", "2001:db8::/64", Resolver{Address: "2001:db8::53"}},
		{"Docker network", "backplane", DockerNetwork{Name: "backplane"}},
		{"Docker volume", "calendar", DockerVolume{Name: "calendar-data"}},
		{"image reference", "second", DockerImage{References: []string{"first:v1", "second:v2"}}},
		{"Compose project", "calendar", ComposeProject{Name: "calendar"}},
		{"domain", "calendar.example", ProxyRoute{Host: "calendar.example"}},
		{"upstream address", "192.0.2.0/24", ProxyRoute{Upstreams: []string{"http://192.0.2.90:8080"}}},
		{"domain", "calendar.example", ProxyCertificate{Host: "calendar.example"}},
	} {
		t.Run(test.name+"/"+test.query, func(t *testing.T) {
			matches := parseSearchQuery(test.query).matches(resourceSearchFields(Resource{}, test.details))
			found := false
			for _, field := range matches {
				found = found || field == test.name
			}
			if !found {
				t.Fatalf("canonical field not matched: %v", matches)
			}
		})
	}
	resource := Resource{NaturalKey: "PRIVATE-NATURAL-KEY", Fingerprint: "PRIVATE-FINGERPRINT", LastRunID: "PRIVATE-RUN-ID"}
	for _, query := range []string{resource.NaturalKey, resource.Fingerprint, resource.LastRunID} {
		if matches := parseSearchQuery(query).matches(resourceSearchFields(resource, ServiceUnit{Unit: "safe.service"})); len(matches) != 0 {
			t.Fatal("noncanonical field became searchable", matches)
		}
	}
}

func TestSearchAddressMembershipAndLiteralText(t *testing.T) {
	for _, test := range []struct {
		query, value  string
		network, want bool
	}{
		{"192.0.2.0/24", "192.0.2.255", true, true},
		{"192.0.2.0/24", "192.0.3.1", true, false},
		{"192.0.2.1", "192.0.2.10", true, false},
		{"192.0.2.1", "192.0.2.0/24", true, true},
		{"2001:db8::1/64", "2001:db8::ffff", true, true},
		{"2001:db8::/64", "2001:db8:1::1", true, false},
		{"2001:db8::/64", "192.0.2.1", true, false},
		{"::ffff:192.0.2.0/120", "192.0.2.1", true, true},
		{"192.0.2.0/24", "::ffff:192.0.2.1", true, true},
		{"fe80::1", "fe80::1%eth0", true, true},
		{"%", "calendar.service", false, false},
		{"%", "percent%unit", false, true},
		{"_", "calendar.service", false, false},
		{"' OR 1=1 --", "calendar.service", false, false},
		{"ÜBER", "über-service", false, true},
	} {
		if got := len(parseSearchQuery(test.query).matches([]searchField{{"field", test.value, test.network}})) != 0; got != test.want {
			t.Errorf("%q against %q: got %v, want %v", test.query, test.value, got, test.want)
		}
	}
}
