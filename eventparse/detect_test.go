package eventparse

import "testing"

func ids(evs []Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.RuleID)
	}
	return out
}

func TestParse(t *testing.T) {
	cases := []struct {
		name string
		line string
		want []string
	}{
		{"root login no mfa", `{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","userIdentity":{"type":"Root"},"responseElements":{"ConsoleLogin":"Success"},"additionalEventData":{"MFAUsed":"No"}}`, []string{"EVT-AWS-001", "EVT-AWS-002"}},
		{"failed login ignored", `{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","userIdentity":{"type":"Root"},"responseElements":{"ConsoleLogin":"Failure"}}`, nil},
		{"mfa login ok", `{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","userIdentity":{"type":"IAMUser"},"responseElements":{"ConsoleLogin":"Success"},"additionalEventData":{"MFAUsed":"Yes"}}`, nil},
		{"stop logging", `{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com"}`, []string{"EVT-AWS-003"}},
		{"stop logging denied", `{"eventName":"StopLogging","eventSource":"cloudtrail.amazonaws.com","errorCode":"AccessDenied"}`, nil},
		{"sg open", `{"eventName":"AuthorizeSecurityGroupIngress","eventSource":"ec2.amazonaws.com","requestParameters":{"ipPermissions":{"items":[{"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}}}`, []string{"EVT-AWS-004"}},
		{"sg private", `{"eventName":"AuthorizeSecurityGroupIngress","eventSource":"ec2.amazonaws.com","requestParameters":{"ipPermissions":{"items":[{"ipRanges":{"items":[{"cidrIp":"10.0.0.0/8"}]}}]}}}`, nil},
		{"azure diag delete", `{"operationName":"Microsoft.Insights/diagnosticSettings/delete","category":"Administrative","resultType":"Success"}`, []string{"EVT-AZ-001"}},
		{"azure failed", `{"operationName":"Microsoft.Insights/diagnosticSettings/delete","category":"Administrative","resultType":"Failure"}`, nil},
		{"gcp public iam", `{"protoPayload":{"methodName":"SetIamPolicy","request":{"policy":{"bindings":[{"members":["allUsers"]}]}}}}`, []string{"EVT-GCP-001"}},
		{"gcp sink", `{"protoPayload":{"methodName":"google.logging.v2.ConfigServiceV2.DeleteSink"}}`, []string{"EVT-GCP-002"}},
		{"gcp firewall", `{"protoPayload":{"methodName":"v1.compute.firewalls.insert","request":{"sourceRanges":["0.0.0.0/0"]}}}`, []string{"EVT-GCP-003"}},
		{"unknown shape", `{"foo":1}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			evs, err := Parse([]byte(c.line))
			if err != nil {
				t.Fatal(err)
			}
			got := ids(evs)
			if len(got) != len(c.want) {
				t.Fatalf("got %v want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v want %v", got, c.want)
				}
			}
		})
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("expected error")
	}
}

func TestEventIDStable(t *testing.T) {
	line := []byte(`{"protoPayload":{"methodName":"google.logging.v2.ConfigServiceV2.DeleteSink"},"timestamp":"t"}`)
	a, _ := Parse(line)
	b, _ := Parse(line)
	if a[0].EventID != b[0].EventID || a[0].EventID == "" {
		t.Fatal("event id must be deterministic")
	}
}

func BenchmarkParse(b *testing.B) {
	line := []byte(`{"eventName":"AuthorizeSecurityGroupIngress","eventSource":"ec2.amazonaws.com","requestParameters":{"ipPermissions":{"items":[{"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]}}]}}}`)
	for i := 0; i < b.N; i++ {
		_, _ = Parse(line)
	}
}
