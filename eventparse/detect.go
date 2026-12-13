// Package eventparse turns raw cloud audit log lines into normalized security events.
package eventparse

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Event is one detection, shaped for the warehouse loader (posture load --events).
type Event struct {
	EventID   string `json:"event_id"`
	TS        string `json:"ts"`
	Cloud     string `json:"cloud"`
	RuleID    string `json:"rule_id"`
	Severity  string `json:"severity"`
	Principal string `json:"principal"`
	SourceIP  string `json:"source_ip"`
	Detail    string `json:"detail"`
}

type raw map[string]any

// Parse classifies one JSON log line and returns zero or more events.
// Lines that are not JSON return an error; unknown shapes return nothing.
func Parse(line []byte) ([]Event, error) {
	var r raw
	if err := json.Unmarshal(line, &r); err != nil {
		return nil, err
	}
	var evs []Event
	switch {
	case has(r, "eventName") && has(r, "eventSource"):
		evs = aws(r)
	case has(r, "operationName") && has(r, "category"):
		evs = azure(r)
	case has(r, "protoPayload"):
		evs = gcp(r)
	}
	for i := range evs {
		sum := sha1.Sum(append([]byte(evs[i].RuleID+"|"+evs[i].TS+"|"), line...))
		evs[i].EventID = hex.EncodeToString(sum[:8])
	}
	return evs, nil
}

func has(m map[string]any, k string) bool { _, ok := m[k]; return ok }

func str(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	s, _ := cur.(string)
	return s
}

// contains walks any JSON value looking for a string equal to one of vals.
func contains(v any, vals ...string) (string, bool) {
	switch t := v.(type) {
	case string:
		for _, x := range vals {
			if t == x {
				return x, true
			}
		}
	case map[string]any:
		for _, c := range t {
			if s, ok := contains(c, vals...); ok {
				return s, true
			}
		}
	case []any:
		for _, c := range t {
			if s, ok := contains(c, vals...); ok {
				return s, true
			}
		}
	}
	return "", false
}

func aws(r raw) []Event {
	name := str(r, "eventName")
	base := Event{TS: str(r, "eventTime"), Cloud: "aws", SourceIP: str(r, "sourceIPAddress"),
		Principal: first(str(r, "userIdentity", "arn"), str(r, "userIdentity", "userName"), str(r, "userIdentity", "type"))}
	var out []Event
	add := func(id, sev, detail string) {
		e := base
		e.RuleID, e.Severity, e.Detail = id, sev, detail
		out = append(out, e)
	}
	switch name {
	case "ConsoleLogin":
		if str(r, "responseElements", "ConsoleLogin") != "Success" {
			return nil
		}
		if str(r, "userIdentity", "type") == "Root" {
			add("EVT-AWS-001", "critical", "root console login")
		}
		if str(r, "additionalEventData", "MFAUsed") == "No" {
			add("EVT-AWS-002", "high", "console login without MFA")
		}
	case "StopLogging", "DeleteTrail", "UpdateTrail":
		if str(r, "errorCode") == "" {
			add("EVT-AWS-003", "critical", name+" on "+first(str(r, "requestParameters", "name"), "trail"))
		}
	case "AuthorizeSecurityGroupIngress":
		if cidr, ok := contains(r["requestParameters"], "0.0.0.0/0", "::/0"); ok && str(r, "errorCode") == "" {
			add("EVT-AWS-004", "high", "security group ingress opened to "+cidr)
		}
	}
	return out
}

func azure(r raw) []Event {
	op := strings.ToLower(str(r, "operationName"))
	if str(r, "resultType") != "Success" {
		return nil
	}
	base := Event{TS: first(str(r, "time"), str(r, "eventTimestamp")), Cloud: "azure",
		SourceIP: str(r, "callerIpAddress"), Principal: first(str(r, "caller"), str(r, "identity", "claims", "upn"))}
	var out []Event
	add := func(id, sev, detail string) {
		e := base
		e.RuleID, e.Severity, e.Detail = id, sev, detail
		out = append(out, e)
	}
	switch {
	case strings.HasPrefix(op, "microsoft.insights/diagnosticsettings/delete"):
		add("EVT-AZ-001", "critical", "diagnostic setting deleted")
	case strings.HasPrefix(op, "microsoft.authorization/roleassignments/write"):
		add("EVT-AZ-002", "medium", "role assignment written")
	case strings.HasPrefix(op, "microsoft.network/networksecuritygroups/securityrules/write"):
		if _, ok := contains(r["properties"], "*", "0.0.0.0/0", "Internet"); ok {
			add("EVT-AZ-003", "high", "NSG rule open to the internet")
		}
	}
	return out
}

func gcp(r raw) []Event {
	p, _ := r["protoPayload"].(map[string]any)
	method := str(p, "methodName")
	base := Event{TS: str(r, "timestamp"), Cloud: "gcp", SourceIP: str(p, "requestMetadata", "callerIp"),
		Principal: str(p, "authenticationInfo", "principalEmail")}
	var out []Event
	add := func(id, sev, detail string) {
		e := base
		e.RuleID, e.Severity, e.Detail = id, sev, detail
		out = append(out, e)
	}
	switch {
	case method == "SetIamPolicy":
		if who, ok := contains(p["request"], "allUsers", "allAuthenticatedUsers"); ok {
			add("EVT-GCP-001", "critical", "IAM policy grants "+who)
		}
	case strings.HasSuffix(method, "DeleteSink"):
		add("EVT-GCP-002", "critical", "log sink deleted")
	case strings.HasSuffix(method, "firewalls.insert"), strings.HasSuffix(method, "firewalls.patch"):
		if _, ok := contains(p["request"], "0.0.0.0/0"); ok {
			add("EVT-GCP-003", "high", "firewall rule open to 0.0.0.0/0")
		}
	}
	return out
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// Rules documents every event rule id for reports.
var Rules = map[string]string{
	"EVT-AWS-001": "Root console login", "EVT-AWS-002": "Console login without MFA",
	"EVT-AWS-003": "CloudTrail stopped, deleted or changed", "EVT-AWS-004": "Security group opened to the internet",
	"EVT-AZ-001": "Diagnostic setting deleted", "EVT-AZ-002": "Role assignment written",
	"EVT-AZ-003": "NSG rule open to the internet", "EVT-GCP-001": "IAM grant to public principal",
	"EVT-GCP-002": "Log sink deleted", "EVT-GCP-003": "Firewall rule open to 0.0.0.0/0",
}

func (e Event) String() string { return fmt.Sprintf("%s %s %s", e.Cloud, e.RuleID, e.Detail) }
