package slack

import (
	"errors"
	"reflect"
	"strings"
	"subdomain/internal/pkg/nsdelegation"
	"testing"
)

func TestFormatBulletList(t *testing.T) {
	tests := []struct {
		name  string
		items []string
		want  string
	}{
		{name: "empty", items: nil, want: ""},
		{name: "single", items: []string{"a -> b"}, want: "• a -> b"},
		{name: "multiple", items: []string{"a", "b"}, want: "• a\n• b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FormatBulletList(tt.items); got != tt.want {
				t.Errorf("FormatBulletList() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNotifyScanResult(t *testing.T) {
	const (
		channelID      = "MAIN"
		channelIDDebug = "DEBUG"
	)

	cname := []string{"real -> res"}
	ns := []nsdelegation.Finding{{Kind: nsdelegation.KindDangling, Name: "x", NameServers: []string{"ns"}, Reasons: []string{"REFUSED"}}}
	debugFailed := func(checks string) string {
		return channelIDDebug + ": Self-test FAILED in aws: the " + checks + " canary was not detected, so that check may be broken and its results were not reported."
	}

	// Each sent notification is recorded as "channel: message [section titles...]".
	tests := []struct {
		name        string
		cnameItems  []string
		nsFindings  []nsdelegation.Finding
		cnameCanary bool
		nsCanary    bool
		want        []string
	}{
		{"findings of both checks", cname, ns, true, true,
			[]string{channelID + ": Attention: subdomain takeover risks detected in aws. [" + danglingNSTitle + " " + danglingCNAMETitle + "]"}},
		{"all secure", nil, nil, true, true,
			[]string{channelIDDebug + ": All DNS records in aws are secure and properly configured."}},
		{"NS canary missing still reports CNAME findings", cname, ns, true, false,
			[]string{debugFailed("NS delegation"), channelID + ": Attention: subdomain takeover risks detected in aws. [" + danglingCNAMETitle + "]"}},
		{"CNAME canary missing still reports NS findings", cname, ns, false, true,
			[]string{debugFailed("CNAME"), channelID + ": Attention: subdomain takeover risks detected in aws. [" + danglingNSTitle + "]"}},
		{"both canaries missing", cname, ns, false, false,
			[]string{debugFailed("CNAME and NS delegation")}},
		{"canary missing and nothing else to report", nil, nil, true, false,
			[]string{debugFailed("NS delegation")}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			original := sendNotification
			sendNotification = func(ch string, message string, attachments ...string) error {
				sent := ch + ": " + message
				if len(attachments) > 0 {
					var titles []string
					for _, a := range attachments {
						titles = append(titles, strings.SplitN(a, "\n", 2)[0])
					}
					sent += " [" + strings.Join(titles, " ") + "]"
				}
				got = append(got, sent)
				return nil
			}
			t.Cleanup(func() { sendNotification = original })

			if err := NotifyScanResult("aws", channelID, channelIDDebug, tt.cnameItems, tt.nsFindings, tt.cnameCanary, tt.nsCanary); err != nil {
				t.Fatalf("NotifyScanResult() unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("sent =\n%q\nwant\n%q", got, tt.want)
			}
		})
	}
}

func TestReportSections(t *testing.T) {
	ns := func(kind nsdelegation.Kind, name, reason string) nsdelegation.Finding {
		return nsdelegation.Finding{Kind: kind, Name: name, NameServers: []string{"ns1", "ns2"}, Reasons: []string{reason, reason}}
	}
	got := reportSections(
		[]string{"www.example.com -> bucket.s3.eu-south-1.amazonaws.com"},
		[]nsdelegation.Finding{
			ns(nsdelegation.KindMisconfigured, "typo.example.com", "nameserver hostname does not exist"),
			ns(nsdelegation.KindDangling, "dev.example.com", "REFUSED"),
			ns(nsdelegation.KindUnknownZone, "staging.example.com", ""),
			ns(nsdelegation.KindDangling, "e2e.example.com", "REFUSED"),
		},
	)
	want := []string{
		unknownZoneTitle + "\n• staging.example.com -> ns1, ns2",
		danglingNSTitle + "\n• dev.example.com -> ns1, ns2 (REFUSED)\n• e2e.example.com -> ns1, ns2 (REFUSED)",
		danglingCNAMETitle + "\n• www.example.com -> bucket.s3.eu-south-1.amazonaws.com",
		misconfiguredTitle + "\n• typo.example.com -> ns1, ns2 (nameserver hostname does not exist)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reportSections() =\n%q\nwant\n%q", got, want)
	}
	if got := reportSections(nil, nil); len(got) != 0 {
		t.Errorf("reportSections(nil, nil) = %q, want none", got)
	}
}

func TestNotifyScanResultPropagatesError(t *testing.T) {
	wantErr := errors.New("delivery failed")
	original := sendNotification
	sendNotification = func(string, string, ...string) error { return wantErr }
	t.Cleanup(func() { sendNotification = original })

	if err := NotifyScanResult("azure", "MAIN", "DEBUG", nil, nil, true, true); !errors.Is(err, wantErr) {
		t.Errorf("NotifyScanResult() error = %v, want %v", err, wantErr)
	}
}

func TestNotifyScanResultDebugFailureStillSendsFindings(t *testing.T) {
	debugErr := errors.New("debug channel unavailable")
	original := sendNotification
	var sent []string
	sendNotification = func(channelID, message string, attachments ...string) error {
		sent = append(sent, channelID+": "+message)
		if channelID == "DEBUG" {
			return debugErr
		}
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	cname := []string{"www.example.com -> bucket.s3.eu-south-1.amazonaws.com"}
	err := NotifyScanResult("aws", "MAIN", "DEBUG", cname, nil, true, false)
	if !errors.Is(err, debugErr) {
		t.Fatalf("NotifyScanResult() error = %v, want debug error", err)
	}
	if len(sent) != 2 || !strings.HasPrefix(sent[0], "DEBUG: ") || !strings.HasPrefix(sent[1], "MAIN: ") {
		t.Fatalf("sent = %q, want debug self-test notification followed by main findings alert", sent)
	}
}
