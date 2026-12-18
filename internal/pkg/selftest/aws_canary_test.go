package selftest

import (
	"reflect"
	"strings"
	"subdomain/internal/pkg/nsdelegation"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	route53Types "github.com/aws/aws-sdk-go-v2/service/route53/types"
)

func TestAWSCanarySplit(t *testing.T) {
	canary := AWSCanary{
		DNSZone:    "ab12cd34ef56.net",
		BucketName: "subdomain.ab12cd34ef56.net",
	}
	canaryItem := "subdomain.ab12cd34ef56.net -> subdomain.ab12cd34ef56.net.s3.eu-south-1.amazonaws.com"
	realItem1 := "images.example.com -> images.example.com.s3.us-east-1.amazonaws.com"
	realItem2 := "app.example.org -> app.eu-south-1.elasticbeanstalk.com"

	tests := []struct {
		TestName  string
		Items     []string
		WantReal  []string
		WantFound bool
	}{
		{
			TestName:  "canary alongside real items",
			Items:     []string{realItem1, canaryItem, realItem2},
			WantReal:  []string{realItem1, realItem2},
			WantFound: true,
		},
		{
			TestName:  "canary only",
			Items:     []string{canaryItem},
			WantReal:  nil,
			WantFound: true,
		},
		{
			TestName:  "real items only, canary missing",
			Items:     []string{realItem1, realItem2},
			WantReal:  []string{realItem1, realItem2},
			WantFound: false,
		},
		{
			TestName:  "empty input",
			Items:     nil,
			WantReal:  nil,
			WantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			gotReal, gotFound := canary.Split(tt.Items)
			if gotFound != tt.WantFound {
				t.Errorf("Split found = %v, want %v", gotFound, tt.WantFound)
			}
			if !equalStringSlices(gotReal, tt.WantReal) {
				t.Errorf("Split real = %v, want %v", gotReal, tt.WantReal)
			}
		})
	}
}

func TestAWSCanarySplitNS(t *testing.T) {
	canary := AWSCanary{DNSZone: "ab12cd34ef56.net"}
	nsCanary := nsdelegation.Finding{Kind: nsdelegation.KindDangling, Name: "ns-canary.ab12cd34ef56.net",
		NameServers: []string{"ns-1.awsdns-01.com"}, Reasons: []string{"answer not authoritative"}}
	real := nsdelegation.Finding{Kind: nsdelegation.KindDangling, Name: "dev.example.com",
		NameServers: []string{"ns-3.awsdns-03.org"}, Reasons: []string{"REFUSED"}}
	misclassified := nsCanary
	misclassified.Kind = nsdelegation.KindUnknownZone

	tests := []struct {
		TestName  string
		Findings  []nsdelegation.Finding
		WantReal  []nsdelegation.Finding
		WantFound bool
	}{
		{"canary alongside real findings", []nsdelegation.Finding{real, nsCanary}, []nsdelegation.Finding{real}, true},
		{"canary missing", []nsdelegation.Finding{real}, []nsdelegation.Finding{real}, false},
		{"canary not reported as dangling", []nsdelegation.Finding{misclassified}, nil, false},
		{"empty input", nil, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			gotReal, gotFound := canary.SplitNS(tt.Findings)
			if gotFound != tt.WantFound {
				t.Errorf("SplitNS found = %v, want %v", gotFound, tt.WantFound)
			}
			if !reflect.DeepEqual(gotReal, tt.WantReal) {
				t.Errorf("SplitNS real = %+v, want %+v", gotReal, tt.WantReal)
			}
		})
	}
}

func TestAWSCanaryTeardownChanges(t *testing.T) {
	canary := AWSCanary{DNSZone: "ab12cd34ef56.net"}
	records := []route53Types.ResourceRecordSet{
		{Name: aws.String("ab12cd34ef56.net."), Type: route53Types.RRTypeNs},
		{Name: aws.String("ab12cd34ef56.net."), Type: route53Types.RRTypeSoa},
		{Name: aws.String("ns-canary.ab12cd34ef56.net."), Type: route53Types.RRTypeNs},
		{Name: aws.String("subdomain.ab12cd34ef56.net."), Type: route53Types.RRTypeCname},
	}
	var got []string
	for _, change := range canary.teardownChanges(records) {
		if change.Action != route53Types.ChangeActionDelete {
			t.Errorf("change action = %s, want DELETE", change.Action)
		}
		got = append(got, *change.ResourceRecordSet.Name+" "+string(change.ResourceRecordSet.Type))
	}
	want := []string{"ns-canary.ab12cd34ef56.net. NS", "subdomain.ab12cd34ef56.net. CNAME"}
	if !equalStringSlices(got, want) {
		t.Errorf("teardownChanges() deletes %v, want %v (apex NS and SOA must be kept)", got, want)
	}
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestGenerateAWSNames(t *testing.T) {
	dnsZone, bucketName, err := generateAWSNames()
	if err != nil {
		t.Fatalf("generateAWSNames returned error: %v", err)
	}

	tests := []struct {
		TestName string
		Check    func(t *testing.T)
	}{
		{
			TestName: "dns zone ends with .net",
			Check: func(t *testing.T) {
				if !strings.HasSuffix(dnsZone, ".net") {
					t.Errorf("dnsZone = %q, want suffix .net", dnsZone)
				}
			},
		},
		{
			TestName: "hex label has 12 characters",
			Check: func(t *testing.T) {
				label := strings.TrimSuffix(dnsZone, ".net")
				if len(label) != 12 {
					t.Errorf("hex label = %q (len %d), want len 12", label, len(label))
				}
			},
		},
		{
			TestName: "bucket name derives from dns zone",
			Check: func(t *testing.T) {
				if bucketName != "subdomain."+dnsZone {
					t.Errorf("bucketName = %q, want %q", bucketName, "subdomain."+dnsZone)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.TestName, tt.Check)
	}
}
