package main

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk"
	ebsTypes "github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	route53Types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"subdomain/internal/pkg/nsdelegation"
)

func TestVerifyTakeover(t *testing.T) {
	tests := []struct {
		TestName                     string
		DNSZonesPoitingToAWSResource map[string]*ExtractedResult
		AWSResources                 map[string]bool
		WantSubdomainTakeover        []*ExtractedResult
		WantVulnerableItems          []string
	}{
		{
			TestName: "Test 1",
			DNSZonesPoitingToAWSResource: map[string]*ExtractedResult{
				"test23.eu-south-1.elasticbeanstalk.com": {
					Name:            "test23",
					ResourceDNSName: "test23.eu-south-1.elasticbeanstalk.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "Elasticbeanstalk",
				},
			},
			AWSResources: map[string]bool{
				"images.example.com": true,
			},
			WantSubdomainTakeover: []*ExtractedResult{
				{
					Name:            "test23",
					ResourceDNSName: "test23.eu-south-1.elasticbeanstalk.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "Elasticbeanstalk",
				},
			},
			WantVulnerableItems: []string{
				"test23 -> test23.eu-south-1.elasticbeanstalk.com",
			},
		},
		{
			TestName: "Test 2",
			DNSZonesPoitingToAWSResource: map[string]*ExtractedResult{
				"test23.eu-south-1.elasticbeanstalk.com": {
					Name:            "test23",
					ResourceDNSName: "test23.eu-south-1.elasticbeanstalk.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "Elasticbeanstalk",
				},
			},
			AWSResources: map[string]bool{
				"test23.eu-south-1.elasticbeanstalk.com": true,
			},
			WantSubdomainTakeover: nil,
			WantVulnerableItems:   nil,
		},
		{
			TestName: "Test 3",
			DNSZonesPoitingToAWSResource: map[string]*ExtractedResult{
				"images.example.com": {
					Name:            "images.example.com",
					ResourceDNSName: "images.example.com.s3.us-east-1.amazonaws.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "S3",
				},
			},
			AWSResources: map[string]bool{
				"test23.eu-south-1.elasticbeanstalk.com": true,
			},
			WantSubdomainTakeover: []*ExtractedResult{
				{
					Name:            "images.example.com",
					ResourceDNSName: "images.example.com.s3.us-east-1.amazonaws.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "S3",
				},
			},
			WantVulnerableItems: []string{
				"images.example.com -> images.example.com.s3.us-east-1.amazonaws.com",
			},
		},
		{
			TestName: "Test 4",
			DNSZonesPoitingToAWSResource: map[string]*ExtractedResult{
				"images.example.com": {
					Name:            "images.example.com",
					ResourceDNSName: "images.example.com.s3.us-east-1.amazonaws.com",
					Found:           true,
					HostedZoneName:  "pippopluto.net",
					HostedZoneId:    "/hostedzone/Z102849618Q4NTO59GFR4",
					Type:            "S3",
				},
			},
			AWSResources: map[string]bool{
				"images.example.com": true,
			},
			WantSubdomainTakeover: nil,
			WantVulnerableItems:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			gotSubdomainTakeover, gotVulnerableItems := verifyTakeover(tt.DNSZonesPoitingToAWSResource, tt.AWSResources)
			got, _ := json.Marshal(gotSubdomainTakeover)
			want, _ := json.Marshal(tt.WantSubdomainTakeover)
			if string(got) != string(want) {
				t.Errorf("step 1 - verifyTakeover() = %v, want %v", string(got), string(want))
			}
			got, _ = json.Marshal(gotVulnerableItems)
			want, _ = json.Marshal(tt.WantVulnerableItems)
			if string(got) != string(want) {
				t.Errorf("step 2 - verifyTakeover() = %v, want %v", string(got), string(want))
			}
		})
	}
}

func TestCheckPresenceAwsResource(t *testing.T) {
	recordNameS3 := "test.pippopluto.net"
	recordNameEBS := "test23.pippopluto.net"
	recordValueS3 := "https://test.pippopluto.net.s3.eu-south-1.amazonaws.com"
	recordValueEBS := "https://test23.eu-south-1.elasticbeanstalk.com"
	CallerReference := "ef87410c-bceb-4260-951d-b44fcd1f0683"
	hostedZoneName := "pippopluto.it"
	hostedZoneId := "/hostedzone/Z102849618Q4NTO59GFR4"
	ttl := int64(300)
	recordCount := int64(1)
	tests := []struct {
		TestName              string
		Record                *route53Types.ResourceRecordSet
		HostedZone            route53Types.HostedZone
		WantAWSResourceOutput map[string]*ExtractedResult
	}{
		{
			TestName: "Test 1",
			Record: &route53Types.ResourceRecordSet{
				Name:                 &recordNameS3,
				Type:                 route53Types.RRTypeCname,
				AliasTarget:          nil,
				CidrRoutingConfig:    nil,
				Failover:             "",
				GeoLocation:          nil,
				GeoProximityLocation: nil,
				HealthCheckId:        nil,
				MultiValueAnswer:     nil,
				Region:               "",
				ResourceRecords: []route53Types.ResourceRecord{
					{Value: &recordValueS3},
				},
				SetIdentifier:           nil,
				TTL:                     &ttl,
				TrafficPolicyInstanceId: nil,
				Weight:                  nil,
			},
			HostedZone: route53Types.HostedZone{
				CallerReference:        &CallerReference,
				Id:                     &hostedZoneId,
				Name:                   &hostedZoneName,
				Config:                 nil,
				LinkedService:          nil,
				ResourceRecordSetCount: &recordCount,
			},
			WantAWSResourceOutput: map[string]*ExtractedResult{
				recordNameS3: {
					Name:            recordNameS3,
					ResourceDNSName: "images.example.com.s3.us-east-1.amazonaws.com",
					Found:           true,
					HostedZoneName:  hostedZoneName,
					HostedZoneId:    hostedZoneId,
					Type:            "S3",
				},
			},
		},
		{
			TestName: "Test 2",
			Record: &route53Types.ResourceRecordSet{
				Name:                 &recordNameEBS,
				Type:                 route53Types.RRTypeCname,
				AliasTarget:          nil,
				CidrRoutingConfig:    nil,
				Failover:             "",
				GeoLocation:          nil,
				GeoProximityLocation: nil,
				HealthCheckId:        nil,
				MultiValueAnswer:     nil,
				Region:               "",
				ResourceRecords: []route53Types.ResourceRecord{
					{Value: &recordValueEBS},
				},
				SetIdentifier:           nil,
				TTL:                     &ttl,
				TrafficPolicyInstanceId: nil,
				Weight:                  nil,
			},
			HostedZone: route53Types.HostedZone{
				CallerReference:        &CallerReference,
				Id:                     &hostedZoneId,
				Name:                   &hostedZoneName,
				Config:                 nil,
				LinkedService:          nil,
				ResourceRecordSetCount: &recordCount,
			},
			WantAWSResourceOutput: map[string]*ExtractedResult{
				"test23.eu-south-1.elasticbeanstalk.com": {
					Name:            recordNameEBS,
					ResourceDNSName: "test23.eu-south-1.elasticbeanstalk.com",
					Found:           true,
					HostedZoneName:  hostedZoneName,
					HostedZoneId:    hostedZoneId,
					Type:            "Elasticbeanstalk",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			checkPresenceAwsResource(tt.Record, tt.HostedZone, tt.WantAWSResourceOutput)
		})
	}
}

func TestExtractCNAMERecords(t *testing.T) {
	recordNameEBS := "test23.pippopluto.net"
	recordValueEBS := "https://test23.eu-south-1.elasticbeanstalk.com"
	CallerReference := "ef87410c-bceb-4260-951d-b44fcd1f0683"
	hostedZoneName := "pippopluto.it"
	hostedZoneId := "/hostedzone/Z102849618Q4NTO59GFR4"
	recordCount := int64(1)

	tests := []struct {
		TestName                   string
		RecordSetsOutput           *route53.ListResourceRecordSetsOutput
		HostedZone                 route53Types.HostedZone
		WantPossibleDanglingRecord map[string]*ExtractedResult
	}{
		{
			TestName: "Test 1",
			RecordSetsOutput: &route53.ListResourceRecordSetsOutput{
				IsTruncated: false,
				MaxItems:    nil,
				ResourceRecordSets: []route53Types.ResourceRecordSet{
					{
						Name:                 &recordNameEBS,
						Type:                 route53Types.RRTypeCname,
						AliasTarget:          nil,
						CidrRoutingConfig:    nil,
						Failover:             "",
						GeoLocation:          nil,
						GeoProximityLocation: nil,
						HealthCheckId:        nil,
						MultiValueAnswer:     nil,
						Region:               "",
						ResourceRecords: []route53Types.ResourceRecord{
							{Value: &recordValueEBS},
						},
						SetIdentifier:           nil,
						TTL:                     nil,
						TrafficPolicyInstanceId: nil,
						Weight:                  nil,
					},
				},
			},
			HostedZone: route53Types.HostedZone{
				CallerReference:        &CallerReference,
				Id:                     &hostedZoneId,
				Name:                   &hostedZoneName,
				Config:                 nil,
				LinkedService:          nil,
				ResourceRecordSetCount: &recordCount,
			},
			WantPossibleDanglingRecord: map[string]*ExtractedResult{
				"test23.eu-south-1.elasticbeanstalk.com": {
					Name:            recordNameEBS,
					ResourceDNSName: "test23.eu-south-1.elasticbeanstalk.com",
					Found:           true,
					HostedZoneName:  hostedZoneName,
					HostedZoneId:    hostedZoneId,
					Type:            "Elasticbeanstalk",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			gotPossibleDanglingRecord := extractCNAMERecords(tt.RecordSetsOutput, tt.HostedZone)
			got, _ := json.Marshal(gotPossibleDanglingRecord)
			want, _ := json.Marshal(tt.WantPossibleDanglingRecord)
			if string(got) != string(want) {
				t.Errorf("step 1 - extractCNAMERecords() = %v, want %v", string(got), string(want))
			}
		})
	}
}

type recordedNS struct {
	Zone, Name  string
	NameServers []string
}

type fakeNSInventory struct {
	records []recordedNS
	apex    []recordedNS
	unknown []string
}

func (f *fakeNSInventory) AddNSRecord(zone, recordName string, nameServers []string) {
	f.records = append(f.records, recordedNS{zone, recordName, nameServers})
}

func (f *fakeNSInventory) AddApexNSRecord(zone string, nameServers []string) {
	f.apex = append(f.apex, recordedNS{zone, zone, nameServers})
}

func (f *fakeNSInventory) MarkOwnershipUnknown(zone string) {
	f.unknown = append(f.unknown, zone)
}

func TestExtractNSRecords(t *testing.T) {
	records := &route53.ListResourceRecordSetsOutput{
		ResourceRecordSets: []route53Types.ResourceRecordSet{
			{Name: aws.String("example.com."), Type: route53Types.RRTypeNs, ResourceRecords: []route53Types.ResourceRecord{
				{Value: aws.String("ns-1.awsdns-01.com.")}, {Value: aws.String("ns-2.awsdns-02.net.")},
			}},
			{Name: aws.String("example.com."), Type: route53Types.RRTypeSoa, ResourceRecords: []route53Types.ResourceRecord{
				{Value: aws.String("ns-1.awsdns-01.com. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400")},
			}},
			{Name: aws.String("dev.example.com."), Type: route53Types.RRTypeNs, ResourceRecords: []route53Types.ResourceRecord{
				{Value: aws.String("ns-3.awsdns-03.org.")},
			}},
			{Name: aws.String("www.example.com."), Type: route53Types.RRTypeCname, ResourceRecords: []route53Types.ResourceRecord{
				{Value: aws.String("example.com")},
			}},
		},
	}
	tests := []struct {
		name            string
		zone            route53Types.HostedZone
		wantDelegations []recordedNS
		wantApex        []recordedNS
	}{
		{
			name:            "public zone: delegations, apex set only as probe targets",
			zone:            route53Types.HostedZone{Name: aws.String("example.com.")},
			wantDelegations: []recordedNS{{"example.com.", "dev.example.com.", []string{"ns-3.awsdns-03.org."}}},
			wantApex:        []recordedNS{{"example.com.", "example.com.", []string{"ns-1.awsdns-01.com.", "ns-2.awsdns-02.net."}}},
		},
		{
			name: "private zone: nothing",
			zone: route53Types.HostedZone{Name: aws.String("example.com."), Config: &route53Types.HostedZoneConfig{PrivateZone: true}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := &fakeNSInventory{}
			extractNSRecords(records, tt.zone, got)
			if !reflect.DeepEqual(got.records, tt.wantDelegations) {
				t.Errorf("delegations = %+v, want %+v", got.records, tt.wantDelegations)
			}
			if !reflect.DeepEqual(got.apex, tt.wantApex) {
				t.Errorf("apex NS = %+v, want %+v", got.apex, tt.wantApex)
			}
		})
	}
}

func TestProcessMessage(t *testing.T) {
	accountId := "637423468901"
	name := "ppa-subdomain-dev"
	awsAccount, _ := json.Marshal(&[]types.Account{
		{Id: &accountId, Name: &name},
	})
	tests := []struct {
		TestName           string
		Record             events.SQSMessage
		WantVulnerableItem []string
		WantError          error
		WantErrorCondition bool
	}{
		{
			TestName: "Test 1 - Error Case",
			Record: events.SQSMessage{
				Body: string(awsAccount),
			},
			WantVulnerableItem: nil,
			WantError:          nil,
			WantErrorCondition: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			_, _, err := processMessage(context.Background(), tt.Record)
			if tt.WantErrorCondition && tt.WantError != err {
				t.Errorf("processMessage() = %v, want %v", err, tt.WantError)
			}
		})
	}
}

type mockEBSClient struct {
	output *elasticbeanstalk.DescribeEnvironmentsOutput
	err    error
}

func (m *mockEBSClient) DescribeEnvironments(ctx context.Context, params *elasticbeanstalk.DescribeEnvironmentsInput, optFns ...func(*elasticbeanstalk.Options)) (*elasticbeanstalk.DescribeEnvironmentsOutput, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.output, nil
}

func TestListEBSEnvironment(t *testing.T) {
	tests := []struct {
		TestName string
		Client   *mockEBSClient
		Want     map[string]bool
		WantErr  bool
	}{
		{
			TestName: "keeps active CNAMEs and skips terminated or nil",
			Client: &mockEBSClient{output: &elasticbeanstalk.DescribeEnvironmentsOutput{
				Environments: []ebsTypes.EnvironmentDescription{
					{CNAME: aws.String("Active.eu-south-1.elasticbeanstalk.com"), Status: ebsTypes.EnvironmentStatusReady},
					{CNAME: aws.String("gone.eu-south-1.elasticbeanstalk.com"), Status: ebsTypes.EnvironmentStatusTerminated},
					{CNAME: nil, Status: ebsTypes.EnvironmentStatusReady},
				},
			}},
			Want: map[string]bool{
				"active.eu-south-1.elasticbeanstalk.com": true, // lowercased
			},
		},
		{
			TestName: "no environments yields empty set",
			Client:   &mockEBSClient{output: &elasticbeanstalk.DescribeEnvironmentsOutput{}},
			Want:     map[string]bool{},
		},
		{
			TestName: "describe error is returned",
			Client:   &mockEBSClient{err: errors.New("boom")},
			WantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.TestName, func(t *testing.T) {
			got := make(map[string]bool)
			err := listEBSEnvironment(tt.Client, got)
			if tt.WantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.Want) {
				t.Fatalf("got %v, want %v", got, tt.Want)
			}
			for k := range tt.Want {
				if !got[k] {
					t.Errorf("missing key %q in %v", k, got)
				}
			}
		})
	}
}

func TestAddZoneDelegationSet(t *testing.T) {
	publicZone := route53Types.HostedZone{Name: aws.String("example.com.")}
	privateZone := route53Types.HostedZone{Name: aws.String("example.com."), Config: &route53Types.HostedZoneConfig{PrivateZone: true}}
	set := &route53Types.DelegationSet{NameServers: []string{"ns-1.awsdns-01.com.", "ns-2.awsdns-02.net."}}

	got := &fakeNSInventory{}
	addZoneDelegationSet(publicZone, set, got)
	if len(got.records) != 1 || got.records[0].Name != "example.com." || len(got.records[0].NameServers) != 2 {
		t.Fatalf("addZoneDelegationSet(public) = %+v, want one apex ownership record", got.records)
	}
	got = &fakeNSInventory{}
	addZoneDelegationSet(privateZone, set, got)
	if len(got.records) != 0 {
		t.Fatalf("addZoneDelegationSet(private) = %+v, want none", got.records)
	}
}

func TestCollectBatchAccumulatesAllRecords(t *testing.T) {
	records := []events.SQSMessage{{Body: "first"}, {Body: "second"}}
	process := func(_ context.Context, record events.SQSMessage) ([]string, []nsdelegation.Finding, error) {
		return []string{"item-" + record.Body}, []nsdelegation.Finding{{Name: record.Body}}, nil
	}
	items, findings, err := collectBatch(context.Background(), records, process)
	if err != nil {
		t.Fatalf("collectBatch() error = %v", err)
	}
	if len(items) != 2 || items[0] != "item-first" || items[1] != "item-second" {
		t.Fatalf("collectBatch() items = %v, want both records", items)
	}
	if len(findings) != 2 || findings[0].Name != "first" || findings[1].Name != "second" {
		t.Fatalf("collectBatch() findings = %v, want both records", findings)
	}
}

type pagedEBSClient struct {
	pages  []*elasticbeanstalk.DescribeEnvironmentsOutput
	tokens []string
	calls  int
}

func (m *pagedEBSClient) DescribeEnvironments(_ context.Context, params *elasticbeanstalk.DescribeEnvironmentsInput, _ ...func(*elasticbeanstalk.Options)) (*elasticbeanstalk.DescribeEnvironmentsOutput, error) {
	if m.calls >= len(m.pages) {
		return nil, errors.New("unexpected extra DescribeEnvironments call")
	}
	m.tokens = append(m.tokens, aws.ToString(params.NextToken))
	page := m.pages[m.calls]
	m.calls++
	return page, nil
}

func TestListEBSEnvironmentPaginates(t *testing.T) {
	client := &pagedEBSClient{pages: []*elasticbeanstalk.DescribeEnvironmentsOutput{
		{
			Environments: []ebsTypes.EnvironmentDescription{
				{CNAME: aws.String("first.eu-south-1.elasticbeanstalk.com"), Status: ebsTypes.EnvironmentStatusReady},
			},
			NextToken: aws.String("page2"),
		},
		{
			Environments: []ebsTypes.EnvironmentDescription{
				{CNAME: aws.String("second.eu-south-1.elasticbeanstalk.com"), Status: ebsTypes.EnvironmentStatusReady},
			},
		},
	}}
	got := make(map[string]bool)
	if err := listEBSEnvironment(client, got); err != nil {
		t.Fatalf("listEBSEnvironment() error = %v", err)
	}
	if client.calls != 2 || len(client.tokens) != 2 || client.tokens[0] != "" || client.tokens[1] != "page2" {
		t.Fatalf("DescribeEnvironments calls = %d tokens = %v, want 2 calls with empty then page2", client.calls, client.tokens)
	}
	for _, want := range []string{"first.eu-south-1.elasticbeanstalk.com", "second.eu-south-1.elasticbeanstalk.com"} {
		if !got[want] {
			t.Errorf("listEBSEnvironment() missing %q, got %v", want, got)
		}
	}
}

type fakeRoute53 struct {
	zone    route53Types.HostedZone
	records []route53Types.ResourceRecordSet
	getErr  error
	listErr error
}

func (f *fakeRoute53) ListHostedZones(_ context.Context, _ *route53.ListHostedZonesInput, _ ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error) {
	return &route53.ListHostedZonesOutput{HostedZones: []route53Types.HostedZone{f.zone}}, nil
}

func (f *fakeRoute53) GetHostedZone(_ context.Context, _ *route53.GetHostedZoneInput, _ ...func(*route53.Options)) (*route53.GetHostedZoneOutput, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return &route53.GetHostedZoneOutput{DelegationSet: &route53Types.DelegationSet{NameServers: []string{"ns-1.awsdns-01.com."}}}, nil
}

func (f *fakeRoute53) ListResourceRecordSets(_ context.Context, _ *route53.ListResourceRecordSetsInput, _ ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return &route53.ListResourceRecordSetsOutput{ResourceRecordSets: f.records}, nil
}

func TestListPotentialVulnerableDNSRecord(t *testing.T) {
	zone := route53Types.HostedZone{Id: aws.String("Z1"), Name: aws.String("example.com.")}
	records := []route53Types.ResourceRecordSet{
		{Name: aws.String("www.example.com."), Type: route53Types.RRTypeCname, ResourceRecords: []route53Types.ResourceRecord{
			{Value: aws.String("www.example.com.s3.eu-south-1.amazonaws.com")},
		}},
		{Name: aws.String("dev.example.com."), Type: route53Types.RRTypeNs, ResourceRecords: []route53Types.ResourceRecord{
			{Value: aws.String("ns-3.awsdns-03.org.")},
		}},
	}
	delegation := recordedNS{"example.com.", "dev.example.com.", []string{"ns-3.awsdns-03.org."}}
	errDenied := errors.New("AccessDenied")

	tests := []struct {
		name             string
		getErr, listErr  error
		wantErr          bool
		wantOwnershipErr bool
		wantCNAMEs       []string
		wantNS           []recordedNS
		wantUnknown      []string
	}{
		{
			name:       "ownership read",
			wantCNAMEs: []string{"www.example.com"},
			wantNS:     []recordedNS{{"example.com.", "example.com.", []string{"ns-1.awsdns-01.com."}}, delegation},
		},
		{
			name:             "ownership lookup fails: records still scanned, zone marked",
			getErr:           errDenied,
			wantErr:          true,
			wantOwnershipErr: true,
			wantCNAMEs:       []string{"www.example.com"},
			wantNS:           []recordedNS{delegation},
			wantUnknown:      []string{"example.com."},
		},
		{
			name:    "record listing fails",
			listErr: errDenied,
			wantErr: true,
			wantNS:  []recordedNS{{"example.com.", "example.com.", []string{"ns-1.awsdns-01.com."}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeRoute53{zone: zone, records: records, getErr: tt.getErr, listErr: tt.listErr}
			cnames := map[string]*ExtractedResult{}
			inv := &fakeNSInventory{}

			_, err := listPotentialVulnerableDNSRecord(client, cnames, inv)
			if (err != nil) != tt.wantErr || errors.Is(err, errZoneOwnership) != tt.wantOwnershipErr {
				t.Fatalf("error = %v, want error %v (ownership %v)", err, tt.wantErr, tt.wantOwnershipErr)
			}
			if tt.wantErr && !errors.Is(err, errDenied) {
				t.Errorf("error = %v, want it to wrap %v", err, errDenied)
			}
			if got := slices.Sorted(maps.Keys(cnames)); !slices.Equal(got, tt.wantCNAMEs) {
				t.Errorf("CNAME records = %q, want %q", got, tt.wantCNAMEs)
			}
			if !reflect.DeepEqual(inv.records, tt.wantNS) {
				t.Errorf("NS records = %+v, want %+v", inv.records, tt.wantNS)
			}
			if !slices.Equal(inv.unknown, tt.wantUnknown) {
				t.Errorf("ownership unknown = %q, want %q", inv.unknown, tt.wantUnknown)
			}
		})
	}
}
