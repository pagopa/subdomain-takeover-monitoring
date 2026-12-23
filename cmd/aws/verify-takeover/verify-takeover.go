package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"strings"
	"subdomain/internal/pkg/logger"
	"subdomain/internal/pkg/nsdelegation"
	"subdomain/internal/pkg/selftest"
	"subdomain/internal/pkg/slack"

	"net/url"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk"
	ebsTypes "github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	route53Types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const (
	REGION                             = "eu-south-1"
	S3_RESEARCH_PATTERN                = ".s3."
	ELASTIC_BEANSTALK_RESEARCH_PATTERN = ".elasticbeanstalk."
	AWS_ORG                            = "aws"
)

var VULNERABLE_AWS_RESOURCES []string = []string{"S3", "Elasticbeanstalk"}

type ExtractedResult struct {
	Name            string //images.example.com or test23
	ResourceDNSName string //images.example.com.s3.us-east-1.amazonaws.com or test23.eu-south-1.elasticbeanstalk.com
	Found           bool
	HostedZoneName  string
	HostedZoneId    string
	Type            string //S3, Elasticbeanstalk
}

func HandleRequest(ctx context.Context, event events.SQSEvent) (result string, err error) {
	slackChannelID := os.Getenv("CHANNEL_ID")
	slackChannelIDDebug := os.Getenv("CHANNEL_ID_DEBUG")

	// Create clients in the Lambda's own account for the self-test canary.
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to load AWS config: %w", err)
	}
	r53OwnClient := route53.NewFromConfig(cfg)
	s3OwnClient := s3.NewFromConfig(cfg, func(o *s3.Options) { o.Region = REGION })

	// Create the canary before scanning so the scan detects it like any other
	// dangling record. Teardown is deferred so the resources are always removed.
	canary, err := selftest.SetupDanglingCNAME(ctx, r53OwnClient, s3OwnClient, REGION)
	defer func() {
		if terr := canary.Teardown(ctx, r53OwnClient, s3OwnClient); terr != nil {
			slog.Error("canary teardown failed", "Error", terr.Error())
			if err == nil {
				err = fmt.Errorf("canary teardown failed: %w", terr)
			}
		}
	}()
	if err != nil {
		return "", fmt.Errorf("canary setup failed: %w", err)
	}

	vulnerableItemsOrg, nsFindings, err := collectBatch(ctx, event.Records, processMessage)
	if err != nil {
		return "", err
	}
	slog.Info("Subdomain takeover monitoring tool has correctly verified all AWS accounts belonging to organization.")

	// Separate the real findings from the canaries planted for the self-test.
	realItems, cnameCanaryFound := canary.Split(vulnerableItemsOrg)
	realNSFindings, nsCanaryFound := canary.SplitNS(nsFindings)

	if err = slack.NotifyScanResult(AWS_ORG, slackChannelID, slackChannelIDDebug, realItems, realNSFindings, cnameCanaryFound, nsCanaryFound); err != nil {
		return "", fmt.Errorf("slack notification failed %v ", err)
	}

	slog.Debug("Subdomain takeover monitoring tool sent the result of execution via Slack.")

	return "Execution completed successfully", nil
}

func main() {
	logger.SetLogger()
	slog.Debug("Starting Lambda...")
	lambda.Start(HandleRequest)
}

func processMessage(ctx context.Context, record events.SQSMessage) ([]string, []nsdelegation.Finding, error) {
	accounts := new([]types.Account)
	err := json.Unmarshal([]byte(record.Body), accounts)
	if err != nil {
		return nil, nil, err
	}
	var vulnerableItemsOrg []string
	// NS records of every account go in one inventory, so a delegation to a zone
	// hosted in another account of the organization is not reported.
	nsInventory := nsdelegation.NewInventory()
	for _, account := range *accounts {
		vulnerableItemAccount, accountDNSRecord, err := processAccount(&account, nsInventory)
		if err != nil {
			//It does not return because the tool continue with other accounts.
			slog.Error("Error in processing the account....", "Error", err.Error())
		}
		vulnerableItemsOrg = append(vulnerableItemsOrg, vulnerableItemAccount...)
		slog.Info("Listing DNS Record for each account...", "Account: ", account.Name, "DNS Records: ", accountDNSRecord)
	}
	return vulnerableItemsOrg, nsInventory.Check(ctx, nsdelegation.AWSNameServers), nil
}

// collectBatch processes every SQS record and accumulates the results instead
// of retaining only the last message's findings.
func collectBatch(ctx context.Context, records []events.SQSMessage, process func(context.Context, events.SQSMessage) ([]string, []nsdelegation.Finding, error)) ([]string, []nsdelegation.Finding, error) {
	var items []string
	var findings []nsdelegation.Finding
	for _, record := range records {
		recordItems, recordFindings, err := process(ctx, record)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, recordItems...)
		findings = append(findings, recordFindings...)
	}
	return items, findings, nil
}

// processAccount scans one account for dangling CNAME records and adds its NS
// records to nsInventory. When only some zone ownership lookups fail, it returns
// the scan results together with an error wrapping errZoneOwnership.
func processAccount(account *types.Account, nsInventory *nsdelegation.Inventory) ([]string, map[string]*route53.ListResourceRecordSetsOutput, error) {
	//Create clients for r53, s3, ebs queries
	r53Client, s3Client, ebsClient, err := createClients(account.Id)
	if err != nil {
		return nil, nil, err
	}
	slog.Debug("Clients created")
	DNSZonesPoitingToAWSResource := make(map[string]*ExtractedResult)
	AWSResources := make(map[string]bool)

	//List potential vulnerable CNAME record belonging to the account read from the queue
	accountDNSRecord, err := listPotentialVulnerableDNSRecord(r53Client, DNSZonesPoitingToAWSResource, nsInventory)
	if err != nil && !errors.Is(err, errZoneOwnership) {
		return nil, nil, err
	}
	// A zone ownership error only affects the NS check: finish the CNAME scan
	// and return it with the results.
	ownershipErr := err
	slog.Debug("Listed potential vulnerable CNAME record")

	//List S3 buckets belonging to the assumed account
	err = listS3Buckets(s3Client, AWSResources)
	if err != nil {
		return nil, nil, err
	}
	slog.Debug("Listed account's S3")
	//List EBS environments belonging to the assumed account
	err = listEBSEnvironment(ebsClient, AWSResources)
	if err != nil {
		return nil, nil, err
	}
	// Strip CR/LF from user-provided account fields to prevent log injection.
	safeAccountName := strings.ReplaceAll(strings.ReplaceAll(*account.Name, "\n", ""), "\r", "")
	safeAccountID := strings.ReplaceAll(strings.ReplaceAll(*account.Id, "\n", ""), "\r", "")
	slog.Debug("Resources vulnerable to subdomain takeover for account", "name", safeAccountName, "id", safeAccountID)
	slog.Debug("Listed account's EBS")

	//Verify takeover
	vulnerableAWSResources, vulnerableItems := verifyTakeover(DNSZonesPoitingToAWSResource, AWSResources)

	if len(vulnerableAWSResources) > 0 {
		jsonResult, _ := json.Marshal(vulnerableAWSResources)
		slog.Debug(string(jsonResult))
	}

	return vulnerableItems, accountDNSRecord, ownershipErr
}

func createClients(accountID *string) (*route53.Client, *s3.Client, *elasticbeanstalk.Client, error) {
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		return nil, nil, nil, err
	}
	roleArnOsEnv := os.Getenv("PRODSEC_READONLY_ROLE")
	roleArn := fmt.Sprintf(roleArnOsEnv, *accountID)
	stsClient := *sts.NewFromConfig(cfg)
	roleSessionName := os.Getenv("LIST_ACCOUNTS_ROLE_SESSION_NAME")
	assumeRoleOutput, err := stsClient.AssumeRole(context.TODO(), &sts.AssumeRoleInput{
		RoleArn:         aws.String(roleArn),
		RoleSessionName: aws.String(roleSessionName),
		DurationSeconds: aws.Int32(900)})
	if err != nil {
		return nil, nil, nil, err
	}
	r53Client := route53.NewFromConfig(cfg, func(o *route53.Options) {
		o.Credentials = credentials.NewStaticCredentialsProvider(
			*assumeRoleOutput.Credentials.AccessKeyId,
			*assumeRoleOutput.Credentials.SecretAccessKey,
			*assumeRoleOutput.Credentials.SessionToken,
		)
	})
	s3Client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.Credentials = credentials.NewStaticCredentialsProvider(
			*assumeRoleOutput.Credentials.AccessKeyId,
			*assumeRoleOutput.Credentials.SecretAccessKey,
			*assumeRoleOutput.Credentials.SessionToken,
		)
	})
	ebsClient := elasticbeanstalk.NewFromConfig(cfg, func(o *elasticbeanstalk.Options) {
		o.Credentials = credentials.NewStaticCredentialsProvider(
			*assumeRoleOutput.Credentials.AccessKeyId,
			*assumeRoleOutput.Credentials.SecretAccessKey,
			*assumeRoleOutput.Credentials.SessionToken,
		)
	})

	return r53Client, s3Client, ebsClient, nil
}

// errZoneOwnership marks errors reading the nameservers Route53 assigned to a
// hosted zone. They only make the NS check incomplete: the zone's records are
// still scanned.
var errZoneOwnership = errors.New("cannot read hosted zone nameservers")

// route53API is the subset of the Route53 client used to read hosted zones,
// defined here so it can be mocked in tests.
type route53API interface {
	ListHostedZones(ctx context.Context, params *route53.ListHostedZonesInput, optFns ...func(*route53.Options)) (*route53.ListHostedZonesOutput, error)
	GetHostedZone(ctx context.Context, params *route53.GetHostedZoneInput, optFns ...func(*route53.Options)) (*route53.GetHostedZoneOutput, error)
	ListResourceRecordSets(ctx context.Context, params *route53.ListResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ListResourceRecordSetsOutput, error)
}

// zoneInventory is the subset of nsdelegation.Inventory filled while listing
// hosted zones, defined here so it can be mocked in tests.
type zoneInventory interface {
	nsRecordAdder
	MarkOwnershipUnknown(zone string)
}

// listPotentialVulnerableDNSRecord lists the record sets of every hosted zone,
// collecting CNAME records into DNSZonesPoitingToAWSResource and NS records into
// nsInventory. If the nameservers of some zones cannot be read, it still lists
// every record and returns them with an error wrapping errZoneOwnership.
func listPotentialVulnerableDNSRecord(r53Client route53API, DNSZonesPoitingToAWSResource map[string]*ExtractedResult, nsInventory zoneInventory) (map[string]*route53.ListResourceRecordSetsOutput, error) {
	//Pagination ok
	pagination := true
	var nextMarker *string
	var resultDNS []route53Types.HostedZone
	mapDNSZones := make(map[string]*route53.ListResourceRecordSetsOutput)
	for pagination {
		tempRes, err := r53Client.ListHostedZones(context.TODO(), &route53.ListHostedZonesInput{Marker: nextMarker})
		if err != nil {
			return nil, err
		}
		pagination = tempRes.IsTruncated
		nextMarker = tempRes.NextMarker
		resultDNS = append(resultDNS, tempRes.HostedZones...)
	}
	//Pagination
	var ownershipErrs []error
	for _, hostedZone := range resultDNS {
		if isPublicZone(hostedZone) {
			zoneResp, err := r53Client.GetHostedZone(context.TODO(), &route53.GetHostedZoneInput{Id: hostedZone.Id})
			if err != nil {
				if hostedZone.Name != nil {
					nsInventory.MarkOwnershipUnknown(*hostedZone.Name)
				}
				ownershipErrs = append(ownershipErrs, fmt.Errorf("%w: zone %s: %w", errZoneOwnership, aws.ToString(hostedZone.Id), err))
			} else {
				addZoneDelegationSet(hostedZone, zoneResp.DelegationSet, nsInventory)
			}
		}
		pagination = true
		nextMarker = nil
		// The next page starts at NextRecordName/Type; NextRecordIdentifier is only
		// set for weighted, latency, failover, ... record sets.
		var nextName *string
		var nextType route53Types.RRType
		for pagination {
			tmpExtractedResultAWSResources := make(map[string]*ExtractedResult)
			recordSests, err := r53Client.ListResourceRecordSets(context.TODO(), &route53.ListResourceRecordSetsInput{
				HostedZoneId:          hostedZone.Id,
				StartRecordName:       nextName,
				StartRecordType:       nextType,
				StartRecordIdentifier: nextMarker,
			})
			if err != nil {
				return nil, err
			}
			mapDNSZones[*hostedZone.Name] = recordSests
			pagination = recordSests.IsTruncated
			nextName = recordSests.NextRecordName
			nextType = recordSests.NextRecordType
			nextMarker = recordSests.NextRecordIdentifier
			tmpExtractedResultAWSResources = extractCNAMERecords(recordSests, hostedZone)
			maps.Copy(DNSZonesPoitingToAWSResource, tmpExtractedResultAWSResources)
			extractNSRecords(recordSests, hostedZone, nsInventory)
		}
	}
	return mapDNSZones, errors.Join(ownershipErrs...)
}

func checkPresenceAwsResource(record *route53Types.ResourceRecordSet, hostedZone route53Types.HostedZone, AWSResourceOutput map[string]*ExtractedResult) {
	tmpExtractedResult := &ExtractedResult{ResourceDNSName: "", Found: false, Name: "", Type: ""}
	// CNAME values have no scheme, so prepend "//" (when absent) to make url.Parse
	// populate Host instead of dumping the whole value into Path.
	parseValue := strings.TrimSpace(*record.ResourceRecords[0].Value)
	if !strings.Contains(parseValue, "://") {
		parseValue = "//" + parseValue
	}
	u, _ := url.Parse(parseValue)
	tmpExtractedResult.ResourceDNSName = strings.TrimRight(strings.ToLower(u.Host), ".")
	tmpExtractedResult.Found = true
	tmpExtractedResult.Name = strings.ToLower(strings.TrimRight(strings.TrimSpace(*record.Name), "."))
	tmpExtractedResult.HostedZoneName = *hostedZone.Name
	tmpExtractedResult.HostedZoneId = *hostedZone.Id
	if strings.Contains(*record.ResourceRecords[0].Value, S3_RESEARCH_PATTERN) {
		tmpExtractedResult.Type = VULNERABLE_AWS_RESOURCES[0] //S3
		AWSResourceOutput[tmpExtractedResult.Name] = tmpExtractedResult
	} else if strings.Contains(*record.ResourceRecords[0].Value, ELASTIC_BEANSTALK_RESEARCH_PATTERN) {
		tmpExtractedResult.Type = VULNERABLE_AWS_RESOURCES[1] //Elasticbeanstalk
		AWSResourceOutput[tmpExtractedResult.ResourceDNSName] = tmpExtractedResult
	}
}

func extractCNAMERecords(recordSetsOutput *route53.ListResourceRecordSetsOutput, hostedZone route53Types.HostedZone) map[string]*ExtractedResult {
	possibleDanglingRecord := make(map[string]*ExtractedResult)
	for _, record := range recordSetsOutput.ResourceRecordSets {
		//Check only CNAME records
		if record.Type == route53Types.RRTypeCname {
			//Check whether DNS record point to a S3 bucket o EBS env
			if strings.Contains(*record.ResourceRecords[0].Value, S3_RESEARCH_PATTERN) || strings.Contains(*record.ResourceRecords[0].Value, ELASTIC_BEANSTALK_RESEARCH_PATTERN) {
				checkPresenceAwsResource(&record, hostedZone, possibleDanglingRecord)
			}
		}
	}
	return possibleDanglingRecord
}

// nsRecordAdder is the subset of nsdelegation.Inventory used to collect NS
// records, defined here so it can be mocked in tests.
type nsRecordAdder interface {
	AddNSRecord(zone, recordName string, nameServers []string)
	AddApexNSRecord(zone string, nameServers []string)
}

func isPublicZone(hostedZone route53Types.HostedZone) bool {
	return hostedZone.Config == nil || !hostedZone.Config.PrivateZone
}

// addZoneDelegationSet records the nameservers Route53 actually assigned to a
// hosted zone, rather than trusting the editable apex NS record set.
func addZoneDelegationSet(hostedZone route53Types.HostedZone, delegationSet *route53Types.DelegationSet, nsInventory nsRecordAdder) {
	if !isPublicZone(hostedZone) || hostedZone.Name == nil || delegationSet == nil {
		return
	}
	if len(delegationSet.NameServers) > 0 {
		nsInventory.AddNSRecord(*hostedZone.Name, *hostedZone.Name, delegationSet.NameServers)
	}
}

// extractNSRecords adds the NS record sets of a public hosted zone to the
// inventory: delegations (record name below the zone apex), and the apex set as
// servers to probe only. Zone ownership comes from GetHostedZone.DelegationSet,
// since the apex record is editable.
func extractNSRecords(recordSetsOutput *route53.ListResourceRecordSetsOutput, hostedZone route53Types.HostedZone, nsInventory nsRecordAdder) {
	if !isPublicZone(hostedZone) || hostedZone.Name == nil {
		return
	}
	zone := strings.TrimSuffix(*hostedZone.Name, ".")
	for _, record := range recordSetsOutput.ResourceRecordSets {
		if record.Type != route53Types.RRTypeNs || record.Name == nil {
			continue
		}
		var nameServers []string
		for _, rr := range record.ResourceRecords {
			nameServers = append(nameServers, *rr.Value)
		}
		if strings.EqualFold(strings.TrimSuffix(*record.Name, "."), zone) {
			nsInventory.AddApexNSRecord(*hostedZone.Name, nameServers)
			continue
		}
		nsInventory.AddNSRecord(*hostedZone.Name, *record.Name, nameServers)
	}
}

func listS3Buckets(s3Client *s3.Client, AWSResources map[string]bool) error {
	//Pagination
	p := s3.NewListBucketsPaginator(s3Client, &s3.ListBucketsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(context.TODO())
		if err != nil {
			return err
		}
		for _, bucket := range page.Buckets {
			AWSResources[strings.ToLower(*bucket.Name)] = true
		}
	}
	return nil
}

// ebsDescribeEnvironmentsAPI is the subset of the Elastic Beanstalk client used
// to list environments, defined here so it can be mocked in tests.
type ebsDescribeEnvironmentsAPI interface {
	DescribeEnvironments(ctx context.Context, params *elasticbeanstalk.DescribeEnvironmentsInput, optFns ...func(*elasticbeanstalk.Options)) (*elasticbeanstalk.DescribeEnvironmentsOutput, error)
}

func listEBSEnvironment(ebsClient ebsDescribeEnvironmentsAPI, AWSResources map[string]bool) error {
	//Pagination
	pagination := true
	var nextMarker *string
	var environments []ebsTypes.EnvironmentDescription
	for pagination {
		tempEnv, err := ebsClient.DescribeEnvironments(context.TODO(), &elasticbeanstalk.DescribeEnvironmentsInput{NextToken: nextMarker})
		if err != nil {
			return err
		}
		environments = append(environments, tempEnv.Environments...)
		pagination = tempEnv.NextToken != nil
		nextMarker = tempEnv.NextToken
	}
	for _, environment := range environments {
		if environment.CNAME != nil && environment.Status != ebsTypes.EnvironmentStatusTerminated {
			AWSResources[strings.ToLower(*environment.CNAME)] = true
		}
	}
	return nil
}

func verifyTakeover(DNSZonesPoitingToAWSResource map[string]*ExtractedResult, AWSResources map[string]bool) ([]*ExtractedResult, []string) {
	var subdomainTakeover []*ExtractedResult
	var vulnerableItems []string
	for key, value := range DNSZonesPoitingToAWSResource {
		_, found := AWSResources[key]
		if !found {
			subdomainTakeover = append(subdomainTakeover, value)
			vulnerableItems = append(vulnerableItems, value.Name+" -> "+value.ResourceDNSName)
		}
	}
	return subdomainTakeover, vulnerableItems
}
