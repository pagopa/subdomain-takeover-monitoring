package selftest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"subdomain/internal/pkg/nsdelegation"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	route53Types "github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3Types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// AWSCanary holds the disposable AWS resources created for one self-test run.
type AWSCanary struct {
	DNSZone      string // e.g. "ab12cd34ef56.net"
	BucketName   string // e.g. "subdomain.ab12cd34ef56.net"
	HostedZoneID string // populated after the hosted zone is created
}

// NSRecord returns the name of the canary's lame NS delegation.
func (c AWSCanary) NSRecord() string {
	return nsCanaryLabel + "." + c.DNSZone
}

// Split separates the real dangling CNAME records from the canary among the
// scan results. found reports whether the CNAME canary was detected.
func (c AWSCanary) Split(items []string) (real []string, found bool) {
	return splitCNAME(items, c.DNSZone)
}

// SplitNS separates the real NS delegation findings from the canary ones.
// found reports whether the NS canary was detected as dangling.
func (c AWSCanary) SplitNS(findings []nsdelegation.Finding) (real []nsdelegation.Finding, found bool) {
	return splitNS(findings, c.DNSZone, c.NSRecord())
}

// generateAWSNames returns a random DNS zone and the bucket name derived from it.
func generateAWSNames() (dnsZone string, bucketName string, err error) {
	hexStr, err := randomHex(6)
	if err != nil {
		return "", "", err
	}
	dnsZone = hexStr + ".net"
	bucketName = "subdomain." + dnsZone
	return dnsZone, bucketName, nil
}

// SetupDanglingCNAME creates a hosted zone, an S3 bucket and a CNAME pointing
// to the bucket, then deletes the bucket so the record becomes dangling. It also
// adds a lame NS delegation (see nsCanaryLabel) for the NS delegation check.
func SetupDanglingCNAME(ctx context.Context, r53Client *route53.Client, s3Client *s3.Client, region string) (AWSCanary, error) {
	dnsZone, bucketName, err := generateAWSNames()
	if err != nil {
		return AWSCanary{}, err
	}
	canary := AWSCanary{DNSZone: dnsZone, BucketName: bucketName}

	callerRef, err := randomHex(6)
	if err != nil {
		return canary, err
	}

	zoneResp, err := r53Client.CreateHostedZone(ctx, &route53.CreateHostedZoneInput{
		Name:            aws.String(canary.DNSZone),
		CallerReference: aws.String(callerRef),
	})
	if err != nil {
		return canary, fmt.Errorf("setupDanglingCNAME: create hosted zone failed: %w", err)
	}
	canary.HostedZoneID = *zoneResp.HostedZone.Id

	_, err = s3Client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket: aws.String(canary.BucketName),
		CreateBucketConfiguration: &s3Types.CreateBucketConfiguration{
			LocationConstraint: s3Types.BucketLocationConstraint(region),
		},
	})
	if err != nil {
		return canary, fmt.Errorf("setupDanglingCNAME: create bucket failed: %w", err)
	}

	bucketFQDN := fmt.Sprintf("%s.s3.%s.amazonaws.com", canary.BucketName, region)
	_, err = r53Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(canary.HostedZoneID),
		ChangeBatch: &route53Types.ChangeBatch{
			Changes: []route53Types.Change{
				{
					Action: route53Types.ChangeActionCreate,
					ResourceRecordSet: &route53Types.ResourceRecordSet{
						Name: aws.String(canary.BucketName),
						Type: route53Types.RRTypeCname,
						TTL:  aws.Int64(300),
						ResourceRecords: []route53Types.ResourceRecord{
							{Value: aws.String(bucketFQDN)},
						},
					},
				},
			},
		},
	})
	if err != nil {
		return canary, fmt.Errorf("setupDanglingCNAME: create CNAME record failed: %w", err)
	}

	var nameServers []route53Types.ResourceRecord
	for _, ns := range zoneResp.DelegationSet.NameServers {
		nameServers = append(nameServers, route53Types.ResourceRecord{Value: aws.String(ns)})
	}
	_, err = r53Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(canary.HostedZoneID),
		ChangeBatch: &route53Types.ChangeBatch{
			Changes: []route53Types.Change{
				{
					Action: route53Types.ChangeActionCreate,
					ResourceRecordSet: &route53Types.ResourceRecordSet{
						Name:            aws.String(canary.NSRecord()),
						Type:            route53Types.RRTypeNs,
						TTL:             aws.Int64(300),
						ResourceRecords: nameServers,
					},
				},
			},
		},
	})
	if err != nil {
		// The CNAME self-test and scan must still run; the missing NS canary
		// makes the NS self-test fail on its own.
		slog.Error("setupDanglingCNAME: create NS record failed", "error", err)
	}

	// Delete the bucket so the CNAME is left dangling.
	if err = deleteBucket(ctx, s3Client, canary.BucketName); err != nil {
		return canary, fmt.Errorf("setupDanglingCNAME: delete bucket failed: %w", err)
	}

	return canary, nil
}

// Teardown removes every resource created for the canary. It returns the first
// error encountered so the caller can decide how to handle a failed cleanup.
func (c AWSCanary) Teardown(ctx context.Context, r53Client *route53.Client, s3Client *s3.Client) error {
	if c.HostedZoneID != "" {
		records, err := r53Client.ListResourceRecordSets(ctx, &route53.ListResourceRecordSetsInput{
			HostedZoneId: aws.String(c.HostedZoneID),
		})
		if err != nil {
			return fmt.Errorf("teardown: list resource record sets failed: %w", err)
		}

		changes := c.teardownChanges(records.ResourceRecordSets)
		if len(changes) > 0 {
			_, err = r53Client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
				HostedZoneId: aws.String(c.HostedZoneID),
				ChangeBatch:  &route53Types.ChangeBatch{Changes: changes},
			})
			if err != nil {
				return fmt.Errorf("teardown: change resource record sets failed: %w", err)
			}
		}

		_, err = r53Client.DeleteHostedZone(ctx, &route53.DeleteHostedZoneInput{
			Id: aws.String(c.HostedZoneID),
		})
		if err != nil {
			return fmt.Errorf("teardown: delete hosted zone failed: %w", err)
		}
	}

	// The bucket is intentionally deleted during setup to create the dangling
	// state, so a NoSuchBucket error here is expected on the happy path.
	err := deleteBucket(ctx, s3Client, c.BucketName)
	if err != nil && !isNoSuchBucket(err) {
		return fmt.Errorf("teardown: delete bucket failed: %w", err)
	}

	return nil
}

// teardownChanges returns the deletions needed before the canary zone can be
// deleted: Route53 rejects deleting a hosted zone until only its auto-managed
// apex NS and SOA records remain, so every other record (including the NS
// canary delegation) is deleted.
func (c AWSCanary) teardownChanges(records []route53Types.ResourceRecordSet) []route53Types.Change {
	var changes []route53Types.Change
	for _, rec := range records {
		isApex := strings.TrimSuffix(aws.ToString(rec.Name), ".") == c.DNSZone
		if rec.Type == route53Types.RRTypeSoa || (rec.Type == route53Types.RRTypeNs && isApex) {
			continue
		}
		changes = append(changes, route53Types.Change{
			Action:            route53Types.ChangeActionDelete,
			ResourceRecordSet: &rec,
		})
	}
	return changes
}

func deleteBucket(ctx context.Context, s3Client *s3.Client, bucketName string) error {
	if err := emptyBucket(ctx, s3Client, bucketName); err != nil {
		return err
	}
	_, err := s3Client.DeleteBucket(ctx, &s3.DeleteBucketInput{
		Bucket: aws.String(bucketName),
	})
	return err
}

// isNoSuchBucket reports whether err is an S3 "NoSuchBucket" API error. S3 does
// not reliably return the typed *s3Types.NoSuchBucket, so match on the error code.
func isNoSuchBucket(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchBucket"
}

func emptyBucket(ctx context.Context, s3Client *s3.Client, bucketName string) error {
	paginator := s3.NewListObjectsV2Paginator(s3Client, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucketName),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			// The bucket may already be gone, so there is nothing to empty.
			if isNoSuchBucket(err) {
				return nil
			}
			return fmt.Errorf("emptyBucket: list objects failed: %w", err)
		}
		if len(page.Contents) == 0 {
			break
		}
		var ids []s3Types.ObjectIdentifier
		for _, obj := range page.Contents {
			ids = append(ids, s3Types.ObjectIdentifier{Key: obj.Key})
		}
		_, err = s3Client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(bucketName),
			Delete: &s3Types.Delete{Objects: ids},
		})
		if err != nil {
			return fmt.Errorf("emptyBucket: delete objects failed: %w", err)
		}
	}
	return nil
}
