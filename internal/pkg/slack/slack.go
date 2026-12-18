package slack

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"subdomain/internal/pkg/nsdelegation"

	slackapi "github.com/slack-go/slack"
)

func SendSlackNotification(channelID string, message string, attachmentTexts ...string) error {
	slackToken := os.Getenv("SLACK_TOKEN")
	slackClient := slackapi.New(slackToken)

	var attachments []slackapi.Attachment
	for _, text := range attachmentTexts {
		attachments = append(attachments, slackapi.Attachment{Text: text})
	}

	_, _, err := slackClient.PostMessage(channelID, slackapi.MsgOptionText(message, true), slackapi.MsgOptionAttachments(attachments...))
	return err
}

// sendNotification is the function used to deliver messages. It is a package
// variable so tests can substitute a fake sender instead of calling Slack.
var sendNotification = SendSlackNotification

// Notification message templates; each takes the org name as its %s argument.
const (
	goodNotificationText = "All DNS records in %s are secure and properly configured."
	badNotificationText  = "Attention: subdomain takeover risks detected in %s."
	canaryNotFoundText   = "Self-test FAILED in %s: the %s canary was not detected, so that check may be broken and its results were not reported."
)

// Section headings of the bad notification, one attachment each, most urgent first.
const (
	unknownZoneTitle   = "🚨 Possible active takeover: a zone that is not in the organization inventory answers for these delegations. Confirm who owns it now (it may also live in an account or subscription the scanner cannot read). Each line shows what the zone serves: IPs outside the organization or a wildcard point to a takeover."
	danglingNSTitle    = "⚠️ Dangling NS delegations: these nameservers do not serve the zone, so anyone can create it on the provider and take the subdomain over. Remove the NS record from the parent zone."
	danglingCNAMETitle = "⚠️ Dangling CNAME records: the pointed resources do not seem to belong to the organization. Remove the dangling records from the hosted zones."
	lameNSTitle        = "⚠️ Lame NS delegations: these nameservers do not serve the zone. They are not AWS or Azure nameservers, so whether anyone can claim the zone depends on who runs them. Check with their operator, or remove the NS record if it is unused."
	misconfiguredTitle = "ℹ️ Misconfigured NS records: these nameserver hostnames do not exist. They cannot be taken over, but the delegation relies on fewer nameservers. Fix the NS record."
)

// NotifyScanResult sends the appropriate Slack notifications for a scan outcome:
//   - a canary was not detected: self-test failure to the debug channel; the
//     results of that check are dropped, the other check is still reported
//   - dangling CNAME records or NS delegation findings were found
//   - otherwise: everything is secure
func NotifyScanResult(org string, channelID string, channelIDDebug string, cnameItems []string, nsFindings []nsdelegation.Finding, cnameCanaryFound, nsCanaryFound bool) error {
	var failed []string
	if !cnameCanaryFound {
		failed, cnameItems = append(failed, "CNAME"), nil
	}
	if !nsCanaryFound {
		failed, nsFindings = append(failed, "NS delegation"), nil
	}
	var errs []error
	if len(failed) > 0 {
		slog.Error("Self-test failed: canary not detected", "checks", failed)
		if err := sendNotification(channelIDDebug, fmt.Sprintf(canaryNotFoundText, org, strings.Join(failed, " and "))); err != nil {
			errs = append(errs, err)
		}
	}
	if sections := reportSections(cnameItems, nsFindings); len(sections) > 0 {
		if err := sendNotification(channelID, fmt.Sprintf(badNotificationText, org), sections...); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	if len(failed) > 0 {
		return errors.Join(errs...)
	}
	if err := sendNotification(channelIDDebug, fmt.Sprintf(goodNotificationText, org)); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// reportSections renders one section per kind of finding, most urgent first,
// skipping empty ones.
func reportSections(cnameItems []string, nsFindings []nsdelegation.Finding) []string {
	byKind := map[nsdelegation.Kind][]string{}
	for _, f := range nsFindings {
		byKind[f.Kind] = append(byKind[f.Kind], f.String())
	}
	var sections []string
	for _, s := range []struct {
		title string
		items []string
	}{
		{unknownZoneTitle, byKind[nsdelegation.KindUnknownZone]},
		{danglingNSTitle, byKind[nsdelegation.KindDangling]},
		{danglingCNAMETitle, cnameItems},
		{lameNSTitle, byKind[nsdelegation.KindLame]},
		{misconfiguredTitle, byKind[nsdelegation.KindMisconfigured]},
	} {
		if len(s.items) > 0 {
			sections = append(sections, s.title+"\n"+FormatBulletList(s.items))
		}
	}
	return sections
}
