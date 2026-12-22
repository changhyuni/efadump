// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const Usage = "Usage: efadump explain security-groups --interfaces FILE [--require-self-rules] [--json] < groups.json\n" +
	"       efadump explain security-groups --instances ID,ID [--show-ids] [--require-self-rules] [--json]  (read-only AWS CLI v2)\n"

// Read only the fields needed from the two EC2 Describe responses. Never
// include IDs, addresses, descriptions, file paths or input text in errors.
type groupRef struct {
	ID string `json:"GroupId"`
}

type ec2Interface struct {
	ID            string `json:"NetworkInterfaceId"`
	InterfaceType string
	Attachment    struct {
		Instance string `json:"InstanceId"`
		Status   string
	}
	Groups []groupRef
}

type ec2Permission struct {
	Protocol string     `json:"IpProtocol"`
	Groups   []groupRef `json:"UserIdGroupPairs"`
}

type ec2Group struct {
	ID      string          `json:"GroupId"`
	Ingress []ec2Permission `json:"IpPermissions"`
	Egress  []ec2Permission `json:"IpPermissionsEgress"`
}

type groupRules struct {
	ID      string `json:"group_id,omitempty"`
	Index   int    `json:"index"`
	Ingress bool   `json:"self_ingress"`
	Egress  bool   `json:"self_egress"`
}

type groupGap struct {
	IDs        []string     `json:"interface_ids,omitempty"`
	Interfaces [2]int       `json:"interface_indices"`
	Shared     []groupRules `json:"shared_groups"`
}

type groupReport struct {
	Format     string    `json:"format"`
	Interfaces int       `json:"efa_interfaces"`
	Pairs      int       `json:"interface_pairs"`
	Covered    int       `json:"covered_pairs"`
	FirstGap   *groupGap `json:"first_gap,omitempty"`
	Finding    string    `json:"finding"`
	Check      string    `json:"check"`
}

const maxEC2Bytes = 8 << 20

func readEC2Snapshot(src io.Reader, target any) error {
	raw, err := io.ReadAll(io.LimitReader(src, maxEC2Bytes+1))
	if err != nil || len(raw) > maxEC2Bytes || json.Unmarshal(raw, target) != nil {
		return errors.New("expected a single EC2 JSON response of at most 8 MiB")
	}
	return nil
}

func selfAllowed(id string, rules []ec2Permission) (bool, error) {
	if rules == nil {
		return false, errors.New("missing security group permissions, use both full rule arrays")
	}
	found := false
	for _, rule := range rules {
		if rule.Protocol == "" {
			return false, errors.New("missing IpProtocol in security group permission")
		}
		for _, ref := range rule.Groups {
			if ref.ID == "" {
				return false, errors.New("missing GroupId in security group permission")
			}
			if rule.Protocol == "-1" && id == ref.ID {
				found = true
			}
		}
	}
	return found, nil
}

func readGroupRules(in io.Reader) (map[string]groupRules, error) {
	var doc struct {
		SecurityGroups []ec2Group
		NextToken      string
	}
	if err := readEC2Snapshot(in, &doc); err != nil {
		return nil, err
	}
	if len(doc.SecurityGroups) == 0 || doc.NextToken != "" {
		return nil, errors.New("expected a complete describe-security-groups response")
	}
	rules := make(map[string]groupRules)
	for i, g := range doc.SecurityGroups {
		if _, ok := rules[g.ID]; ok || g.ID == "" {
			return nil, errors.New("duplicate or missing security group ID")
		}
		ingress, err := selfAllowed(g.ID, g.Ingress)
		if err != nil {
			return nil, err
		}
		egress, err := selfAllowed(g.ID, g.Egress)
		if err != nil {
			return nil, err
		}
		rules[g.ID] = groupRules{Index: i, Ingress: ingress, Egress: egress}
	}
	return rules, nil
}

var errWorkerCount = errors.New("select EFA interfaces attached to exactly two distinct workers")

type efaAttachments struct {
	interfaces []ec2Interface
	workers    [2][]int
	instances  []string
	groups     map[string]bool
}

func readAttachments(interfaces io.Reader) (*efaAttachments, error) {
	var doc struct {
		NetworkInterfaces []ec2Interface
		NextToken         string
	}
	if err := readEC2Snapshot(interfaces, &doc); err != nil {
		return nil, err
	}
	if len(doc.NetworkInterfaces) == 0 || doc.NextToken != "" {
		return nil, errors.New("expected a complete describe-network-interfaces response")
	}
	a := &efaAttachments{interfaces: doc.NetworkInterfaces, groups: make(map[string]bool)}
	seen := map[string]bool{}
	for i, n := range doc.NetworkInterfaces {
		if n.InterfaceType == "" {
			return nil, errors.New("missing InterfaceType in network interface data")
		}
		if n.InterfaceType != "efa" && n.InterfaceType != "efa-only" {
			continue
		}
		if n.ID == "" || seen[n.ID] || n.Attachment.Instance == "" || (n.Attachment.Status != "" && n.Attachment.Status != "attached") || len(n.Groups) == 0 {
			return nil, errors.New("expected distinct, attached EFA interfaces with instance and group IDs")
		}
		seen[n.ID] = true
		if len(seen) > 256 || len(n.Groups) > 16 {
			return nil, errors.New("limit input to 256 EFA interfaces and 16 groups per interface")
		}
		worker := slices.Index(a.instances, n.Attachment.Instance)
		if worker < 0 {
			if len(a.instances) == 2 {
				return nil, errWorkerCount
			}
			worker = len(a.instances)
			a.instances = append(a.instances, n.Attachment.Instance)
		}
		a.workers[worker] = append(a.workers[worker], i)
		for k, g := range n.Groups {
			if g.ID == "" || slices.Contains(n.Groups[:k], g) {
				return nil, errors.New("missing or duplicate security group ID on an EFA attachment")
			}
			a.groups[g.ID] = true
		}
	}
	if len(a.instances) != 2 {
		return nil, errWorkerCount
	}
	return a, nil
}

func checkGroups(interfaces, groups io.Reader) (*groupReport, error) {
	a, err := readAttachments(interfaces)
	if err != nil {
		return nil, err
	}
	return a.check(groups, false)
}

func (a *efaAttachments) check(groups io.Reader, showIDs bool) (*groupReport, error) {
	rules, err := readGroupRules(groups)
	if err != nil {
		return nil, err
	}
	for id := range a.groups {
		rule, ok := rules[id]
		if !ok {
			return nil, errors.New("include every attached EFA security group in the snapshot")
		}
		if showIDs {
			rule.ID = id
			rules[id] = rule
		}
	}
	// Keep array indices so the operator can inspect the first gap locally.
	report := &groupReport{Format: "efadump/security-groups/1", Interfaces: len(a.workers[0]) + len(a.workers[1])}
	for _, i := range a.workers[0] {
		for _, j := range a.workers[1] {
			report.Pairs++
			shared := sharedRules(a.interfaces[i], a.interfaces[j], rules)
			if slices.ContainsFunc(shared, func(g groupRules) bool { return g.Ingress && g.Egress }) {
				report.Covered++
			} else if report.FirstGap == nil {
				report.FirstGap = &groupGap{Interfaces: [2]int{i, j}, Shared: shared}
				if showIDs {
					report.FirstGap.IDs = []string{a.interfaces[i].ID, a.interfaces[j].ID}
				}
			}
		}
	}
	report.conclude()
	return report, nil
}

func sharedRules(a, b ec2Interface, rules map[string]groupRules) []groupRules {
	shared := []groupRules{}
	for _, g := range a.Groups {
		if slices.Contains(b.Groups, g) {
			shared = append(shared, rules[g.ID])
		}
	}
	return shared
}

func (r *groupReport) conclude() {
	if r.FirstGap == nil {
		r.Finding = "self_rules_present"
		r.Check = "Verify peer health and repeat the two-worker transfer. These rules alone do not confirm delivery."
		return
	}
	if len(r.FirstGap.Shared) == 0 {
		r.Finding = "no_shared_group"
		r.Check = "Review both EFA attachments for a common workload security group with all-traffic self rules in both directions."
		return
	}
	var ingress, egress bool
	for _, g := range r.FirstGap.Shared {
		ingress = ingress || g.Ingress
		egress = egress || g.Egress
	}
	switch {
	case ingress && egress:
		r.Finding = "split_self_rules"
	case ingress:
		r.Finding = "missing_self_egress"
	case egress:
		r.Finding = "missing_self_ingress"
	default:
		r.Finding = "missing_self_rules"
	}
	r.Check = "Review the first uncovered pair. Use one shared workload group with all traffic from itself and to itself. Recheck fresh snapshots and retest."
}

// Explain checks rules shared by the selected EFA interfaces.
func Explain(ctx context.Context, args []string, in io.Reader, dst, log io.Writer) error {
	fs := flag.NewFlagSet("explain security-groups", flag.ContinueOnError)
	fs.SetOutput(log)
	fs.Usage = func() { fmt.Fprint(log, Usage) }
	require := fs.Bool("require-self-rules", false, "fail after reporting any uncovered pair")
	showIDs := fs.Bool("show-ids", false, "show resource IDs for the first gap with --instances")
	instances := fs.String("instances", "", "two EC2 instance IDs separated by a comma")
	path := fs.String("interfaces", "", "describe-network-interfaces JSON for two workers")
	asJSON := fs.Bool("json", false, "print one JSON object")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (*path == "") == (*instances == "") || *path == "-" || (*showIDs && *instances == "") {
		return errors.New(strings.TrimSpace(Usage))
	}
	var r *groupReport
	var err error
	if *instances != "" {
		r, err = lookupGroups(ctx, *instances, *showIDs)
	} else {
		f, openErr := os.Open(*path)
		if openErr != nil {
			return errors.New("cannot open network interface snapshot")
		}
		defer f.Close()
		r, err = checkGroups(f, in)
	}
	if err != nil {
		return err
	}
	if err := r.write(dst, *asJSON); err != nil {
		return err
	}
	if *require && r.Covered != r.Pairs {
		return errors.New("one or more EFA interface pairs lack the required self rules")
	}
	return nil
}

func (r *groupReport) write(dst io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(dst).Encode(r)
	}
	var text strings.Builder
	fmt.Fprintf(&text, "efa_interfaces=%d covered_pairs=%d/%d\n", r.Interfaces, r.Covered, r.Pairs)
	if gap := r.FirstGap; gap != nil {
		fmt.Fprintf(&text, "  first gap  NetworkInterfaces[%d] and NetworkInterfaces[%d]\n", gap.Interfaces[0], gap.Interfaces[1])
		if len(gap.IDs) > 0 {
			fmt.Fprintf(&text, "  interfaces=%s\n", strings.Join(gap.IDs, ","))
		}
		for _, rule := range gap.Shared {
			fmt.Fprintf(&text, "  SecurityGroups[%d] self_ingress=%t self_egress=%t", rule.Index, rule.Ingress, rule.Egress)
			if rule.ID != "" {
				fmt.Fprintf(&text, " group_id=%s", rule.ID)
			}
			text.WriteByte('\n')
		}
	}
	fmt.Fprintf(&text, "  %s  %s\n", r.Finding, r.Check)
	_, err := io.WriteString(dst, text.String())
	return err
}
