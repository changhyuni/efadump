// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/changhyuni/efadump/internal/testutil"
)

const groupFixture = "../../examples/efa-connect/"

func TestGroupExample(t *testing.T) {
	for _, tc := range []struct{ file, want string }{{"before", "missing_self_rules"}, {"after", "self_rules_present"}} {
		data, err := os.ReadFile(groupFixture + tc.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"--interfaces", groupFixture + "interfaces.json"}
		for _, jsonOut := range []bool{false, true} {
			gate := append(args, "--require-self-rules")
			if jsonOut {
				gate = append(gate, "--json")
			}
			var result, log bytes.Buffer
			err := Explain(context.Background(), gate, bytes.NewReader(data), &result, &log)
			if (err != nil) != (tc.file == "before") || !strings.Contains(result.String(), tc.want) {
				t.Fatal(err, result.String())
			}
		}
		human, _ := testutil.Run(t, Explain, data, args...)
		out, _ := testutil.Run(t, Explain, data, append(args, "--json")...)
		var report groupReport
		if err := json.Unmarshal([]byte(out), &report); err != nil || report.Format != "efadump/security-groups/1" || report.Finding != tc.want ||
			report.Pairs != 1 || report.Interfaces != 2 || !strings.Contains(human, tc.want) {
			t.Fatal(err, human, out)
		}
		if tc.file == "before" && (report.Covered != 0 || report.FirstGap == nil || !strings.Contains(human, "SecurityGroups[0] self_ingress=false self_egress=false")) {
			t.Fatal(human)
		}
		if tc.file == "after" && (report.Covered != 1 || report.FirstGap != nil) {
			t.Fatal(human)
		}
		for _, raw := range []string{"eni-", "sg-000", "i-000", "0.0.0.0"} {
			if strings.Contains(out+human, raw) {
				t.Errorf("unexpected id or address %q", raw)
			}
		}
	}
}

const (
	one      = `{"NetworkInterfaceId":"eni-a","InterfaceType":"efa","Attachment":{"InstanceId":"i-a"},"Groups":[{"GroupId":"sg-a"}]}`
	two      = `{"NetworkInterfaceId":"eni-b","InterfaceType":"efa-only","Attachment":{"InstanceId":"i-b"},"Groups":[{"GroupId":"sg-a"}]}`
	selfRule = `{"IpProtocol":"-1","UserIdGroupPairs":[{"GroupId":"sg-a"}]}`
)

func eniDoc(entries ...string) string {
	return `{"NetworkInterfaces":[` + strings.Join(entries, ",") + `]}`
}

func ruleDoc(entries ...string) string {
	return `{"SecurityGroups":[` + strings.Join(entries, ",") + `]}`
}

func ruleGroup(ingress, egress string) string {
	return fmt.Sprintf(`{"GroupId":"sg-a","IpPermissions":[%s],"IpPermissionsEgress":[%s]}`, ingress, egress)
}

func TestGroupDirections(t *testing.T) {
	other := strings.Replace(selfRule, "sg-a", "sg-b", 1)
	tcp := strings.Replace(selfRule, "-1", "tcp", 1)
	pairedOne := strings.Replace(one, `{"GroupId":"sg-a"}`, `{"GroupId":"sg-a"},{"GroupId":"sg-b"}`, 1)
	pairedTwo := strings.Replace(two, `{"GroupId":"sg-a"}`, `{"GroupId":"sg-a"},{"GroupId":"sg-b"}`, 1)
	in := ruleGroup(selfRule, "")
	out := ruleGroup("", selfRule)
	both := ruleGroup(selfRule, selfRule)
	asB := func(g string) string { return strings.ReplaceAll(g, "sg-a", "sg-b") }
	for _, tc := range []struct{ enis, groups, want string }{
		{eniDoc(one, two), ruleDoc(in), "missing_self_egress"},
		{eniDoc(one, two), ruleDoc(out), "missing_self_ingress"},
		{eniDoc(one, two), ruleDoc(ruleGroup(tcp, other)), "missing_self_rules"},
		{eniDoc(one, two), ruleDoc(ruleGroup(other+","+selfRule, selfRule)), "self_rules_present"},
		{eniDoc(pairedOne, pairedTwo), ruleDoc(in, asB(out)), "split_self_rules"},
		{eniDoc(pairedOne, pairedTwo), ruleDoc(in, asB(both)), "self_rules_present"},
		{eniDoc(pairedOne, two), ruleDoc(in, asB(both)), "missing_self_egress"},
		{eniDoc(one, strings.Replace(two, "sg-a", "sg-b", 1)), ruleDoc(both, asB(both)), "no_shared_group"},
	} {
		report, err := checkGroups(strings.NewReader(tc.enis), strings.NewReader(tc.groups))
		if err != nil || report.Finding != tc.want {
			t.Fatalf("expected %s, got %+v (%v)", tc.want, report, err)
		}
	}
}

func TestGroupCrossWorkerPairs(t *testing.T) {
	third := strings.NewReplacer("eni-b", "eni-c", "sg-a", "sg-b").Replace(two)
	fourth := strings.Replace(one, "eni-a", "eni-d", 1)
	// One regular ENI and four EFA interfaces. Two pairs lack a common group.
	interfaces := eniDoc(`{"InterfaceType":"interface"}`, one, two, third, fourth)
	rules := ruleGroup(selfRule, selfRule)
	groups := ruleDoc(rules, strings.ReplaceAll(rules, "sg-a", "sg-b"))
	r, err := checkGroups(strings.NewReader(interfaces), strings.NewReader(groups))
	if err != nil || r.Interfaces != 4 || r.Pairs != 4 || r.Covered != 2 || r.FirstGap == nil ||
		r.FirstGap.Interfaces != [2]int{1, 3} || r.Finding != "no_shared_group" {
		t.Fatal(r, err)
	}
}

func TestGroupInvalidSnapshots(t *testing.T) {
	both := ruleGroup(selfRule, selfRule)
	interfaces, groups := eniDoc(one, two), ruleDoc(both)
	for _, data := range [][2]string{
		{"private", groups}, {interfaces, "private"}, {interfaces, groups + "{}"},
		{strings.Repeat(" ", 8<<20) + interfaces, groups},
		{eniDoc(one), groups}, {eniDoc(one, one), groups},
		{eniDoc(one, two, strings.NewReplacer("eni-b", "eni-c", "i-b", "i-c").Replace(two)), groups},
		{eniDoc(one, strings.Replace(two, "i-b", "i-a", 1)), groups},
		{eniDoc(one, strings.Replace(two, "efa-only", "interface", 1)), groups},
		{eniDoc(one, strings.Replace(two, "sg-a", "sg-private", 1)), groups},
		{eniDoc(one, strings.Replace(two, `"InstanceId"`, `"Status":"detached","InstanceId"`, 1)), groups},
		{strings.Replace(interfaces, "{", `{"NextToken":"private",`, 1), groups},
		{interfaces, strings.Replace(groups, "{", `{"NextToken":"private",`, 1)},
		{interfaces, ruleDoc(both, both)},
		{interfaces, ruleDoc(`{"GroupId":"sg-a","IpPermissions":[]}`)},
		{interfaces, ruleDoc(ruleGroup(`{}`, selfRule))},
		{interfaces, ruleDoc(ruleGroup(`{"IpProtocol":"-1","UserIdGroupPairs":[{}]}`, selfRule))},
	} {
		r, err := checkGroups(strings.NewReader(data[0]), strings.NewReader(data[1]))
		if err == nil || r != nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("expected safe error, got %+v %v", r, err)
		}
	}
	for _, args := range [][]string{nil, {"--interfaces", "-"}, {"--interfaces", "private/file"}, {"--interfaces", groupFixture + "interfaces.json"}} {
		var dst, log bytes.Buffer
		err := Explain(context.Background(), args, strings.NewReader("private"), &dst, &log)
		if err == nil || dst.Len() != 0 || strings.Contains(log.String()+err.Error(), "private") {
			t.Fatalf("unexpected output %v %s %s", err, dst.String(), log.String())
		}
	}
}
