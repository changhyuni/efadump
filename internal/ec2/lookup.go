// SPDX-License-Identifier: BSD-2-Clause
package ec2

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	instanceID      = regexp.MustCompile(`^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)
	interfaceID     = regexp.MustCompile(`^eni-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)
	securityGroupID = regexp.MustCompile(`^sg-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)
)

// Only --instances opts into AWS CLI calls. Neither offline command needs
// credentials. Both Describe calls must be scoped, even with malformed input.
func lookupGroups(ctx context.Context, pair string, showIDs bool) (*groupReport, error) {
	ids := strings.Split(pair, ",")
	if len(ids) != 2 || !instanceID.MatchString(ids[0]) || !instanceID.MatchString(ids[1]) || ids[0] == ids[1] {
		return nil, errors.New("expected two distinct EC2 instance IDs separated by a comma")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	interfaces, err := describeEC2(ctx, "describe-network-interfaces", "--filters",
		"Name=attachment.instance-id,Values="+pair, "Name=interface-type,Values=efa,efa-only")
	if err != nil {
		return nil, err
	}
	a, err := readAttachments(interfaces)
	if err != nil {
		return nil, err
	}
	for _, id := range a.instances {
		if !slices.Contains(ids, id) {
			return nil, errors.New("EFA attachment does not match requested workers")
		}
	}
	for _, worker := range a.workers {
		for _, index := range worker {
			if !interfaceID.MatchString(a.interfaces[index].ID) {
				return nil, errors.New("invalid attached EC2 network interface ID")
			}
		}
	}
	if len(a.groups) == 0 || len(a.groups) > 256 {
		return nil, errors.New("expected between 1 and 256 attached EFA security groups")
	}
	groupIDs := make([]string, 0, len(a.groups))
	for id := range a.groups {
		if !securityGroupID.MatchString(id) {
			return nil, errors.New("invalid attached EC2 security group ID")
		}
		groupIDs = append(groupIDs, id)
	}
	slices.Sort(groupIDs)
	groups, err := describeEC2(ctx, "describe-security-groups", append([]string{"--group-ids"}, groupIDs...)...)
	if err != nil {
		return nil, err
	}
	return a.check(groups, showIDs)
}

type ec2Output struct {
	data bytes.Buffer
}

func (o *ec2Output) Write(p []byte) (int, error) {
	if len(p) > maxEC2Bytes-o.data.Len() {
		return 0, errors.New("EC2 response exceeds 8 MiB")
	}
	return o.data.Write(p)
}

func describeEC2(ctx context.Context, operation string, filter ...string) (io.Reader, error) {
	args := []string{"ec2", operation, "--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}
	cmd := exec.CommandContext(ctx, "aws", append(args, filter...)...)
	// Limit stdout and the time to close inherited pipes. Never echo AWS
	// stderr, which can include account information and resource IDs.
	var out ec2Output
	cmd.Stdout = &out
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("EC2 lookup timed out. Check endpoint access or use CloudShell or offline snapshots: %w", ctx.Err())
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if cmd.Process == nil {
			return nil, errors.New("cannot start AWS CLI v2. Use the efadump image with AWS CLI, check PATH or supply offline snapshots with --interfaces")
		}
		return nil, fmt.Errorf("aws ec2 %s failed, check the region, profile, read permissions and 8 MiB response limit", operation)
	}
	return &out.data, nil
}
