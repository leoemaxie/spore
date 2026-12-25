/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package moltplugin

import (
	"context"
	"fmt"
)

// Plan proposes unpack actions (or manual reminders) for each recorded .spore bundle.
func (h *Handler) Plan(ctx context.Context, req Request) ([]Action, error) {
	actions := make([]Action, 0, len(req.Items))
	for _, it := range req.Items {
		actions = append(actions, h.planItem(ctx, req.Platform.Home, it))
	}

	return actions, nil
}

// Doctor checks whether referenced .spore bundles exist, match their SHA-256,
// and have spore installed.
func (h *Handler) Doctor(_ context.Context, req Request) []Finding {
	if req.Manifest == nil {
		return nil
	}
	var findings []Finding
	sporeItems := filterSporeItems(req.Manifest.Items)
	if len(sporeItems) == 0 {
		return nil
	}
	if _, err := h.lookPath("spore"); err != nil {
		findings = append(findings, Finding{
			Rule:     "spore.missing_cli",
			Severity: "warning",
			Title:    "spore is not installed on PATH",
			Detail:   "Manifest references encrypted .spore bundles, but spore was not found.",
			Fix:      "Install spore from https://github.com/leoemaxie/spore",
			Plugin:   pluginName,
		})
	}
	for _, it := range sporeItems {
		if f, ok := h.checkBundleItem(req.Platform.Home, it); ok {
			findings = append(findings, f)
		}
	}

	return findings
}

func (h *Handler) planItem(ctx context.Context, home string, it Item) Action {
	bundleAttr := it.Attrs["bundle"]
	if bundleAttr == "" {
		bundleAttr = "~/.spore/" + it.Name
	}
	destAttr := it.Attrs["dest"]
	if destAttr == "" {
		destAttr = "~"
	}
	bundleAbs := expandHome(bundleAttr, home)
	destAbs := expandHome(destAttr, home)

	if !fileExists(bundleAbs) {
		return manualAction(
			it,
			fmt.Sprintf(
				"Copy %s here, then run: spore unpack %s --dest %s --missing-repo=stage",
				bundleAttr, bundleAttr, destAttr,
			),
		)
	}

	keyArgs := resolveKeyArgs(home, h.getenv)
	if len(keyArgs) == 0 {
		return manualAction(
			it,
			fmt.Sprintf(
				"Passphrase required; run: spore unpack %s --dest %s --missing-repo=stage",
				bundleAttr, destAttr,
			),
		)
	}

	return h.planWithKey(ctx, it, bundleAbs, destAbs, bundleAttr, destAttr, keyArgs)
}

func (h *Handler) planWithKey(
	ctx context.Context,
	it Item,
	bundleAbs, destAbs, bundleAttr, destAttr string,
	keyArgs []string,
) Action {
	cmd := buildUnpackCmd(bundleAbs, destAbs, keyArgs)
	if _, err := h.lookPath("spore"); err != nil {
		return execAction(it, cmd, "spore will unpack once installed")
	}

	summary, err := h.runDiff(ctx, bundleAbs, destAbs, keyArgs)
	if err != nil {
		return manualAction(
			it,
			fmt.Sprintf(
				"Could not unlock %s non-interactively; run: "+
					"spore unpack %s --dest %s --missing-repo=stage",
				bundleAttr, bundleAttr, destAttr,
			),
		)
	}
	if !summary.HasDrift() {
		return Action{
			Plugin:      pluginName,
			ItemID:      it.ID,
			Type:        "exec",
			Status:      "satisfied",
			Description: "Restore .env files from " + it.Name,
			Reason:      "all .env files already match bundle",
			Command:     cmd,
			Requires:    []string{"spore"},
		}
	}

	return execAction(it, cmd, "")
}

func (h *Handler) checkBundleItem(home string, it Item) (Finding, bool) {
	bundleAttr := it.Attrs["bundle"]
	if bundleAttr == "" {
		bundleAttr = "~/.spore/" + it.Name
	}
	bundleAbs := expandHome(bundleAttr, home)
	if !fileExists(bundleAbs) {
		return Finding{
			Rule:     "spore.missing_bundle",
			Severity: "warning",
			Title:    "Encrypted spore bundle not found: " + it.Name,
			Detail:   "Expected encrypted bundle at " + bundleAttr,
			Fix:      "Copy the .spore file to " + bundleAttr + " before running molt apply",
			Plugin:   pluginName,
			ItemID:   it.ID,
			Location: bundleAttr,
		}, true
	}

	want := it.Attrs["sha256"]
	if want == "" {
		return Finding{}, false
	}
	got, err := fileSHA256(bundleAbs)
	if err != nil || got != want {
		return Finding{
			Rule:     "spore.sha256_mismatch",
			Severity: "error",
			Title:    "Spore bundle checksum mismatch: " + it.Name,
			Detail:   "Bundle bytes at " + bundleAttr + " do not match recorded SHA-256.",
			Fix:      "Re-copy the bundle from the source machine or re-run molt scan.",
			Plugin:   pluginName,
			ItemID:   it.ID,
			Location: bundleAttr,
		}, true
	}

	return Finding{}, false
}

func filterSporeItems(items []Item) []Item {
	var out []Item
	for _, it := range items {
		if it.Plugin == pluginName && it.Include {
			out = append(out, it)
		}
	}

	return out
}

func buildUnpackCmd(bundleAbs, destAbs string, keyArgs []string) []string {
	cmd := make([]string, 0, 6+len(keyArgs))
	cmd = append(cmd,
		"spore", "unpack", bundleAbs,
		"--dest", destAbs,
		"--missing-repo=stage",
		"--json-stream",
	)
	cmd = append(cmd, keyArgs...)

	return cmd
}

func execAction(it Item, cmd []string, reason string) Action {
	return Action{
		Plugin:      pluginName,
		ItemID:      it.ID,
		Type:        "exec",
		Status:      "pending",
		Description: "Restore .env files from " + it.Name,
		Reason:      reason,
		Command:     cmd,
		Requires:    []string{"spore"},
	}
}

func manualAction(it Item, reason string) Action {
	return Action{
		Plugin:      pluginName,
		ItemID:      it.ID,
		Type:        "manual",
		Status:      "manual",
		Description: "Restore .env files from " + it.Name,
		Reason:      reason,
	}
}
