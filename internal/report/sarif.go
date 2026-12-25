package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/walidkhaddoum/hoptruth/internal/model"
)

const sarifSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

type (
	sarifText struct {
		Text string `json:"text"`
	}
	sarifRule struct {
		ID                   string            `json:"id"`
		Name                 string            `json:"name"`
		ShortDescription     sarifText         `json:"shortDescription"`
		Help                 sarifText         `json:"help"`
		DefaultConfiguration map[string]string `json:"defaultConfiguration"`
	}
	sarifPhysLoc struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	}
	sarifLogLoc struct {
		Name               string `json:"name"`
		FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
		Kind               string `json:"kind,omitempty"`
	}
	sarifLocation struct {
		PhysicalLocation *sarifPhysLoc `json:"physicalLocation,omitempty"`
		LogicalLocations []sarifLogLoc `json:"logicalLocations,omitempty"`
	}
	sarifResult struct {
		RuleID              string            `json:"ruleId"`
		RuleIndex           int               `json:"ruleIndex"`
		Level               string            `json:"level"`
		Message             sarifText         `json:"message"`
		Locations           []sarifLocation   `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifRun struct {
		Tool struct {
			Driver sarifDriver `json:"driver"`
		} `json:"tool"`
		Results []sarifResult `json:"results"`
	}
)

func sarifRuleName(cat, ruleID string) string {
	for _, kv := range [][2]string{
		{"dnat_ufw_bypass", "DnatUfwBypass"}, {"docker_sock_exposure", "DockerSockExposure"},
		{"lateral_icc", "LateralContainerICC"}, {"opaque_ebpf", "OpaqueEBPFHook"},
		{"l7_auth_desync", "L7AuthDesync"}, {"port_exposure", "HostPortExposure"},
	} {
		if cat == kv[0] {
			return kv[1]
		}
	}
	return "HoptruthRule" + ruleID
}

func sarifLevel(sev model.Severity) string {
	if sev == model.SeverityCritical || sev == model.SeverityHigh {
		return "error"
	}
	if sev == model.SeverityMedium {
		return "warning"
	}
	return "note"
}

// EncodeSARIF serializes rep into a deterministic SARIF v2.1.0 document.
func EncodeSARIF(rep *model.Report, composePath string) ([]byte, error) {
	findings := append([]model.Finding(nil), rep.Findings...)
	sortFindings(findings)
	ruleMap := make(map[string]sarifRule)
	for i := range findings {
		f := &findings[i]
		if _, ok := ruleMap[f.RuleID]; !ok {
			ruleMap[f.RuleID] = sarifRule{
				ID: f.RuleID, Name: sarifRuleName(f.Category, f.RuleID),
				ShortDescription: sarifText{Text: cmp.Or(f.Title, f.RuleID)}, Help: sarifText{Text: cmp.Or(f.Remediation, "Inspect configuration.")},
				DefaultConfiguration: map[string]string{"level": sarifLevel(f.Severity)},
			}
		}
	}
	ruleIDs := make([]string, 0, len(ruleMap))
	for id := range ruleMap {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules, ruleIdx := make([]sarifRule, len(ruleIDs)), make(map[string]int, len(ruleIDs))
	for i, id := range ruleIDs {
		rules[i], ruleIdx[id] = ruleMap[id], i
	}
	artifactURI := "host-network"
	if composePath != "" {
		artifactURI = filepath.ToSlash(filepath.Clean(composePath))
	}
	results := make([]sarifResult, 0, len(findings))
	for i := range findings {
		f := &findings[i]
		locURI, target := "host-network", cmp.Or(f.Target, f.RuleID)
		if f.Category == "l7_auth_desync" || f.Category == "docker_sock_exposure" || f.Category == "lateral_icc" {
			locURI = artifactURI
		}
		phys := &sarifPhysLoc{}
		phys.ArtifactLocation.URI = locURI
		results = append(results, sarifResult{
			RuleID: f.RuleID, RuleIndex: ruleIdx[f.RuleID], Level: sarifLevel(f.Severity),
			Message:             sarifText{Text: sarifMessageText(f)},
			Locations:           []sarifLocation{{PhysicalLocation: phys, LogicalLocations: []sarifLogLoc{{Name: target, FullyQualifiedName: target, Kind: "resource"}}}},
			PartialFingerprints: map[string]string{"hoptruth/v1": f.ID},
		})
	}
	doc := struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}{
		Schema: sarifSchemaURI, Version: "2.1.0",
		Runs: []sarifRun{{Tool: struct {
			Driver sarifDriver `json:"driver"`
		}{Driver: sarifDriver{Name: "hoptruth", Version: cmp.Or(rep.ToolVersion, "0.1.0"), InformationURI: "https://github.com/walidkhaddoum/hoptruth", Rules: rules}}, Results: results}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func sarifMessageText(f *model.Finding) string {
	parts := []string{f.Title}
	for _, kv := range []struct{ k, v string }{
		{"Blast Radius: ", f.BlastRadius}, {"Fix: ", f.Remediation},
	} {
		if kv.v != "" {
			parts = append(parts, kv.k+kv.v)
		}
	}
	if f.Path != nil && f.Path.Summary != "" {
		parts = append(parts, "Path: "+f.Path.Summary)
	}
	if f.ProbeResult != nil && f.ProbeResult.Evidence != "" {
		parts = append(parts, fmt.Sprintf("Probe #%d: %s", f.ProbeResult.ProbeID, f.ProbeResult.Evidence))
	}
	return strings.Join(parts, " | ")
}

// WriteSARIF writes a SARIF v2.1.0 report to path, rejecting symlink targets.
func WriteSARIF(path string, rep *model.Report, composePath string) error {
	b, err := EncodeSARIF(rep, composePath)
	if err != nil {
		return err
	}
	return WriteFileNoSymlink(path, append(b, '\n'))
}
