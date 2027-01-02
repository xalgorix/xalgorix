package reporting

import "github.com/xalgord/xalgorix/v4/internal/tools"

func reportVulnWithContextID(contextID string, args map[string]string) (tools.Result, error) {
	return reportVulnWithContextIDAndVerifier(contextID, nil, args)
}

// ledgerBrowserXSSProof is retained as the narrow proof-only compatibility
// helper used by existing reporting tests and callers.
func ledgerBrowserXSSProof(contextID, hypothesisID, target, endpoint string) string {
	return findLedgerBrowserXSSProof(contextID, hypothesisID, target, endpoint).Proof
}

func ledgerPathTraversalProof(contextID, hypothesisID, target, endpoint string) string {
	return findLedgerPathTraversalProof(contextID, hypothesisID, target, endpoint).Proof
}

func checkFalsePositive(title, description, severity, proof string) string {
	return checkFalsePositiveCWE(title, description, "", severity, proof)
}
