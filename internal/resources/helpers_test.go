package resources

func effectiveMaxInstancesForStats(stats SystemStats, reason string) (int, string) {
	return effectiveMaxInstancesForAdmissionStats(stats, 0, 0, reason)
}
