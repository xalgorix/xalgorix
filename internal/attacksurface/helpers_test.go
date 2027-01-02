package attacksurface

// ParseBytes autodetects the artifact format and parses it. Returns nil when
// the format is unrecognized or the content is unusable.
func ParseBytes(data []byte, name string) *Result {
	return parseBytes(data, name, nil)
}
