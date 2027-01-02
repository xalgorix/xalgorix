package sandbox

// New constructs a Policy from the supplied Allow_List roots. Each
// root is canonicalized via filepath.Abs + filepath.Clean and, when it
// goes through a symlink, also kept in its resolved form. Empty
// entries and duplicates (after canonicalization) are dropped, and
// the resulting slice is sorted by length descending so deeper roots
// match before their parents.
//
// New only stats the roots (to resolve symlinks); missing roots are
// accepted and will simply never match. Use Default() in production code.
//
// The deny-list (passed via NewWithReadDeny / Default) is left empty
// here, which means CheckRead allows reads anywhere. Tests that want
// the default deny-list behavior should call NewWithReadDeny.
func New(roots ...string) *Policy {
	return NewWithReadDeny(roots, nil)
}
