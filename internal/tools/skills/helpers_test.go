package skills

import (
	"io/fs"

	"github.com/xalgord/xalgorix/v4/internal/tools"
)

func makeSearchSkills(fsys fs.FS) func(args map[string]string) (tools.Result, error) {
	return makeSearchSkillsFor(fsys, nil)
}

func makeReadSkill(fsys fs.FS) func(args map[string]string) (tools.Result, error) {
	return makeReadSkillWithState(fsys, nil, nil)
}

func makeListSkills(fsys fs.FS) func(args map[string]string) (tools.Result, error) {
	return makeListSkillsWithState(fsys, nil, nil)
}
