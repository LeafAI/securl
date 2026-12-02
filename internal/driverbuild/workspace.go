package driverbuild

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckModule says whether the fetched source is the module it was asked for. A repository that declares another module path
// would be built in under a name that nobody reviewed, and could shadow a module securl already uses.
func (f Fetched) CheckModule() error {
	got, err := ModulePath(f.Dir)
	if err != nil {
		return fmt.Errorf("driver %s: it has no go.mod with a module line, so it is not a Go module", f.Spec.Module())
	}
	if got != f.Spec.Module() {
		return fmt.Errorf("driver %s: its go.mod declares another module path than the repository it was fetched from", f.Spec.Module())
	}
	return nil
}

// CheckPackage says whether the package a spec names is a directory of the checkout that Go can build: it is there, it is a real
// directory (not a link, which could lead out of the repository), nothing on the way to it is a link, and it holds a Go file. A driver
// that was asked for and was not linked in would be a build that looks as if it had worked, so each of these stops the build.
func (f Fetched) CheckPackage() error {
	if f.Spec.Sub == "" {
		return f.checkGoFiles(f.Dir)
	}
	dir := f.Dir
	for _, part := range strings.Split(f.Spec.Sub, "/") {
		dir = filepath.Join(dir, part)
		st, err := os.Lstat(dir)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("driver %s: the repository has no directory for this package", f.Spec.Package())
		case err != nil:
			return fmt.Errorf("driver %s: the package directory cannot be read", f.Spec.Package())
		case st.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("driver %s: the package path goes through a link, which could lead out of the repository", f.Spec.Package())
		case !st.IsDir():
			return fmt.Errorf("driver %s: the package path is not a directory", f.Spec.Package())
		}
		// A directory with a go.mod of its own is another module, and Go does not look for its packages in the repository's module: the
		// build would fail late, with a message about something else.
		if _, err := os.Lstat(filepath.Join(dir, "go.mod")); err == nil {
			return fmt.Errorf("driver %s: this directory has a go.mod, so it is a module of its own and not a package of the repository's module", f.Spec.Package())
		}
	}
	return f.checkGoFiles(dir)
}

func (f Fetched) checkGoFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("driver %s: the package directory cannot be read", f.Spec.Package())
	}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			return nil
		}
	}
	return fmt.Errorf("driver %s: the package directory has no Go file", f.Spec.Package())
}

// plainDir says whether a directory can stand in a go.mod replace line without ending it: absolute, with nothing that a go.mod
// reads as a separator, a quote or a comment.
func plainDir(dir string) bool {
	if !filepath.IsAbs(dir) || strings.Contains(dir, "//") {
		return false
	}
	for _, r := range dir {
		if r <= ' ' || r == '"' || r == '`' || r == '\\' || r == 0x7f {
			return false
		}
	}
	return true
}

// Modfile returns base (the contents of securl's go.mod) with each fetched driver required and replaced by its directory. The
// result is written to a file of its own and given to go with -modfile, so the repository's go.mod and go.sum are never touched.
func Modfile(base string, drivers []Fetched) (string, error) {
	if len(drivers) == 0 {
		return base, nil
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(base, "\n"))
	b.WriteString("\n")
	done := map[string]string{} // the module, and the directory it was replaced by
	for _, d := range drivers {
		m := d.Spec.Module()
		if dir, ok := done[m]; ok {
			if dir != d.Dir {
				// two checkouts of one module (two revisions of it) cannot both be what the module is replaced by: one binary would
				// hold two copies of it, and which one a package gets would be an accident of the order
				return "", fmt.Errorf("driver %s: it is asked for at two revisions, and one binary cannot hold two copies of a module", m)
			}
			continue // the packages of one repository are one module: it is required and replaced once
		}
		done[m] = d.Dir
		if _, err := ParseSpec(m + "@" + d.Spec.Rev); err != nil {
			return "", errors.New("a driver's module path is not a plain path")
		}
		if !plainDir(d.Dir) {
			return "", fmt.Errorf("driver %s: the build directory is not a plain absolute path", m)
		}
		if strings.Contains(base, m) {
			return "", fmt.Errorf("driver %s: securl's go.mod already mentions this module", m)
		}
		fmt.Fprintf(&b, "\nrequire %s v0.0.0\nreplace %s => %s\n", m, m, d.Dir)
	}
	return b.String(), nil
}

// Source returns the Go file that links the drivers in: a blank import of each, in the order given. A driver registers itself in
// an init function, so importing it is all it takes. When record is the import path of securl's mcpserver package, the file also
// stores which commit of which driver was built in, so the binary can say so (securl version) without a build script having to
// remember to pass it on. No driver, no file.
func Source(drivers []Fetched, record string) string {
	if len(drivers) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("// Code generated by generate.go; DO NOT EDIT.\n\npackage main\n\nimport (\n")
	if record != "" {
		fmt.Fprintf(&b, "\t%q\n\n", record)
	}
	for _, d := range drivers {
		fmt.Fprintf(&b, "\t_ %q\n", d.Spec.Package())
	}
	b.WriteString(")\n")
	if record != "" {
		b.WriteString("\nfunc init() {\n\tmcpserver.ExternalDrivers = []string{\n")
		for _, d := range drivers {
			fmt.Fprintf(&b, "\t\t%q,\n", d.Spec.Package()+"@"+d.Commit)
		}
		b.WriteString("\t}\n}\n")
	}
	return b.String()
}
