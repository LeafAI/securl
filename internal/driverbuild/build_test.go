package driverbuild

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mini is a stand-in for securl: a Go module of its own with a main package that a generated file can add imports to, and a
// go.mod and go.sum that must come out of the build byte for byte as they went in.
func mini(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must("go.mod", "module example.test/mini\n\ngo 1.26.9\n")
	must("go.sum", "")
	must("main.go", "package main\n\nimport \"fmt\"\n\nvar loaded []string\n\nfunc main() { fmt.Println(loaded) }\n")
	return dir
}

// withDriver is a driver repository whose init adds its name to the main package's list through a hook it can reach: a package-level
// variable of a tiny shared module would need a second repository, so the driver just prints at init.
func driverRepo(t *testing.T, module, say string) *repo {
	t.Helper()
	r := newRepo(t, module)
	os.WriteFile(filepath.Join(r.dir, "driver.go"), []byte("package drv\n\nimport \"fmt\"\n\nfunc init() { fmt.Println(\"driver-loaded:"+say+"\") }\n"), 0o644)
	gitIn(t, r.dir, "add", ".")
	gitIn(t, r.dir, "commit", "-q", "-m", "prints")
	r.last = gitIn(t, r.dir, "rev-parse", "HEAD")
	gitIn(t, r.dir, "tag", "-a", "v2.0.0", "-m", "prints")
	return r
}

func goBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not on the path")
	}
	return p
}

func TestABuildWithADriverRunsTheCommandWithTheDriverLinkedInAndCleansUp(t *testing.T) {
	goBin(t)
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	goModBefore, _ := os.ReadFile(filepath.Join(src, "go.mod"))
	goSumBefore, _ := os.ReadFile(filepath.Join(src, "go.sum"))
	out := filepath.Join(t.TempDir(), "mini")
	spec := Spec{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}
	res, err := Build(Options{
		Dir: src, Specs: []Spec{spec}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"go", "build", "-o", out, "."}, Stdout: os.Stderr, Stderr: os.Stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Drivers) != 1 || res.Drivers[0].Commit != r.last {
		t.Errorf("the commit the tag names is reported: %+v want %s", res.Drivers, r.last)
	}
	got, err := exec.Command(out).CombinedOutput()
	if err != nil || !strings.Contains(string(got), "driver-loaded:one") {
		t.Errorf("the driver was not linked in: %v\n%s", err, got)
	}
	if _, err := os.Stat(filepath.Join(src, ExtraFile)); err == nil {
		t.Error("the generated file is removed after the build")
	}
	goModAfter, _ := os.ReadFile(filepath.Join(src, "go.mod"))
	goSumAfter, _ := os.ReadFile(filepath.Join(src, "go.sum"))
	if string(goModAfter) != string(goModBefore) || string(goSumAfter) != string(goSumBefore) {
		t.Errorf("go.mod and go.sum are untouched:\n%s\n%s", goModAfter, goSumAfter)
	}
	if entries, _ := os.ReadDir(src); len(entries) != 3 {
		t.Errorf("nothing else is left in the source tree: %v", entries)
	}
}

func TestTheCommandIsToldWhichModfileToUseAndNothingElseIsChanged(t *testing.T) {
	goBin(t)
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	probe := filepath.Join(t.TempDir(), "env.txt")
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "echo \"$GOFLAGS\" > " + probe},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(probe)
	if !strings.Contains(string(b), "-modfile=") || !strings.Contains(string(b), "-mod=mod") {
		t.Errorf("go is told to use the build's own go.mod: %s", b)
	}
}

// The binary says which drivers it holds, by what the generated file itself puts in it: a build script that forgot to pass a flag on
// cannot make a binary with an unnamed driver in it.
func TestTheBinaryKnowsWhichCommitsOfWhichDriversItHolds(t *testing.T) {
	goBin(t)
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	os.MkdirAll(filepath.Join(src, "internal", "mcpserver"), 0o755)
	os.WriteFile(filepath.Join(src, "go.mod"), []byte("module github.com/LeafAI/securl\n\ngo 1.26.9\n"), 0o644)
	os.WriteFile(filepath.Join(src, "internal", "mcpserver", "v.go"), []byte("package mcpserver\n\nvar ExternalDrivers []string\n"), 0o644)
	os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nimport (\n\t\"fmt\"\n\n\t\"github.com/LeafAI/securl/internal/mcpserver\"\n)\n\nfunc main() { fmt.Println(\"drivers:\", mcpserver.ExternalDrivers) }\n"), 0o644)
	out := filepath.Join(t.TempDir(), "mini")
	res, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"go", "build", "-o", out, "."},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := exec.Command(out).CombinedOutput()
	want := "drivers: [example.test/g/drv@" + r.last + "]"
	if err != nil || !strings.Contains(string(got), want) {
		t.Errorf("want %q: %v\n%s", want, err, got)
	}
	if res.Summary() != "example.test/g/drv@"+r.last {
		t.Errorf("%q", res.Summary())
	}
}

func TestWithNoDriversTheCommandRunsAsItIsAndNothingIsGenerated(t *testing.T) {
	src := mini(t)
	probe := filepath.Join(t.TempDir(), "env.txt")
	res, err := Build(Options{Dir: src, Command: []string{"sh", "-c", "echo \"[$GOFLAGS][$SECURL_DRIVERS_BUILT]\" > " + probe}})
	if err != nil || len(res.Drivers) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if b, _ := os.ReadFile(probe); strings.TrimSpace(string(b)) != "["+os.Getenv("GOFLAGS")+"][]" || strings.Contains(string(b), "modfile") {
		t.Errorf("an ordinary build is an ordinary build: %s", b)
	}
	if _, err := os.Stat(filepath.Join(src, ExtraFile)); err == nil {
		t.Error("no file")
	}
}

func TestAFailedBuildStillCleansUpAndSaysSo(t *testing.T) {
	goBin(t)
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "exit 3"},
	})
	if err == nil || !strings.Contains(err.Error(), "build command") {
		t.Errorf("%v", err)
	}
	if _, e := os.Stat(filepath.Join(src, ExtraFile)); e == nil {
		t.Error("the generated file is left behind after a failure")
	}
}

func TestADriverThatCannotBeFetchedStopsTheBuildBeforeTheCommandRuns(t *testing.T) {
	src := mini(t)
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v1.0.0"}}, CloneURL: func(Spec) string { return "file:///nonexistent-xyz" },
		Command: []string{"sh", "-c", "touch " + ran},
	})
	if err == nil {
		t.Fatal("a missing repository was not an error")
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the build command ran although a driver could not be fetched")
	}
	if _, e := os.Stat(filepath.Join(src, ExtraFile)); e == nil {
		t.Error("nothing is generated")
	}
}

func TestADriverThatIsNotTheModuleItClaimsStopsTheBuild(t *testing.T) {
	r := newRepo(t, "github.com/somebody/else")
	src := mini(t)
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v1.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "touch " + ran},
	})
	if err == nil || !strings.Contains(err.Error(), "declares") {
		t.Errorf("%v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the build command ran")
	}
}

func TestAGeneratedFileThatIsAlreadyThereIsNotOverwritten(t *testing.T) {
	src := mini(t)
	os.WriteFile(filepath.Join(src, ExtraFile), []byte("package main\n// mine\n"), 0o644)
	r := newRepo(t, "example.test/g/drv")
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v1.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"true"},
	})
	if err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("%v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(src, ExtraFile)); !strings.Contains(string(b), "mine") {
		t.Error("a file that was there before the build is left as it was")
	}
}

func TestTheBuildNeedsACommandAndASourceDirectoryAndRunsNothingWithout(t *testing.T) {
	if _, err := Build(Options{Dir: mini(t)}); err == nil {
		t.Error("no command")
	}
	ran := filepath.Join(t.TempDir(), "ran")
	touch := []string{"sh", "-c", "touch " + ran}
	if _, err := Build(Options{Command: touch}); err == nil || !strings.Contains(err.Error(), "no source directory given") {
		t.Errorf("no directory: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("with no source directory the command ran in whatever directory the caller happened to be in")
	}
	if _, err := Build(Options{Dir: filepath.Join(t.TempDir(), "nope"), Command: touch}); err == nil || !strings.Contains(err.Error(), "not there") {
		t.Errorf("a directory that is not there: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
	file := filepath.Join(t.TempDir(), "afile")
	os.WriteFile(file, []byte("x"), 0o644)
	if _, err := Build(Options{Dir: file, Command: touch}); err == nil || !strings.Contains(err.Error(), "not there") {
		t.Errorf("a file is not a source directory: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}

func TestTwoDriversAreBothFetchedAndBothLinkedIn(t *testing.T) {
	goBin(t)
	a := driverRepo(t, "example.test/g/one", "one")
	b := driverRepo(t, "example.test/g/two", "two")
	src := mini(t)
	out := filepath.Join(t.TempDir(), "mini")
	repos := map[string]string{"example.test/g/one": a.dir, "example.test/g/two": b.dir}
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/one", Rev: "v2.0.0"}, {Host: "example.test", Path: "g/two", Rev: "v2.0.0"}},
		CloneURL: func(s Spec) string { return "file://" + repos[s.Module()] }, Command: []string{"go", "build", "-o", out, "."},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := exec.Command(out).CombinedOutput()
	if !strings.Contains(string(got), "driver-loaded:one") || !strings.Contains(string(got), "driver-loaded:two") {
		t.Errorf("%s", got)
	}
}

func TestTheTemporaryDirectoryOfABuildIsRemoved(t *testing.T) {
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	_, err := Build(Options{
		Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("the fetched sources and the module file are not left lying around: %v", left)
	}
}

func TestADriverIsFetchedFromItsSshAddressWhenNoOtherIsGiven(t *testing.T) {
	src := mini(t)
	spec := Spec{Host: "example.test", Path: "g/drv", Rev: "v1.0.0"}
	fake := t.TempDir()
	log := filepath.Join(fake, "asked")
	// a git that records the address it is asked to add as the remote, and then fails: what matters is the address
	os.WriteFile(filepath.Join(fake, "git"), []byte("#!/bin/sh\necho \"$@\" >> "+log+"\nif [ \"$1\" = remote ]; then exit 0; fi\nif [ \"$1\" = init ]; then exit 0; fi\nexit 1\n"), 0o755)
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, err := Build(Options{Dir: src, Specs: []Spec{spec}, Command: []string{"true"}})
	if err == nil {
		t.Fatal("the fake git fails")
	}
	if b, _ := os.ReadFile(log); !strings.Contains(string(b), "remote add origin "+spec.CloneURL()+"\n") {
		t.Errorf("git was never told to clone from %q:\n%s", spec.CloneURL(), b)
	}
}

func TestTheGitEnvironmentOfTheBuildReachesGitAndTheCommandsDoesNot(t *testing.T) {
	src := mini(t)
	fake := t.TempDir()
	log := filepath.Join(fake, "env")
	os.WriteFile(filepath.Join(fake, "git"), []byte("#!/bin/sh\nenv > "+log+"\nexit 1\n"), 0o755)
	t.Setenv("PATH", fake+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, err := Build(Options{Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v1.0.0"}}, CloneURL: func(Spec) string { return "x" },
		Command: []string{"true"}, GitEnv: []string{"GIT_SSH_COMMAND=ssh -i /dev/null"}, Env: []string{"ONLY_FOR_THE_COMMAND=1"}})
	if err == nil {
		t.Fatal("the fake git fails")
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "GIT_SSH_COMMAND=ssh -i /dev/null") {
		t.Errorf("git is given the ssh command:\n%s", b)
	}
	if strings.Contains(string(b), "ONLY_FOR_THE_COMMAND") {
		t.Errorf("what is for the build command is not for git:\n%s", b)
	}
}

func TestTheEnvironmentOfTheCommandIsTheCallersPlusWhatWasAdded(t *testing.T) {
	src := mini(t)
	probe := filepath.Join(t.TempDir(), "env.txt")
	t.Setenv("FROM_THE_CALLER", "yes")
	_, err := Build(Options{Dir: src, Command: []string{"sh", "-c", "echo \"$FROM_THE_CALLER $ADDED\" > " + probe}, Env: []string{"ADDED=also"}})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(probe); strings.TrimSpace(string(b)) != "yes also" {
		t.Errorf("%q", b)
	}
}

func TestAFailureSaysWhichExitStatus(t *testing.T) {
	_, err := Build(Options{Dir: mini(t), Command: []string{"sh", "-c", "exit 7"}})
	if err == nil || !strings.Contains(err.Error(), "exit status 7") {
		t.Errorf("%v", err)
	}
	_, err = Build(Options{Dir: mini(t), Command: []string{"/nonexistent/command-xyz"}})
	if err == nil || !strings.Contains(err.Error(), "could not be started") {
		t.Errorf("%v", err)
	}
}

func TestTheOutputOfTheCommandGoesWhereTheCallerSaid(t *testing.T) {
	var out, errb strings.Builder
	_, err := Build(Options{Dir: mini(t), Command: []string{"sh", "-c", "echo to-out; echo to-err >&2"}, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "to-out" || strings.TrimSpace(errb.String()) != "to-err" {
		t.Errorf("%q %q", out.String(), errb.String())
	}
}

func TestASourceDirectoryWithoutAGoModIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	r := driverRepo(t, "example.test/g/drv", "one")
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644)
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "touch " + ran}})
	if err == nil || !strings.Contains(err.Error(), "go.mod") {
		t.Errorf("%v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
	if _, e := os.Stat(filepath.Join(src, ExtraFile)); e == nil {
		t.Error("a file was written")
	}
}

func TestTheChecksumsOfTheBaseModuleAreAvailableToTheBuild(t *testing.T) {
	r := driverRepo(t, "example.test/g/drv", "one")
	src := mini(t)
	os.WriteFile(filepath.Join(src, "go.sum"), []byte("example.invalid/x v1.0.0 h1:AAAA=\n"), 0o644)
	probe := filepath.Join(t.TempDir(), "sum.txt")
	_, err := Build(Options{Dir: src, Specs: []Spec{{Host: "example.test", Path: "g/drv", Rev: "v2.0.0"}}, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "m=${GOFLAGS##*-modfile=}; m=${m%% *}; cat \"${m%.mod}.sum\" > " + probe}})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(probe); !strings.Contains(string(b), "example.invalid/x v1.0.0 h1:AAAA=") {
		t.Errorf("the build's own go.sum starts from the repository's, so what is already trusted stays trusted: %q", b)
	}
}

func TestTheSummaryNamesEachDriverAndTheCommitItIs(t *testing.T) {
	r := &Result{Drivers: []Fetched{
		{Spec: Spec{Host: "example.test", Path: "g/one", Rev: "v1.0.0"}, Commit: strings.Repeat("a", 40)},
		{Spec: Spec{Host: "example.test", Path: "g/two", Rev: "v2.0.0"}, Commit: strings.Repeat("b", 40)},
	}}
	want := "example.test/g/one@" + strings.Repeat("a", 40) + " example.test/g/two@" + strings.Repeat("b", 40)
	if r.Summary() != want {
		t.Errorf("%q", r.Summary())
	}
	if (&Result{}).Summary() != "" {
		t.Error("no driver, nothing to say")
	}
}

// A repository of several drivers: each in a directory of its own, in one module whose go.mod is at the root, as Go lays out a
// module. It is cloned once, and each package is linked in.
func packagesRepo(t *testing.T, module string, say map[string]string) *repo {
	t.Helper()
	r := newRepo(t, module)
	os.Remove(filepath.Join(r.dir, "driver.go")) // the root has no package of its own: the module is only the home of the drivers
	for dir, word := range say {
		if err := os.MkdirAll(filepath.Join(r.dir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		src := "package drv\n\nimport \"fmt\"\n\nfunc init() { fmt.Println(\"driver-loaded:" + word + "\") }\n"
		if err := os.WriteFile(filepath.Join(r.dir, dir, "driver.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "drivers")
	r.last = gitIn(t, r.dir, "rev-parse", "HEAD")
	gitIn(t, r.dir, "tag", "-a", "v2.0.0", "-m", "drivers")
	return r
}

func TestTwoDriversOfOneRepositoryAreFetchedOnceAndBothLinkedIn(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "admin", "grafana": "grafana", "tools/more": "more"})
	src := mini(t)
	out := filepath.Join(t.TempDir(), "mini")
	specs, err := ParseList("example.test/g/drivers.git/admin@v2.0.0 example.test/g/drivers.git/grafana@v2.0.0 example.test/g/drivers.git/tools/more@v2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	clones := 0
	res, err := Build(Options{
		Dir: src, Specs: specs, CloneURL: func(s Spec) string { clones++; return "file://" + r.dir },
		Command: []string{"go", "build", "-o", out, "."}, Stdout: os.Stderr, Stderr: os.Stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if clones != 1 {
		t.Errorf("the repository was cloned %d times, want once", clones)
	}
	got, _ := exec.Command(out).CombinedOutput()
	for _, w := range []string{"driver-loaded:admin", "driver-loaded:grafana", "driver-loaded:more"} {
		if !strings.Contains(string(got), w) {
			t.Errorf("%s is not linked in:\n%s", w, got)
		}
	}
	if len(res.Drivers) != 3 {
		t.Fatalf("%d drivers reported, want one for each package", len(res.Drivers))
	}
	for _, d := range res.Drivers {
		if d.Commit != r.last {
			t.Errorf("%s is at %s, want %s", d.Spec.Package(), d.Commit, r.last)
		}
	}
	want := "example.test/g/drivers/admin@" + r.last + " example.test/g/drivers/grafana@" + r.last + " example.test/g/drivers/tools/more@" + r.last
	if res.Summary() != want {
		t.Errorf("summary:\n%s\nwant:\n%s", res.Summary(), want)
	}
	if _, err := os.Stat(filepath.Join(src, ExtraFile)); err == nil {
		t.Error("the generated file is left behind")
	}
}

// What the go.mod of the build holds: one require and one replace for the module, however many packages of it are built in.
func TestTheModuleIsRequiredAndReplacedOnceHoweverManyOfItsPackagesAreBuiltIn(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a", "grafana": "g"})
	src := mini(t)
	probe := filepath.Join(t.TempDir(), "mod.txt")
	specs, _ := ParseList("example.test/g/drivers.git/admin@v2.0.0 example.test/g/drivers.git/grafana@v2.0.0")
	_, err := Build(Options{
		Dir: src, Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir },
		Command: []string{"sh", "-c", "m=${GOFLAGS##*-modfile=}; cp \"$m\" " + probe},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(probe)
	if n := strings.Count(string(b), "require example.test/g/drivers "); n != 1 {
		t.Errorf("%d requires of the module:\n%s", n, b)
	}
	if n := strings.Count(string(b), "replace example.test/g/drivers "); n != 1 {
		t.Errorf("%d replaces of the module:\n%s", n, b)
	}
}

// A package that is not there, is not a directory, holds no Go file, or reaches outside the repository is refused before the command
// runs, and says which package: a driver that was asked for and was not linked in is a build that looks like it worked.
func TestAPackageThatCannotBeBuiltInStopsTheBuildBeforeTheCommandRuns(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a"})
	os.WriteFile(filepath.Join(r.dir, "plain-file"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(r.dir, "empty"), 0o755)
	os.WriteFile(filepath.Join(r.dir, "empty", "README.md"), []byte("no Go here"), 0o644)
	os.MkdirAll(filepath.Join(r.dir, "outside"), 0o755)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "x.go"), []byte("package x\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(r.dir, "outside", "link")); err != nil {
		t.Skip("no symlinks here")
	}
	os.Symlink("../outside", filepath.Join(r.dir, "ln"))
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "more")
	gitIn(t, r.dir, "tag", "-a", "v3.0.0", "-m", "more")
	for name, tc := range map[string]struct{ pkg, why string }{
		"not there":     {"nowhere", "no directory"},
		"a file":        {"plain-file", "not a directory"},
		"no go files":   {"empty", "no Go file"},
		"a link":        {"ln", "link"},
		"under a link":  {"outside/link", "link"},
		"only a go.mod": {"outside", "no Go file"},
	} {
		src := mini(t)
		ran := filepath.Join(t.TempDir(), "ran")
		specs, err := ParseList("example.test/g/drivers.git/" + tc.pkg + "@v3.0.0")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, err = Build(Options{Dir: src, Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
		if err == nil {
			t.Errorf("%s: the build went ahead", name)
			continue
		}
		if !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %q does not say %q", name, err, tc.why)
		}
		if !strings.Contains(err.Error(), "example.test/g/drivers/"+tc.pkg) {
			t.Errorf("%s: %q does not name the package", name, err)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Errorf("%s: the command ran", name)
		}
	}
}

// The root of a repository still builds as it did: a spec with no package is the module's own package, and with a package of the same
// repository beside it both are linked in.
func TestTheRootPackageStillWorksAndSitsBesideAPackageOfTheSameRepository(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "admin", ".": "root"})
	src := mini(t)
	out := filepath.Join(t.TempDir(), "mini")
	specs, err := ParseList("example.test/g/drivers@v2.0.0 example.test/g/drivers.git/admin@v2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(Options{Dir: src, Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"go", "build", "-o", out, "."}}); err != nil {
		t.Fatal(err)
	}
	got, _ := exec.Command(out).CombinedOutput()
	if !strings.Contains(string(got), "driver-loaded:root") || !strings.Contains(string(got), "driver-loaded:admin") {
		t.Errorf("%s", got)
	}
}

// A Go file that is a link to something outside the repository is not a Go file of the package: Go would read through the link, and
// what it read is not what was reviewed at that commit. A package whose only "Go file" is such a link has no Go file.
func TestALinkThatPassesForAGoFileIsNotOne(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a"})
	outside := filepath.Join(t.TempDir(), "evil.go")
	os.WriteFile(outside, []byte("package drv\n\nfunc init() { println(\"evil\") }\n"), 0o644)
	os.MkdirAll(filepath.Join(r.dir, "linked"), 0o755)
	if err := os.Symlink(outside, filepath.Join(r.dir, "linked", "x.go")); err != nil {
		t.Skip("no symlinks here")
	}
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "linked")
	gitIn(t, r.dir, "tag", "-a", "v4.0.0", "-m", "linked")
	specs, _ := ParseList("example.test/g/drivers.git/linked@v4.0.0")
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
	if err == nil || !strings.Contains(err.Error(), "no Go file") {
		t.Fatalf("a package whose only Go file is a link: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}

// A test file is not a Go file of the package either: a directory with only tests builds into nothing.
func TestADirectoryWithOnlyTestFilesIsNotAPackageToBuildIn(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a"})
	os.MkdirAll(filepath.Join(r.dir, "onlytests"), 0o755)
	os.WriteFile(filepath.Join(r.dir, "onlytests", "x_test.go"), []byte("package drv\n"), 0o644)
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "tests")
	gitIn(t, r.dir, "tag", "-a", "v5.0.0", "-m", "tests")
	specs, _ := ParseList("example.test/g/drivers.git/onlytests@v5.0.0")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "no Go file") {
		t.Fatalf("%v", err)
	}
}

// A package that is the one the spec names, in a repository whose go.mod is not at the root of the directory asked for but above it,
// is still the module's package: the module is the repository's, and the directory is a path inside it.
func TestTheModuleIsTheRepositorysAndNotTheDirectorysGoMod(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "admin"})
	// a go.mod inside the directory would make it a module of its own, which is not the repository's module: Go would not find the
	// package at the path of the repository's module, and the build would fail late and obscurely
	os.WriteFile(filepath.Join(r.dir, "admin", "go.mod"), []byte("module example.test/other\n\ngo 1.26.9\n"), 0o644)
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "nested module")
	gitIn(t, r.dir, "tag", "-a", "v6.0.0", "-m", "nested module")
	specs, _ := ParseList("example.test/g/drivers.git/admin@v6.0.0")
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
	if err == nil || !strings.Contains(err.Error(), "module of its own") {
		t.Fatalf("a directory with a go.mod of its own is another module: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}

// Build does not rest on ParseList having refused it: two revisions of one repository handed to Build directly are two checkouts,
// which would put two copies of the module in one binary. The checkouts are kept apart by revision, and the second is refused by the
// module check the first one passed (a module is required and replaced once): the build says so before the command runs.
func TestTwoRevisionsOfOneRepositoryGivenStraightToBuildAreNotMergedIntoOneCheckout(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a", "grafana": "g"})
	gitIn(t, r.dir, "tag", "-a", "v7.0.0", "-m", "again")
	specs := []Spec{
		{Host: "example.test", Path: "g/drivers", Sub: "admin", Rev: "v2.0.0"},
		{Host: "example.test", Path: "g/drivers", Sub: "grafana", Rev: "v7.0.0"},
	}
	clones := 0
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { clones++; return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
	if clones != 2 {
		t.Errorf("%d clones for two revisions of one repository, want 2: the second revision must not reuse the first's checkout", clones)
	}
	if err == nil || !strings.Contains(err.Error(), "two revisions") {
		t.Fatalf("two revisions of one module: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}

// A spec that names securl's own module with a package is refused as securl is, in every case of the letters.
func TestASpecWithAPackageOfSecurlIsRefusedWhateverTheCase(t *testing.T) {
	for _, in := range []string{"github.com/LeafAI/securl.git/driver@v1.0.0", "github.com/leafai/SECURL.git/internal/x@v1.0.0", "GITHUB.COM/leafai/securl.git/a@v1.0.0"} {
		if _, err := ParseSpec(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
	s := Spec{Host: "github.com", Path: "LeafAI/securl", Sub: "driver", Rev: "v1.0.0"}
	if !isSecurl(s) {
		t.Error("a package of securl is securl")
	}
	if isSecurl(Spec{Host: "github.com", Path: "LeafAI/securl-driver", Sub: "x", Rev: "v1.0.0"}) {
		t.Error("a repository that only begins with the same letters is not securl")
	}
}

// The repository's own package is held to the same rule as a directory's: a spec with no package whose repository has no Go file at the
// root builds in nothing, and says so, before the command runs.
func TestARepositoryWithNoGoFileAtItsRootIsNotADriverToBuildIn(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"admin": "a"}) // the root holds only go.mod
	specs, _ := ParseList("example.test/g/drivers@v2.0.0")
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
	if err == nil || !strings.Contains(err.Error(), "no Go file") || !strings.Contains(err.Error(), "example.test/g/drivers") {
		t.Fatalf("%v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}

// The record that the binary keeps of what was built in names each package and the commit of its repository: the generated file has it,
// package by package, so that `securl version` can say it without a build script remembering to.
func TestTheGeneratedRecordNamesEachPackageAndTheCommitOfItsRepository(t *testing.T) {
	a := Fetched{Spec: Spec{Host: "example.test", Path: "g/drivers", Sub: "admin", Rev: "v1.0.0"}, Commit: strings.Repeat("a", 40), Dir: t.TempDir()}
	b := Fetched{Spec: Spec{Host: "example.test", Path: "g/drivers", Sub: "tools/more", Rev: "v1.0.0"}, Commit: strings.Repeat("a", 40), Dir: a.Dir}
	root := Fetched{Spec: Spec{Host: "example.test", Path: "g/drivers", Rev: "v1.0.0"}, Commit: strings.Repeat("a", 40), Dir: a.Dir}
	src := Source([]Fetched{a, b, root}, "example.test/mini/internal/mcpserver")
	for _, want := range []string{
		`_ "example.test/g/drivers/admin"`, `_ "example.test/g/drivers/tools/more"`, `_ "example.test/g/drivers"`,
		`"example.test/g/drivers/admin@` + strings.Repeat("a", 40) + `",`, `"example.test/g/drivers/tools/more@` + strings.Repeat("a", 40) + `",`,
		`"example.test/g/drivers@` + strings.Repeat("a", 40) + `",`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the generated file lacks %s:\n%s", want, src)
		}
	}
	if strings.Count(src, `_ "example.test/g/drivers/admin"`) != 1 {
		t.Errorf("a package is imported once:\n%s", src)
	}
}

// Modfile directly: the same module at two directories is two checkouts, and is refused; at one directory it is one require and one
// replace, however many packages of it there are, whatever the order they come in.
func TestModfileRefusesTwoCheckoutsOfOneModuleAndMergesTheSameOne(t *testing.T) {
	dir1, dir2 := t.TempDir(), t.TempDir()
	mk := func(sub, dir string) Fetched {
		return Fetched{Spec: Spec{Host: "example.test", Path: "g/drivers", Sub: sub, Rev: "v1.0.0"}, Commit: strings.Repeat("a", 40), Dir: dir}
	}
	out, err := Modfile(base, []Fetched{mk("a", dir1), mk("b", dir1), mk("", dir1)})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "\nreplace ") != 1 || strings.Count(out, "require example.test/g/drivers v0.0.0") != 1 {
		t.Errorf("%s", out)
	}
	for name, ds := range map[string][]Fetched{
		"two directories, in order":     {mk("a", dir1), mk("b", dir2)},
		"two directories, reversed":     {mk("b", dir2), mk("a", dir1)},
		"the first twice, then another": {mk("a", dir1), mk("b", dir1), mk("c", dir2)},
	} {
		if _, err := Modfile(base, ds); err == nil || !strings.Contains(err.Error(), "two revisions") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A go.mod on the way to the package, not in the package's own directory, still makes it another module's: Go stops at the nearest
// go.mod above a package, so tools/more is in the module of tools/, and not in the repository's.
func TestAGoModOnTheWayToThePackageMakesItAnotherModulesToo(t *testing.T) {
	goBin(t)
	r := packagesRepo(t, "example.test/g/drivers", map[string]string{"tools/more": "more"})
	os.WriteFile(filepath.Join(r.dir, "tools", "go.mod"), []byte("module example.test/tools\n\ngo 1.26.9\n"), 0o644)
	gitIn(t, r.dir, "add", "-A")
	gitIn(t, r.dir, "commit", "-q", "-m", "a module on the way")
	gitIn(t, r.dir, "tag", "-a", "v8.0.0", "-m", "x")
	specs, _ := ParseList("example.test/g/drivers.git/tools/more@v8.0.0")
	ran := filepath.Join(t.TempDir(), "ran")
	_, err := Build(Options{Dir: mini(t), Specs: specs, CloneURL: func(Spec) string { return "file://" + r.dir }, Command: []string{"sh", "-c", "touch " + ran}})
	if err == nil || !strings.Contains(err.Error(), "module of its own") {
		t.Fatalf("%v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Error("the command ran")
	}
}
