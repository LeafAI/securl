package driverbuild

import (
	"strings"
	"testing"
)

const goodHash = "4b5a6fc17bbd68ba7390b6b944aa1cf43140271e"

func TestASpecIsHostPathAtARevision(t *testing.T) {
	for in, want := range map[string]Spec{
		"gitlab.example.com/group/repo@" + goodHash:      {Host: "gitlab.example.com", Path: "group/repo", Rev: goodHash},
		"gitlab.example.com/a/b/c/repo@v1.2.3":           {Host: "gitlab.example.com", Path: "a/b/c/repo", Rev: "v1.2.3"},
		"gitlab.example.com/group/repo.git@v1.2.3":       {Host: "gitlab.example.com", Path: "group/repo", Rev: "v1.2.3"},
		"git.example.org:2222/group/repo@v0.1.0-rc.1":    {Host: "git.example.org:2222", Path: "group/repo", Rev: "v0.1.0-rc.1"},
		"gitlab.example.com/group/repo/sub/pkg@v1.0.0":   {Host: "gitlab.example.com", Path: "group/repo/sub/pkg", Rev: "v1.0.0"},
		"gitlab.example.com/g/Repo_Name-2.x@" + goodHash: {Host: "gitlab.example.com", Path: "g/Repo_Name-2.x", Rev: goodHash},
	} {
		got, err := ParseSpec(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got.Host != want.Host || got.Path != want.Path || got.Rev != want.Rev {
			t.Errorf("%q: got %+v, want %+v", in, got, want)
		}
	}
}

// What a spec may not be. Each is checked on its own, because one that another guard also catches would hide a guard that has
// been lost. The value ends up in a Go source file and in the arguments of git and go, so nothing that is not a plain path,
// a plain host and a plain revision gets through.
func TestWhatIsNotASpecIsRefusedForItsOwnReason(t *testing.T) {
	for name, tc := range map[string]struct{ in, why string }{
		"empty":                      {"", "empty"},
		"blank":                      {"   ", "empty"},
		"no revision":                {"gitlab.example.com/g/r", "revision"},
		"an empty revision":          {"gitlab.example.com/g/r@", "revision"},
		"a floating revision":        {"gitlab.example.com/g/r@latest", "pinned"},
		"a branch name":              {"gitlab.example.com/g/r@main", "pinned"},
		"upgrade":                    {"gitlab.example.com/g/r@upgrade", "pinned"},
		"patch":                      {"gitlab.example.com/g/r@patch", "pinned"},
		"a short hash":               {"gitlab.example.com/g/r@abc123", "pinned"},
		"a 12 character hash":        {"gitlab.example.com/g/r@" + goodHash[:12], "short hash"},
		"a 39 character hash":        {"gitlab.example.com/g/r@" + goodHash[:39], "short hash"},
		"a 41 character hash":        {"gitlab.example.com/g/r@" + goodHash + "a", "pinned"},
		"a version without the v":    {"gitlab.example.com/g/r@1.2.3", "pinned"},
		"two revisions":              {"gitlab.example.com/g/r@v1.0.0@v2.0.0", "revision"},
		"no path":                    {"gitlab.example.com@v1.0.0", "path"},
		"only a group":               {"gitlab.example.com/g@v1.0.0", "path"},
		"a scheme":                   {"https://gitlab.example.com/g/r@v1.0.0", "scheme"},
		"an ssh url":                 {"git@gitlab.example.com:g/r@v1.0.0", "scheme"},
		"a file path":                {"/tmp/driver@v1.0.0", "path"},
		"a relative path":            {"./driver@v1.0.0", "path"},
		"a path with dot dot":        {"gitlab.example.com/g/../r@v1.0.0", "path"},
		"a path ending in dot dot":   {"gitlab.example.com/g/r/..@v1.0.0", "path"},
		"a double slash":             {"gitlab.example.com/g//r@v1.0.0", "path"},
		"a trailing slash":           {"gitlab.example.com/g/r/@v1.0.0", "path"},
		"a space":                    {"gitlab.example.com/g/r x@v1.0.0", "character"},
		"a tab":                      {"gitlab.example.com/g/r\t@v1.0.0", "character"},
		"a newline":                  {"gitlab.example.com/g/r\n@v1.0.0", "character"},
		"a carriage return":          {"gitlab.example.com/g/r\r@v1.0.0", "character"},
		"a quote":                    {"gitlab.example.com/g/r\"@v1.0.0", "character"},
		"a backtick":                 {"gitlab.example.com/g/r`@v1.0.0", "character"},
		"a backslash":                {"gitlab.example.com/g/r\\@v1.0.0", "character"},
		"a semicolon":                {"gitlab.example.com/g/r;x@v1.0.0", "character"},
		"a dollar":                   {"gitlab.example.com/g/$r@v1.0.0", "character"},
		"a pipe":                     {"gitlab.example.com/g/r|x@v1.0.0", "character"},
		"an ampersand":               {"gitlab.example.com/g/r&x@v1.0.0", "character"},
		"a parenthesis":              {"gitlab.example.com/g/r(x)@v1.0.0", "character"},
		"a non-ascii letter":         {"gitlab.example.com/g/réo@v1.0.0", "character"},
		"a null":                     {"gitlab.example.com/g/r\x00@v1.0.0", "character"},
		"an option":                  {"-gitlab.example.com/g/r@v1.0.0", "host"},
		"a host that is an option":   {"--upload-pack=x/g/r@v1.0.0", "character"},
		"a path that is an option":   {"gitlab.example.com/-g/r@v1.0.0", "path"},
		"a host with a user":         {"user@gitlab.example.com/g/r@v1.0.0", "host"},
		"a host with a bad port":     {"gitlab.example.com:99999/g/r@v1.0.0", "host"},
		"a host with an empty port":  {"gitlab.example.com:/g/r@v1.0.0", "host"},
		"a host with a letter port":  {"gitlab.example.com:ssh/g/r@v1.0.0", "host"},
		"a host without a dot":       {"localhost/g/r@v1.0.0", "host"},
		"an ip address":              {"10.0.0.1/g/r@v1.0.0", "host"},
		"a bracketed ip":             {"[::1]/g/r@v1.0.0", "character"},
		"a host that is empty":       {"/g/r@v1.0.0", "host"},
		"a revision with a slash":    {"gitlab.example.com/g/r@v1.0.0/x", "revision"},
		"a revision with an option":  {"gitlab.example.com/g/r@--x", "pinned"},
		"a revision with a colon":    {"gitlab.example.com/g/r@v1.0.0:x", "revision"},
		"a revision with a space":    {"gitlab.example.com/g/r@v1.0.0 x", "character"},
		"a version with a build tag": {"gitlab.example.com/g/r@v1.0.0+incompatible", "pinned"},
		"a path too deep":            {"gitlab.example.com/" + strings.Repeat("a/", 20) + "r@v1.0.0", "deep"},
		"a spec too long":            {"gitlab.example.com/" + strings.Repeat("a", 300) + "/r@v1.0.0", "long"},
		"a mixed-case hash":          {"gitlab.example.com/g/r@" + strings.ToUpper(goodHash), "pinned"},
		"the securl module itself":   {"github.com/LeafAI/securl@v1.0.0", "securl"},
		"a package inside securl":    {"github.com/LeafAI/securl/internal/site/x@v1.0.0", "securl"},
		"securl in other case":       {"github.com/leafai/SECURL@v1.0.0", "securl"},
	} {
		_, err := ParseSpec(tc.in)
		if err == nil {
			t.Errorf("%s: %q was accepted", name, tc.in)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), tc.why) {
			t.Errorf("%s: %q refused, but the reason does not say %q: %v", name, tc.in, tc.why, err)
		}
	}
}

// The refusal never repeats the value: it may hold a secret that someone pasted by mistake, and it ends up in a build log.
func TestARefusalDoesNotRepeatWhatWasGiven(t *testing.T) {
	for _, in := range []string{"https://user:hunter2-SECRET@gitlab.example.com/g/r@v1.0.0", "gitlab.example.com/g/r;hunter2-SECRET@v1.0.0", "hunter2-SECRET"} {
		_, err := ParseSpec(in)
		if err == nil {
			t.Fatalf("%q was accepted", in)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the refusal repeats the secret: %v", err)
		}
	}
}

func TestTheSpecsAreSplitOnWhitespaceAndCommasAndNothingElse(t *testing.T) {
	got, err := ParseList("gitlab.example.com/a/b@v1.0.0, gitlab.example.com/c/d@v2.0.0\n gitlab.example.com/e/f@v3.0.0\t")
	if err != nil || len(got) != 3 || got[0].Path != "a/b" || got[1].Path != "c/d" || got[2].Path != "e/f" {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := ParseList(""); err != nil || len(got) != 0 {
		t.Errorf("nothing asked for is nothing: %+v %v", got, err)
	}
	if got, err := ParseList(" , \n "); err != nil || len(got) != 0 {
		t.Errorf("only separators is nothing: %+v %v", got, err)
	}
	if _, err := ParseList("gitlab.example.com/a/b@v1.0.0 gitlab.example.com/a/b@v2.0.0"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("the same module twice, at two revisions, is a mistake: %v", err)
	}
	if _, err := ParseList("gitlab.example.com/a/b@v1.0.0 nonsense"); err == nil {
		t.Error("one bad spec spoils the list")
	}
	many := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		many = append(many, "gitlab.example.com/g/r"+string(rune('a'+i%26))+string(rune('a'+i/26))+"@v1.0.0")
	}
	if _, err := ParseList(strings.Join(many, " ")); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("a list has a bound: %v", err)
	}
}

func TestTheModulePathAndTheCloneAddressAreWhatGoAndGitNeed(t *testing.T) {
	s, _ := ParseSpec("gitlab.example.com/platform/internal-tools/securl-driver-console@" + goodHash)
	if s.Module() != "gitlab.example.com/platform/internal-tools/securl-driver-console" {
		t.Errorf("%s", s.Module())
	}
	if s.CloneURL() != "git@gitlab.example.com:platform/internal-tools/securl-driver-console.git" {
		t.Errorf("%s", s.CloneURL())
	}
	p, _ := ParseSpec("git.example.org:2222/g/r@v1.0.0")
	if p.CloneURL() != "ssh://git@git.example.org:2222/g/r.git" {
		t.Errorf("a port needs the ssh:// form: %s", p.CloneURL())
	}
	if s.String() != "gitlab.example.com/platform/internal-tools/securl-driver-console@"+goodHash {
		t.Errorf("%s", s.String())
	}
	d, _ := ParseSpec("gitlab.example.com/g/r.git@v1.0.0")
	if d.Module() != "gitlab.example.com/g/r" || d.CloneURL() != "git@gitlab.example.com:g/r.git" {
		t.Errorf(".git is not doubled: %s %s", d.Module(), d.CloneURL())
	}
}

func TestAPortIsAWholeNumberFromOneToSixtyFiveThousandFiveHundredThirtyFive(t *testing.T) {
	for _, p := range []string{"1", "22", "2222", "65535"} {
		if _, err := ParseSpec("git.example.org:" + p + "/g/r@v1.0.0"); err != nil {
			t.Errorf("port %s: %v", p, err)
		}
	}
	for _, p := range []string{"0", "65536", "70000", "080", "-1", "+22", "1e3", "22a", ""} {
		if _, err := ParseSpec("git.example.org:" + p + "/g/r@v1.0.0"); err == nil || !strings.Contains(err.Error(), "port") {
			t.Errorf("port %q: %v", p, err)
		}
	}
}

// Parts of a spec that an earlier check already catches are still refused on their own account: if that earlier check were ever
// loosened, a second revision, a slash in a revision or a dot-dot in a path must still not get through.
func TestEachGuardAloneStopsWhatItIsThere(t *testing.T) {
	good := Spec{Host: "gitlab.example.com", Path: "g/r", Rev: "v1.0.0"}
	if good.Module() != "gitlab.example.com/g/r" {
		t.Fatal(good)
	}
	for _, in := range []string{
		"gitlab.example.com/g/r@v1.0.0@v1.0.0",
		"gitlab.example.com/g/r@v1.0.0/..",
		"gitlab.example.com/g/r@" + goodHash + ":x",
		"gitlab.example.com/g/./r@v1.0.0",
		"gitlab.example.com/g/r/.@v1.0.0",
	} {
		if _, err := ParseSpec(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

// The early checks exist to say what is wrong in words a person can act on: a second revision, a slash in a revision and a dot-dot
// in a path would each also fail the later, general checks, but with a message that does not say why.
func TestTheSpecificMistakesAreNamedAsSuch(t *testing.T) {
	for in, want := range map[string]string{
		"gitlab.example.com/g/r@v1.0.0@v2.0.0": "one revision",
		"gitlab.example.com/g/r@v1.0.0/x":      "a / or a :",
		"gitlab.example.com/g/r@v1.0.0:x":      "a / or a :",
		"gitlab.example.com/g/../r@v1.0.0":     "no ..",
		"gitlab.example.com/g/r/..@v1.0.0":     "no ..",
	} {
		_, err := ParseSpec(in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want a refusal that says %q, got %v", in, want, err)
		}
	}
}

// A package of a repository is written the way Go writes it: the repository, then the directory in it. The repository ends at ".git",
// which is how Go itself tells where a repository ends when the path alone cannot (a group may hold groups); a path with no ".git" is
// one repository, as it always was.
func TestAPackageOfARepositoryIsWrittenAfterDotGitAsGoWritesIt(t *testing.T) {
	for in, want := range map[string]struct{ path, sub, pkg string }{
		"gitlab.example.com/group/repo.git/admin@v1.2.0":        {"group/repo", "admin", "gitlab.example.com/group/repo/admin"},
		"gitlab.example.com/a/b/c/repo.git/admin@v1.2.0":        {"a/b/c/repo", "admin", "gitlab.example.com/a/b/c/repo/admin"},
		"gitlab.example.com/group/repo.git/tools/admin@v1.2.0":  {"group/repo", "tools/admin", "gitlab.example.com/group/repo/tools/admin"},
		"git.example.org:2222/group/repo.git/admin@" + goodHash: {"group/repo", "admin", "git.example.org:2222/group/repo/admin"},
		"gitlab.example.com/group/repo.git@v1.2.0":              {"group/repo", "", "gitlab.example.com/group/repo"},
		"gitlab.example.com/group/repo@v1.2.0":                  {"group/repo", "", "gitlab.example.com/group/repo"},
		"gitlab.example.com/group/repo/sub/pkg@v1.0.0":          {"group/repo/sub/pkg", "", "gitlab.example.com/group/repo/sub/pkg"},
		"gitlab.example.com/group/my.git.repo/admin@v1.0.0":     {"group/my.git.repo/admin", "", "gitlab.example.com/group/my.git.repo/admin"},
	} {
		got, err := ParseSpec(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got.Path != want.path || got.Sub != want.sub || got.Package() != want.pkg {
			t.Errorf("%q: path %q sub %q package %q; want %q %q %q", in, got.Path, got.Sub, got.Package(), want.path, want.sub, want.pkg)
		}
		if got.Module() != got.Host+"/"+got.Path {
			t.Errorf("%q: the module is the repository's: %q", in, got.Module())
		}
	}
}

// Only a segment that is exactly ".git" ends a repository. A name that holds it (my.git.repo, repo.gitx, .gitignore-like) does not,
// and a second ".git" cannot end another repository inside the first.
func TestOnlyASegmentThatEndsInDotGitEndsTheRepository(t *testing.T) {
	got, err := ParseSpec("gitlab.example.com/g/repo.gitx/admin@v1.0.0")
	if err != nil || got.Sub != "" || got.Path != "g/repo.gitx/admin" {
		t.Errorf("repo.gitx is a name: %+v %v", got, err)
	}
	if _, err := ParseSpec("gitlab.example.com/g/one.git/two.git/admin@v1.0.0"); err == nil || !strings.Contains(err.Error(), "one repository") {
		t.Errorf("a second .git: %v", err)
	}
}

// What cannot be a package directory is refused for its own reason, before anything is fetched. Go cannot import an internal
// directory from outside the module, and a vendored or test-data directory is not a package anybody means to build in.
func TestWhatCannotBeAPackageDirectoryIsRefusedForItsOwnReason(t *testing.T) {
	for name, tc := range map[string]struct{ in, why string }{
		"dot dot":             {"gitlab.example.com/g/r.git/../x@v1.0.0", "path"},
		"dot dot after":       {"gitlab.example.com/g/r.git/a/..@v1.0.0", "path"},
		"a dot":               {"gitlab.example.com/g/r.git/./a@v1.0.0", "path"},
		"an empty part":       {"gitlab.example.com/g/r.git//a@v1.0.0", "path"},
		"a trailing slash":    {"gitlab.example.com/g/r.git/a/@v1.0.0", "path"},
		"an option":           {"gitlab.example.com/g/r.git/-a@v1.0.0", "path"},
		"a hidden directory":  {"gitlab.example.com/g/r.git/.hidden@v1.0.0", "path"},
		"internal":            {"gitlab.example.com/g/r.git/internal/x@v1.0.0", "internal"},
		"internal at the end": {"gitlab.example.com/g/r.git/x/internal@v1.0.0", "internal"},
		"vendor":              {"gitlab.example.com/g/r.git/vendor/x@v1.0.0", "vendor"},
		"testdata":            {"gitlab.example.com/g/r.git/testdata@v1.0.0", "testdata"},
		"too deep":            {"gitlab.example.com/g/r.git/" + strings.Repeat("a/", 12) + "x@v1.0.0", "deep"},
		"securl as a package": {"github.com/LeafAI/securl.git/driver@v1.0.0", "securl"},
		"securl driver pkg":   {"github.com/leafai/SECURL.git/driver@v1.0.0", "securl"},
	} {
		_, err := ParseSpec(tc.in)
		if err == nil {
			t.Errorf("%s: %q was accepted", name, tc.in)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), tc.why) {
			t.Errorf("%s: refused, but the reason does not say %q: %v", name, tc.why, err)
		}
	}
}

// A repository is its host and path and its revision, whatever the package: two packages of one repository at one revision are one
// repository, which is fetched once; the same package twice is a mistake; two revisions of one repository are a mistake too, because
// one binary would hold two copies of it.
func TestTwoPackagesOfOneRepositoryAreOneRepositoryAndTheSamePackageTwiceIsAMistake(t *testing.T) {
	got, err := ParseList("gitlab.example.com/g/r.git/admin@v1.0.0 gitlab.example.com/g/r.git/grafana@v1.0.0 gitlab.example.com/g/r@v1.0.0")
	if err != nil || len(got) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0].Repo() != got[1].Repo() || got[0].Repo() != got[2].Repo() {
		t.Errorf("the repository of each: %q %q %q", got[0].Repo(), got[1].Repo(), got[2].Repo())
	}
	if _, err := ParseList("gitlab.example.com/g/r.git/admin@v1.0.0 gitlab.example.com/g/r.git/admin@v1.0.0"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("the same package twice: %v", err)
	}
	if _, err := ParseList("gitlab.example.com/g/r.git/admin@v1.0.0 gitlab.example.com/g/r.git/admin/@v1.0.0"); err == nil {
		t.Error("a trailing slash is a mistake, not a second package")
	}
	if _, err := ParseList("gitlab.example.com/g/r.git/admin@v1.0.0 gitlab.example.com/g/r.git/grafana@v2.0.0"); err == nil || !strings.Contains(err.Error(), "revision") {
		t.Errorf("one repository at two revisions: %v", err)
	}
	// the root of a repository and a package of it are two packages of one module, which is allowed
	if _, err := ParseList("gitlab.example.com/g/r@v1.0.0 gitlab.example.com/g/r.git/admin@v1.0.0"); err != nil {
		t.Errorf("the root and a package of one repository: %v", err)
	}
	// a hash and the tag that names it are two revisions as far as this check can tell, and it does not look them up
	if _, err := ParseList("gitlab.example.com/g/r.git/a@" + goodHash + " gitlab.example.com/g/r.git/b@v1.0.0"); err == nil {
		t.Error("a hash and a tag are two revisions to a check that does not look them up")
	}
}

func TestTheSpecAsItWasWrittenKeepsDotGitAndThePackage(t *testing.T) {
	for _, in := range []string{"gitlab.example.com/g/r.git/admin@v1.0.0", "gitlab.example.com/g/r@v1.0.0", "gitlab.example.com/g/r.git/tools/admin@" + goodHash} {
		s, err := ParseSpec(in)
		if err != nil {
			t.Fatal(err)
		}
		if s.String() != strings.Replace(in, "r.git@", "r@", 1) {
			t.Errorf("String() = %q for %q", s.String(), in)
		}
	}
}
