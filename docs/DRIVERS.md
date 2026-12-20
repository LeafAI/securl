# Drivers from other repositories

securl logs in to a website with a *driver*. The drivers that come with securl (GitLab, Jenkins, Kibana, ...) are part of this
repository. A driver for a system that is only yours (an internal admin console, say) can live in a repository of its own, a private
one if you like, and be **built into your copy of securl** when you build it. Nothing is downloaded or loaded when securl runs.

```sh
make rpm DRIVERS="gitlab.example.com/group/subgroup/securl-driver-console@v1.2.0"
make deb DRIVERS="gitlab.example.com/a/one@v1.0.0 gitlab.example.com/b/two@4b5a6fc17bbd68ba7390b6b944aa1cf43140271e"
make macos DRIVERS="gitlab.example.com/group/repo@v1.2.0"

# or, for any other build command
go run generate.go --driver gitlab.example.com/group/repo@v1.2.0 -- go build -o securl .
SECURL_DRIVERS="gitlab.example.com/group/repo@v1.2.0" go run generate.go -- go build -o securl .
```

`securl version` then says which drivers the binary holds and from which commit:

```
securl 0.1.0~git.20261125.8a0801b +drivers[gitlab.example.com/group/repo@4b5a6fc17bbd] go1.26.9 darwin/arm64
```

## What a driver is named by

`host/path@revision`, for example `gitlab.example.com/group/subgroup/repo@v1.2.0`.

- **host/path** is where the repository is, and is also the Go module path the repository's `go.mod` must declare. A repository that
  declares another module path is refused.
- **revision** is **pinned**: a version tag (`v1.2.0`, `v1.2.0-rc.1`) or a **full 40-digit commit hash**. A branch name, `latest`,
  `upgrade` and an abbreviated hash are refused. Code that runs inside the process that holds every credential must be the code that
  was looked at, and a name that moves cannot promise that. A tag is followed to the commit it names, and the commit is what is
  reported by `securl version`.
- Several drivers are separated by a space or a comma. At most 16. The same driver twice is an error.
- No scheme, no user, no `..`: only letters, digits and `/ . - _ : @`. A port is written `host:2222/path@revision`.

## Several drivers in one repository

One repository can hold several drivers, each in a directory of its own, in one Go module whose `go.mod` is at the root:

```
securl-drivers/
├── go.mod            # module gitlab.example.com/group/securl-drivers
├── admin/            # a driver: package admin
│   └── admin.go
└── grafana/          # another driver
    └── grafana.go
```

A driver in a directory is written as Go writes a package path, the repository and then the directory in it. The `.git` ends the
repository: it is how Go itself tells where a repository ends when the path cannot (a group can hold groups), and nothing is looked up
to decide it, the cut is made from the text.

```sh
make macos DRIVERS="gitlab.example.com/group/securl-drivers.git/admin@v1.2.0 gitlab.example.com/group/securl-drivers.git/grafana@v1.2.0"
```

- A spec with no `.git` is one repository and its own package, as it always was: `gitlab.example.com/group/repo@v1.2.0`.
- The repository is **fetched once**, however many of its drivers are asked for, and at **one revision**: two revisions of one
  repository are refused, because one binary would hold two copies of it. The commit is the same for all of them, and so is the
  review.
- **Each package is linked in**, by its own import path (`gitlab.example.com/group/securl-drivers/admin`). The module is required and
  replaced once in the module file the build uses.
- Keep one go.mod at the root of the repository, declaring the repository's path (`gitlab.example.com/group/securl-drivers`). A directory with a go.mod of
  its own is a module of its own and is refused; so is a directory that is not there, that is a link or has a link on the way to it,
  or that has no Go file, and a path through `internal`, `vendor` or `testdata`. Each stops the build before your command runs, and
  says which package.
- `securl version` shows each package and the commit of its repository, as `package@commit`, the commit shortened:

```
securl 0.1.0~git.20261125.8a0801b +drivers[gitlab.example.com/group/securl-drivers/admin@4b5a6fc17bbd gitlab.example.com/group/securl-drivers/grafana@4b5a6fc17bbd] go1.26.9 darwin/arm64
```

## How it is built

`generate.go` (run by `make` when `DRIVERS` is set, or by hand) does this, in order, and does nothing else:

1. Checks every driver, before anything is run.
2. Clones each one **over ssh** into a temporary directory, only the named revision and no history, with git run with none of your
   own git configuration. The host's key must already be in your `known_hosts` (the build never learns a host by itself) and it never
   waits for a password. Your ssh agent (`SSH_AUTH_SOCK`) is how you are known; or name a key with `--ssh-key /abs/path` or
   `SECURL_DRIVERS_SSH_KEY`, which is then the only key offered.
3. Checks that the checkout is the module it was asked for, and that each package asked for is a directory of it that Go can build.
4. Adds `drivers_extra.go` to the main package, a blank import of each driver and a record of which commits they are, and writes the
   module file the build uses **somewhere else** (`go build -modfile`). **Your `go.mod` and `go.sum` are never touched.**
5. Runs your build command.
6. Removes `drivers_extra.go` and the temporary directory, whether or not the build worked.

Every error says what failed and never repeats what git or ssh printed, because a build log is shared and what they print can name
a user, a path or a token.

## The official build never holds one

`scripts/release.sh` (the nightly build) and `scripts/publish-nightly.sh` **refuse to run when `SECURL_DRIVERS` is set**. A binary
with a driver from another repository in it is for whoever built it, and is never published as the official one. Its version line
says so.

## Writing a driver

A driver is a Go module that imports only `github.com/LeafAI/securl/driver`. securl's own packages are `internal/`, which another
module cannot import; `driver` is the part meant for you, and every type in it is an alias of the one securl uses, so your driver is
run by the same code as a built-in one.

```go
package admin

import (
	"context"
	"net/http"
	"net/url"

	"github.com/LeafAI/securl/driver"
)

type admin struct{}

func init() { driver.Register(admin{}) }

func (admin) Name() string                       { return "myadmin" }
func (admin) Match(u *url.URL) bool              { return u.Hostname() == "admin.example.com" }
func (admin) NeedsLogin() bool                   { return true }
func (admin) RememberScope() (string, *url.URL)  { return "", nil } // takes part in remembered credentials

func (admin) Login(ctx context.Context, base *url.URL, ask driver.Asker, hc *http.Client) (*driver.Session, error) {
	creds, err := ask.Ask(ctx, "login", driver.LoginFields()) // a person types these; the agent never sees them
	if err != nil {
		return nil, err
	}
	_ = creds // ... log in, then:
	return &driver.Session{Headers: map[string]string{"x-session": "..."}}, nil
}

func (admin) Probe(ctx context.Context, base *url.URL, s *driver.Session, hc *http.Client) error { return nil }
```

Rules that keep a private driver inside securl's model:

- **Ask a person only through `ask.Ask`**, and only for the two rounds securl knows how to remember: `"login"` (username and password)
  and `"totp"` (a one-time code). Anything else you ask for is shown as it is and is **never saved**.
- **Implement `RememberScope`** to take part in remembered credentials (saved in the vault, approved per day). Without it the
  driver works, and a person types the credentials each time.
- **Put session secrets in `Session` (`Headers`, `Cookies`, `Tokens`)**: securl adds them to requests and removes them from
  answers. Never log them, put them in an error, or return them.
- **Do not repeat what a site said in an error**: it may hold a token. Wrap `driver.ErrBadCredentials`, `driver.ErrLoginRejected` or
  `driver.ErrUnreachable` so that securl can tell what went wrong.
- A driver that cannot ask the site (a refused connection) returns `driver.Unreachable(err)` from `Probe`, so a good session is kept.

### A site that wants a code on its requests, and a login field of its own

Two things a driver may ask securl for, each by implementing one more interface:

- **`driver.LoginExtras`** adds fields to the login round beside the username and the password (a salt that is typed with them). They
  are asked on the same page, always as secrets, saved with the password only when the person chooses to remember credentials, and
  handed back in the same round on a later login. A name is lower-case letters, digits and `_`, starts with a letter, and is not one
  securl uses (`driver.ReservedFieldNames()`).
- **`driver.SecondFactor`** is for a site that checks a one-time code in a header of its requests, not only at login. The driver says
  which header and how many digits, and how to tell that the site refused a code. securl makes the code from the TOTP seed the person
  chose to save, puts it on **every** request while their approval is in force, and scrubs it from what comes back. The driver never
  sees the seed or a code, and an agent cannot send one (`X-Ga-Code` is refused). A code the site refuses is not tried again and again:
  a site that locks an account after a few wrong ones would lock it, so nothing more is sent with a code until the person approves
  again.

- **`driver.CSRF`** is for a site that checks, on a request that changes something, that a header holds the value of a cookie it issued
  (a double-submit CSRF token: Outline's `x-csrf-token`, which must equal its `__Host-csrfToken` cookie). The cookie is in the session and
  an agent is never shown it, so only securl can copy it. The driver returns a `driver.CSRFRule`: the header, the cookies the value may
  come from (in order of preference), and, optionally, a page that makes the site issue the cookie when the session has none. securl reads
  the value from the session's cookies **at the moment each request goes out**, because the site renews it and clears it when a person
  signs in or out; it puts it only on a request that is not a `GET`, `HEAD` or `OPTIONS`, never sends it to another host, scrubs it from
  what comes back, and an agent cannot send the header itself. The audit log says a request carried a token (`csrf`), never the token.
  A site that hands the value over in a header of its own after login (Archery, Jenkins) puts it in the session's `Headers` instead and
  needs none of this. `CSRFRule()` returns `nil` for a site of the driver that has no rule.
  A site whose token is not in a cookie but in the page (GitLab: the content of `<meta name="csrf-token">`, checked against the session)
  sets `Meta` to the tag's name and `Prime` to a page that carries it (`/help`). securl then asks that page, with the session, **before
  every write**, reads the tag, puts the value in the header, and does not keep it; a page that fails, has no such tag, or gives a value
  that cannot sit in a header leaves the write to go without the header, and the site's own answer says what is missing. A rule with
  `Meta` needs `Prime` and no cookie names.

- **`driver.Revoker`** is for a site that keeps a session of its own that a client can end (a token that stays good for days). When a person
  confirms `session_close`, securl asks the driver to end the session at the site, before the session is forgotten. The driver is given the
  session it made and only that, must send it to the address it belongs to and nowhere else (no redirect is followed), and must never put the
  token in the error it returns. It is best effort: an error never stops the close, and the answer names the session in `not_revoked`.
  Return `nil` for a session with nothing to end, and for a token the site already refuses.

```go-extra
package admin

import (
	"strings"

	"github.com/LeafAI/securl/driver"
)

// asked for beside the username and the password
func (admin) LoginExtraFields() []driver.Field { return []driver.Field{{Name: "salt", Label: "Salt"}} }

// the header the site reads the code in, and how long the code is
func (admin) SecondFactorHeader() (string, int) { return "x-ga-code", 6 }

// how this site says "that code is wrong": its own business code, here, in the start of the answer
func (admin) CodeRefused(status int, body []byte) bool { return strings.Contains(string(body), `"code":304009`) }

var (
	_ driver.LoginExtras  = admin{}
	_ driver.SecondFactor = admin{}
)
```

The `driver` package is **experimental**: it follows securl's internal interface and may change with it. Pin the securl commit your
driver was written against in its README.

## Trust

A driver is code that runs in the process that holds every credential, from its first `init`. **Write access to a driver's
repository is therefore write access to securl.** So:

- turn on protected branches and required approval for the repository, and build only from a tag or a commit someone reviewed;
- the build records the commit it built in, so a binary can be matched to a review;
- do not hand a binary built with a driver to anyone you would not hand the source.
