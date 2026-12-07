# Continuous integration

`github-workflows-ci.yml` is the GitHub Actions workflow of this repository:
on every push it builds, vets, runs the unit tests, runs the database tests
against a PostgreSQL service and performs a smoke run of the real server with
`wsload` (delivery, member aux, external login, acknowledged load). That is
requirement R-T3 of the PRD: one build per push, Web first, other platforms
at milestones.

It is kept here, not in `.github/workflows/`, because the GitHub token that
pushes this repository has no `workflow` scope and GitHub refuses pushes that
create or change workflow files. To switch CI on, once:

```sh
gh auth refresh -s workflow          # grants the scope to the local gh CLI
git mv itango/ci/github-workflows-ci.yml .github/workflows/ci.yml
git commit -m "Enable CI" && git push
```

Until then the same steps can be run locally:

```sh
go build -tags postgres -o /tmp/tinode ./server
go test ./server/ ./server/auth/... ./server/store/... -count=1
TINODE_TEST_DSN='postgresql://postgres:postgres@localhost:55432/tinode_test?sslmode=disable' \
  go test -tags postgres ./server/db/postgres/tests/ -count=1
/tmp/wsload -apikey "$KEY" -in /tmp/u.tsv -check-delivery
```
