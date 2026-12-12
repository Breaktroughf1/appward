## What and why

<!-- One or two sentences. Link the issue it closes, e.g. Closes #123 -->

## How it was tested

- [ ] `go test -race ./...`
- [ ] `go vet ./...` and `golangci-lint run`
- [ ] Golden files or fixtures updated and reviewed (if output changed)

## Security checklist

- [ ] Does not execute, import or launch scanned content
- [ ] No new network access outside documented, opt-in paths
- [ ] Never print full secret values; redact as the existing rules do
- [ ] New dependencies justified (or none added)
- [ ] Commits signed off (`git commit -s`)
