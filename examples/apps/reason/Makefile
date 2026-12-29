.PHONY: gate

# -count=1: the engines are not files that go test can see change.
gate:
	go vet ./...
	CGO_ENABLED=1 go test -count=1 -timeout 15m
