.PHONY: build test vet

build:
	CGO_ENABLED=0 go build ./...

test:
	go test -race -count=1 ./...

vet:
	for os in linux darwin windows; do CGO_ENABLED=0 GOOS=$$os go vet ./... || exit 1; done
