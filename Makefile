TARGET ?= //tests/programs/cat:cat
RATTLE := third_party/rattle

.PHONY: build test prove

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
		-ldflags='-s -w -buildid=' -o build/ ./cmd/...

test:
	go test -race ./...
	python3 -B -m unittest discover -s nitro -v

prove:
	@expected=$$(git rev-parse --verify HEAD:$(RATTLE)) && \
		actual=$$(git -C $(RATTLE)/rattle rev-parse HEAD) && \
		test "$$expected" = "$$actual" && \
		dirty=$$(git -C $(RATTLE) status --porcelain --untracked-files=normal) && \
		test -z "$$dirty" || { echo "Need a clean pinned Rattle checkout. See README.md." >&2; exit 1; }
	cd $(RATTLE)/rattle && bazel build --define=checked=off \
		--inject_repository="rattestations=$(CURDIR)/integrations/rattle" \
		--aspects=@rattestations//:attestation.bzl%attestation \
		--output_groups=rattle_attestation "$(TARGET)"
