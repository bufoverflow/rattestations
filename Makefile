TARGET ?= //tests/programs/cat:cat
RATTLE := third_party/rattle

.PHONY: build test prove check-rattle checker-tools portable check-portable

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false \
		-ldflags='-s -w -buildid=' -o build/ ./cmd/...

test:
	go test -race ./...
	python3 -B -m unittest discover -s nitro -v
	@if test -f $(RATTLE)/rattle/certificates/rattle-cert; then \
		python3 -B -m unittest discover -s $(RATTLE)/rattle/certificates -v; \
	fi

check-rattle:
	@expected=$$(git rev-parse --verify HEAD:$(RATTLE)) && \
		actual=$$(git -C $(RATTLE)/rattle rev-parse HEAD) && \
		test "$$expected" = "$$actual" && \
		dirty=$$(git -C $(RATTLE) status --porcelain --untracked-files=normal) && \
		test -z "$$dirty" || { echo "Need a clean pinned Rattle checkout. See README.md." >&2; exit 1; }

prove: check-rattle
	cd $(RATTLE)/rattle && bazel build --define=checked=off \
		--inject_repository="rattestations=$(CURDIR)/integrations/rattle" \
		--aspects=@rattestations//:attestation.bzl%attestation \
		--output_groups=rattle_attestation "$(TARGET)"

checker-tools: check-rattle
	cd $(RATTLE)/antt && cargo build --release --locked --target-dir target -p antt -p antt-core

portable: check-rattle
	@test "$(TARGET)" = "//tests/programs/cat:cat" || { echo "The portable example requires the base cat target." >&2; exit 1; }
	cd $(RATTLE)/rattle && bazel build --define=checked=off --noremote_accept_cached --disk_cache= "$(TARGET)"
	$(RATTLE)/rattle/certificates/rattle-cert export --claim cat --out build/portable

check-portable: check-rattle
	$(RATTLE)/rattle/certificates/rattle-cert check --claim cat \
		--certificate build/portable/proof.cert --binary build/portable/init
