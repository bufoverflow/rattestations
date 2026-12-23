TARGET ?= //tests/programs/cat:cat
RATTLE := third_party/rattle
ANTT_TOOLS := $(RATTLE)/antt/target/release

.PHONY: build test prove check-rattle checker-tools portable check-portable check-delegate-policy test-delegate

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
		--package_path="%workspace%:$(CURDIR)/integrations/rattle" \
		--inject_repository="rattestations=$(CURDIR)/integrations/rattle" \
		--aspects=@rattestations//:attestation.bzl%attestation \
		--output_groups=rattle_attestation "$(TARGET)"

# Check the decision and I/O theorems with AnTT, without a Rattle bootstrap.
check-delegate-policy: check-rattle
	@set -e; mkdir -p build; cache=$$(mktemp -d); trap 'rm -rf "$$cache"' EXIT; \
		ANTT_CACHE_DIR="$$cache" $(ANTT_TOOLS)/antt check integrations/rattle/demos/delegate/Lib.antt; \
		$(ANTT_TOOLS)/antt-core --kernel both --allow-native-ext nat,char,string \
			--show Delegate.proofs.Attenuation.correct \
			--show Delegate.proofs.Events.decision_on_success \
			"$$cache" > build/delegate-claims.log
	@echo "Both AnTT kernels checked the delegation policy and I/O theorems. See build/delegate-claims.log."

test-delegate:
	$(MAKE) prove TARGET=//demos/delegate:delegate
	python3 -B integrations/rattle/demos/delegate/test_delegate.py \
		$(RATTLE)/rattle/bazel-bin/demos/delegate/delegate

checker-tools: check-rattle
	cd $(RATTLE)/antt && cargo build --release --locked --target-dir target -p antt -p antt-core

portable: check-rattle
	@test "$(TARGET)" = "//tests/programs/cat:cat" || { echo "The portable example requires the base cat target." >&2; exit 1; }
	cd $(RATTLE)/rattle && bazel build --define=checked=off --noremote_accept_cached --disk_cache= "$(TARGET)"
	$(RATTLE)/rattle/certificates/rattle-cert export --claim cat --out build/portable

check-portable: check-rattle
	$(RATTLE)/rattle/certificates/rattle-cert check --claim cat \
		--certificate build/portable/proof.cert --binary build/portable/init
